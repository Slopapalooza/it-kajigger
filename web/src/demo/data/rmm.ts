// RMM fixtures: the device list and every device tab, alerts, patching, antivirus and threats, software inventory,
// jobs, remote sessions, BitLocker keys, backups, and the activity feed.
//
// Everything is derived from the device rows in base.ts and their demo-only `trait` (what is wrong with each device),
// so the pages agree with each other and with the dashboards in core.ts. To change what a device shows, change its
// trait in base.ts or the per-device rules below (search for the hostname). Random-looking values come from `hash()`,
// so they are the same on every visit.

import { AGENT_PREVIOUS, AGENT_VERSION, REMOTE_VERSION, clients, detectedType, deviceChassis, devices, users, type DemoDevice, type DemoDeviceType } from "./base";
import { saveValues, savedDeviceValues } from "./fields";
import { DemoError, day, daysAgo, find, get, hoursAgo, iso, list, minutesAgo, newId, notSaved, on, unavailable, type Ctx } from "../server";
import type { DeviceClaim } from "@/pages/rmm/types";

// ---------------------------------------------------------------- helpers

/** A stable 32-bit number from any inputs (FNV-1a with a final mix, so neighboring inputs differ). */
function hash(...parts: (string | number)[]): number {
  let h = 2166136261;
  for (const ch of parts.join("|")) {
    h ^= ch.charCodeAt(0);
    h = Math.imul(h, 16777619);
  }
  h ^= h >>> 16;
  h = Math.imul(h, 0x85ebca6b);
  h ^= h >>> 13;
  h = Math.imul(h, 0xc2b2ae35);
  h ^= h >>> 16;
  return h >>> 0;
}
const frac = (...parts: (string | number)[]) => hash(...parts) / 4294967296;
const hex = (seed: string, n: number) => {
  let out = "";
  for (let i = 0; out.length < n; i++) out += hash(seed, i).toString(16).padStart(8, "0");
  return out.slice(0, n);
};
const guid = (seed: string) => {
  const h = hex(seed, 32);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${"89ab"[hash(seed, "v") % 4]}${h.slice(17, 20)}-${h.slice(20, 32)}`;
};
const GB = 1024 ** 3;
const MB = 1024 ** 2;
const nowIso = () => new Date().toISOString();
/** A time `seconds` after another ISO time. */
const after = (ts: string, seconds: number) => new Date(Date.parse(ts) + seconds * 1000).toISOString();

const named = (hostname: string) => {
  const d = devices.find((x) => x.hostname === hostname);
  if (!d) throw new Error(`demo fixture: no device ${hostname}`);
  return d;
};
const devById = (id: number | null | undefined) => devices.find((d) => d.id === id);
/** "WS-102" for "SRA-WS-102". */
const shortName = (d: DemoDevice) => d.hostname.slice(d.hostname.indexOf("-") + 1);
const isServer = (d: DemoDevice) => d.role === "server";
const isLaptop = (d: DemoDevice) => shortName(d).startsWith("LT-");
const clientCode = (d: DemoDevice) => d.hostname.slice(0, 3);
const deviceClass = (d: DemoDevice) => (isServer(d) ? "windows_server" : "windows_workstation");
const deviceRef = (d: DemoDevice) => ({ device_id: d.id, device_name: d.hostname, device_online: d.online, client_id: d.client_id, client_name: d.client_name });
const ALEX = users[0]!;
const PRIYA = users[1]!;
const MARCUS = users[2]!;
const JORDAN = users[3]!;
const userById = (id: number | null | undefined) => users.find((u) => u.id === id) ?? null;

/** Pages a pre-filtered, pre-sorted array the way the server does. */
function paged<T>(rows: T[], ctx: Ctx) {
  const offset = Number(ctx.query.get("offset") || 0);
  const limit = Number(ctx.query.get("limit") || 0);
  return { items: limit ? rows.slice(offset, offset + limit) : rows.slice(offset), total: rows.length };
}
const qText = (ctx: Ctx) => (ctx.query.get("q") ?? "").trim().toLowerCase();
const qNum = (ctx: Ctx, key: string) => (ctx.query.get(key) ? Number(ctx.query.get(key)) : null);
const qList = (ctx: Ctx, key: string) => (ctx.query.get(key) ? ctx.query.get(key)!.split(",") : null);
const inClient = (ctx: Ctx, clientId: number | null | undefined) => !ctx.query.get("client_id") || String(clientId) === ctx.query.get("client_id");
const byNewest = <T extends Record<string, any>>(key: keyof T) => (a: T, b: T) => String(b[key] ?? "").localeCompare(String(a[key] ?? ""));

// The devices the screenshots feature, and the devices with a trait.
const SRA_DC01 = named("SRA-DC01");
const SRA_FS01 = named("SRA-FS01"); // lowdisk
const SRA_APP01 = named("SRA-APP01");
const SRA_WS101 = named("SRA-WS-101");
const SRA_WS102 = named("SRA-WS-102"); // reboot
const SRA_LT201 = named("SRA-LT-201"); // threat
const SRA_LT202 = named("SRA-LT-202");
const SRA_WS103 = named("SRA-WS-103"); // patchfail (Windows 10)
const HVD_APP01 = named("HVD-APP01"); // busy
const HVD_WS101 = named("HVD-WS-101"); // patchfail
const HVD_WS102 = named("HVD-WS-102");
const HVD_LT201 = named("HVD-LT-201");
const HVD_LT202 = named("HVD-LT-202"); // avoff
const BWL_DC01 = named("BWL-DC01");
const BWL_FS01 = named("BWL-FS01");
const BWL_WS101 = named("BWL-WS-101");
const BWL_WS102 = named("BWL-WS-102"); // offline
const BWL_LT201 = named("BWL-LT-201");
const BWL_LT202 = named("BWL-LT-202"); // reboot

// ---------------------------------------------------------------- volumes not monitored

type VolumeExclusionRow = { volume: string; label: string | null; reason: string; excluded_at: string; excluded_by_name: string | null };
/** Volumes taken out of disk space monitoring, per device id. Kept in memory, so Stop and Resume monitoring work in the demo. */
const volumeExclusions = new Map<number, VolumeExclusionRow[]>([
  [BWL_FS01.id, [{ volume: "E:", label: "Backup", excluded_at: daysAgo(12), excluded_by_name: JORDAN.name,
    reason: "USB backup disk. The backup job removes the oldest copies when it fills, so it always looks full." }]],
]);
/** The server's volume key: the mount point without a trailing separator, compared without regard to case. */
const volumeKey = (s: string) => s.trim().replace(/[\\/]+$/, "") || s.trim();
const sameVolume = (a: string, b: string) => volumeKey(a).toLowerCase() === volumeKey(b).toLowerCase();
const exclusionsOf = (d: DemoDevice) => [...(volumeExclusions.get(d.id) ?? [])].sort((a, b) => a.volume.toLowerCase().localeCompare(b.volume.toLowerCase()));
const unmonitoredVolumes = (d: DemoDevice) => {
  const names = exclusionsOf(d).map((x) => x.volume);
  return names.length ? names : null;
};

// ---------------------------------------------------------------- policies and folders

/** Public attack surface reduction rule IDs (Microsoft's ASR rules reference). */
const ASR = {
  vulnerableDrivers: "56a863a9-875e-4185-98a7-b882c64b5ce5",
  lsass: "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
  wmiPersistence: "e6db77e5-3df2-4cf1-b95a-636979351e5b",
  officeChild: "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
  emailExecutable: "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",
  obfuscatedScripts: "5beb7efe-fd9a-4556-801d-275e5ffc04cc",
  officeExecutable: "3b576869-a4ec-4529-8536-b80a7769e899",
  usb: "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",
  webshell: "a8f5898e-1dc8-49a9-9878-85004b8a61e6",
  ransomware: "c1db55ab-c21a-4637-bb3f-a12568109d35",
};
const asrCatalog = [
  { id: ASR.vulnerableDrivers, name: "Block abuse of exploited vulnerable signed drivers", description: "Stops applications from writing a vulnerable signed driver to disk, a common way to gain kernel access.", category: "System", standard: true, warn_supported: true },
  { id: ASR.lsass, name: "Block credential stealing from the Windows local security authority subsystem", description: "Blocks untrusted processes from reading credentials out of lsass.exe.", category: "Credentials", standard: true, warn_supported: false, note: "Not needed when LSA protection with Credential Guard is enabled." },
  { id: ASR.wmiPersistence, name: "Block persistence through WMI event subscription", description: "Prevents malware from using WMI event subscriptions to stay on a device.", category: "System", standard: true, warn_supported: true },
  { id: ASR.officeChild, name: "Block all Office applications from creating child processes", description: "Stops Word, Excel, PowerPoint, OneNote, and Access from launching other processes.", category: "Office", standard: false, warn_supported: true, note: "Some line-of-business add-ins launch helper processes; try audit mode first." },
  { id: ASR.emailExecutable, name: "Block executable content from email client and webmail", description: "Blocks executables and scripts opened from Outlook and common webmail sites.", category: "Email", standard: false, warn_supported: true },
  { id: ASR.obfuscatedScripts, name: "Block execution of potentially obfuscated scripts", description: "Detects and blocks scripts that look deliberately obfuscated.", category: "Scripts", standard: false, warn_supported: true },
  { id: ASR.officeExecutable, name: "Block Office applications from creating executable content", description: "Stops Office applications from writing executable files to disk.", category: "Office", standard: false, warn_supported: true },
  { id: ASR.usb, name: "Block untrusted and unsigned processes that run from USB", description: "Blocks unsigned or untrusted executables launched from removable drives.", category: "Devices", standard: false, warn_supported: true },
  { id: ASR.webshell, name: "Block Webshell creation for Servers", description: "Blocks web shell script creation on servers.", category: "Servers", standard: false, warn_supported: true, note: "Applies to servers (Exchange role on Windows Server 2016 and 2019)." },
  { id: ASR.ransomware, name: "Use advanced protection against ransomware", description: "Uses cloud heuristics to block files that resemble ransomware. Requires cloud-delivered protection.", category: "Ransomware", standard: false, warn_supported: true },
];

type Config = Record<string, any>;
type PolicyDef = { id: number; name: string; description: string; device_class: string; parent_id: number | null; enabled: boolean; version: number; updated_at: string; config: Config };

const cond = (id: string, name: string, type: string, params: Config, severity: string, extra: Config = {}) =>
  ({ id, name, type, params, severity, auto_reset: true, notify: true, create_ticket: false, run_script_id: 0, disabled: false, ...extra });

const policyDefs: PolicyDef[] = [
  {
    id: 1, name: "Brightline baseline", description: "Monitoring, Microsoft Defender, remote access, and the agent for every device.", device_class: "all", parent_id: null,
    enabled: true, version: 14, updated_at: daysAgo(9),
    config: {
      conditions: [
        cond("cpu-high", "CPU above 85%", "cpu", { threshold: 85, duration_minutes: 15 }, "moderate"),
        cond("memory-high", "Memory above 90%", "memory", { threshold: 90, duration_minutes: 15 }, "moderate"),
        cond("disk-low", "Low disk space", "disk_free", { threshold_percent: 10 }, "major", { create_ticket: true }),
        cond("av-health", "Antivirus protection is off", "av_health", { max_signature_age_days: 3 }, "major", { create_ticket: true }),
      ],
      antivirus: {
        manage: true, realtime_protection: true, behavior_monitoring: true, cloud_protection: "advanced", sample_submission: "safe", pua_protection: "enabled",
        network_protection: "enabled", controlled_folder_access: "audit", scan_archives: true, scan_removable_drives: true, scan_network_files: false, scan_email: false,
        quick_scan: { enabled: true, time: "12:00" }, full_scan: { enabled: true, day: "sunday", time: "02:00" }, signature_update_hours: 4, cpu_load_percent: 50,
        exclusions: { paths: [], extensions: [], processes: [] }, threat_actions: { low: "quarantine", moderate: "quarantine", high: "quarantine", severe: "remove" },
        asr_allow_own_programs: true, defender_alerts: true, on_threat: { lockdown: "severe", alert_severity: "critical", create_ticket: true },
        asr_rules: {
          [ASR.vulnerableDrivers]: "block", [ASR.lsass]: "block", [ASR.wmiPersistence]: "block", [ASR.officeChild]: "audit", [ASR.emailExecutable]: "block",
          [ASR.obfuscatedScripts]: "block", [ASR.officeExecutable]: "block", [ASR.usb]: "block", [ASR.ransomware]: "block",
        },
      },
      agent: { heartbeat_seconds: 60, inventory_minutes: 60, threat_poll_seconds: 60, escrow_recovery_keys: true },
      tray: { enabled: true, help_request: true, company_name: "Brightline IT", support_phone: "(720) 555-0100", support_email: "help@brightline-it.example" },
      lockdown: { allow: [] },
      remote: { enabled: true, access: "prompt_if_signed_in" },
      ghost: { enabled: true, read: ["events", "services", "printers", "processes", "registry", "files"], write: ["services", "printers", "processes", "registry", "files"], terminal: "system", require_code: false, notice: "tray", hours: 4 },
      desktop_preview: { enabled: true, interval_minutes: 5, notify_user: true, keep: 6 },
      agent_update: { auto: true, window: { enabled: true, days: [1, 2, 3, 4, 5], start: "01:00", end: "05:00" } },
      // The support toolkit from the file library (library.ts), on every device.
      files: [{ id: "5b0d7c1e-3f4a-4e2b-9c8d-1a2b3c4d5e6f", file_id: 1 }],
    },
  },
  {
    id: 2, name: "Windows workstations", description: "Patching at lunch twice a week, managed browsers and readers, weekly cleanup.", device_class: "windows_workstation", parent_id: null,
    enabled: true, version: 22, updated_at: daysAgo(4),
    config: {
      conditions: [
        cond("reboot-pending", "Restart pending", "reboot_pending", { duration_hours: 24 }, "minor", { notify: false }),
        cond("patch-failed", "Update failed to install", "patch_failed", { min_severity: "important" }, "minor"),
      ],
      patching: {
        enabled: true, scan_schedule: { type: "daily", time: "11:00" }, install_schedule: { type: "weekly", days: [2, 4], time: "12:30" },
        approvals: {
          security_critical: "approve", security_important: "manual", security_moderate: "manual", security_low: "manual", security_unspecified: "severity",
          critical_updates: "approve", rollups: "approve", updates: "manual", service_packs: "manual", feature_packs: "manual", upgrades: "reject",
          drivers: "reject", definitions: "approve", tools: "manual", optional: "manual",
          critical: "approve", important: "manual", moderate: "manual", low: "manual", unspecified: "manual",
        },
        defer_days: 0, auto_repair: true, reboot: { mode: "if_required", delay_minutes: 30, message: "Your computer will restart in 30 minutes to finish installing updates." },
      },
      third_party: { enabled: true, mode: "managed", schedule: { type: "weekly", days: [3], time: "12:00" }, exclude: [] },
      // Configurations (configurations.ts): browsers and taskbar for every client, the office Wi-Fi bundle for Bluewater only.
      configurations: [
        { id: "3c1d8a20-5e2f-4b7a-9c61-0d2e4f6a8b10", configuration_id: 2 },
        { id: "7a9e2c41-1b3d-4f5e-8a70-2c4e6a8b0d12", configuration_id: 3 },
        { id: "b2f40c63-9d1e-4a2b-8c3d-5e7f9a1b3c14", configuration_id: 1 },
        { id: "c5d71e94-3a2b-4c6d-9e8f-1a3b5c7d9e20", configuration_id: 5 },
        { id: "e9a3c5f7-2d4b-4e6a-8b1c-3f5a7c9e1b26", configuration_id: 6 },
        { id: "1f6b8d30-4c5e-4a7f-9b2d-6e8a0c2f4d38", configuration_id: 7 },
      ],
      software: { packages: [
        { id: "googlechrome", package: "googlechrome", name: "Google Chrome", action: "install", version: "", disabled: false },
        { id: "adobereader", package: "adobereader", name: "Adobe Acrobat Reader", action: "install", version: "", disabled: false },
        { id: "7zip", package: "7zip", name: "7-Zip", action: "install", version: "", disabled: false },
      ] },
      scripts: [{ id: "clear-temp", name: "Clear temp files", script_id: 1, schedule: { type: "weekly", days: [5], time: "17:30" }, run_as: "system", variables: { DAYS: "7" }, disabled: false }],
    },
  },
  {
    id: 3, name: "Windows servers", description: "Sunday night patching, unattended remote access, offline alerts.", device_class: "windows_server", parent_id: null,
    enabled: true, version: 9, updated_at: daysAgo(21),
    config: {
      conditions: [
        cond("offline", "Server offline", "offline", { duration_minutes: 10 }, "critical", { create_ticket: true }),
        cond("patch-failed", "Update failed to install", "patch_failed", { min_severity: "important" }, "major"),
        cond("uptime", "Up for more than 45 days", "uptime", { threshold_days: 45 }, "minor", { notify: false }),
      ],
      patching: {
        enabled: true, scan_schedule: { type: "daily", time: "06:00" }, install_schedule: { type: "weekly", days: [0], time: "02:00" },
        approvals: { critical: "approve", important: "approve", moderate: "manual", low: "manual", unspecified: "manual", definitions: "approve", drivers: "reject", feature_packs: "reject" },
        defer_days: 3, reboot: { mode: "force", delay_minutes: 5, message: "" },
      },
      third_party: { enabled: false, mode: "managed", exclude: [] },
      remote: { access: "unattended" },
      antivirus: { asr_rules: { [ASR.webshell]: "block" } },
      desktop_preview: { interval_minutes: 15 },
      // Report only (configurations.ts): what the servers would need for the security baseline.
      configurations: [{ id: "5a7c9e1b-6d8f-4b0a-8c3e-7f9b1d3a5c42", configuration_id: 8 }],
      scripts: [{ id: "disk-report", name: "Disk health report", script_id: 4, schedule: { type: "weekly", days: [1], time: "07:00" }, run_as: "system", disabled: false }],
    },
  },
  {
    id: 4, name: "Clinical workstations", description: "Harborview Dental chairside and imaging PCs: updates after clinic hours, no desktop previews.", device_class: "windows_workstation",
    parent_id: 2, enabled: true, version: 5, updated_at: daysAgo(33),
    config: {
      // An overridden item (the parent's restart condition, now notifying), an own condition, an own package, and an
      // inherited package switched off: the list inheritance states of the policy editor.
      conditions: [
        cond("reboot-pending", "Restart pending", "reboot_pending", { duration_hours: 24 }, "moderate"),
        cond("imaging-service", "Imaging service stopped", "service", { name: "ImagingBridge", state: "stopped", duration_minutes: 5 }, "major", { create_ticket: true }),
      ],
      software: { packages: [
        { id: "7zip", package: "7zip", name: "7-Zip", action: "install", version: "", disabled: true },
        { id: "dotnet-desktopruntime", package: "dotnet-desktopruntime", name: ".NET Desktop Runtime", action: "install", version: "8.0.11", disabled: false },
      ] },
      patching: { install_schedule: { type: "daily", time: "19:30" } },
      third_party: { schedule: { type: "weekly", days: [6], time: "08:00" } },
      remote: { access: "prompt" },
      desktop_preview: { enabled: false },
      // The imaging bridge (library.ts), available to Harborview Dental only.
      files: [{ id: "8e6f2a90-7b1c-4d3e-a5f4-6c7d8e9f0a1b", file_id: 4 }],
      // The clinic bundle: its Wi-Fi networks and its own taskbar, which wins over the workstations' taskbar here.
      configurations: [
        { id: "e4a61b85-2c3d-4e5f-9a71-3b5d7f9a1c16", configuration_id: 4 },
      ],
    },
  },
];

/** Objects merge key by key; lists of items with an `id` merge by id; anything else is replaced (as the server merges policies). */
function merge(a: any, b: any): any {
  if (b === undefined) return a;
  if (Array.isArray(a) && Array.isArray(b) && b.every((x) => x && typeof x === "object" && "id" in x)) {
    const out = [...a];
    for (const item of b) {
      const i = out.findIndex((x) => x?.id === item.id);
      if (i >= 0) out[i] = merge(out[i], item);
      else out.push(item);
    }
    return out;
  }
  if (a && b && typeof a === "object" && typeof b === "object" && !Array.isArray(a) && !Array.isArray(b)) {
    const out: Config = { ...a };
    for (const [k, v] of Object.entries(b)) out[k] = k in out ? merge(out[k], v) : v;
    return out;
  }
  return b;
}
const policyDef = (id: number) => policyDefs.find((p) => p.id === id)!;
/** A policy merged with its ancestors. */
const policyChainConfig = (p: PolicyDef): Config => (p.parent_id ? merge(policyChainConfig(policyDef(p.parent_id)), p.config) : p.config);
/** Setting paths a config sets, the way `sources` names them ("patching.install_schedule", "conditions[cpu-high]"). */
function settingPaths(cfg: Config): string[] {
  const out: string[] = [];
  for (const [k, v] of Object.entries(cfg)) {
    if (Array.isArray(v)) v.forEach((x) => out.push(x && typeof x === "object" && "id" in x ? `${k}[${x.id}]` : k));
    else if (v && typeof v === "object") for (const sub of Object.keys(v)) out.push(`${k}.${sub}`);
    else out.push(k);
  }
  return out;
}

type FolderRow = {
  id: number; client_id: number | null; client_name: string | null; parent_id: number | null; kind: "global" | "client" | "folder"; name: string; position: number;
  replace_inherited: boolean; auto_classes: string[]; policyIds: number[];
};
const subfolderNames: Record<number, [string, string, string]> = { 1: ["Servers", "Workstations", "Laptops"], 2: ["Servers", "Clinical", "Front office"], 3: ["Servers", "Warehouse", "Office"] };
const folderRows: FolderRow[] = [
  { id: 1, client_id: null, client_name: null, parent_id: null, kind: "global", name: "All clients", position: 0, replace_inherited: false, auto_classes: [], policyIds: [1, 2, 3] },
  ...clients.flatMap((c, i): FolderRow[] => {
    const root = 2 + i * 4;
    const [servers, desks, laptops] = subfolderNames[c.id]!;
    const sub = (id: number, name: string, position: number, auto: string[], policyIds: number[] = []): FolderRow => ({
      id, client_id: c.id, client_name: c.name, parent_id: root, kind: "folder", name, position, replace_inherited: false, auto_classes: auto, policyIds,
    });
    return [
      { id: root, client_id: c.id, client_name: c.name, parent_id: null, kind: "client", name: c.name, position: 0, replace_inherited: false, auto_classes: [], policyIds: [] },
      sub(root + 1, servers, 0, ["windows_server"]),
      sub(root + 2, desks, 1, ["windows_workstation"], c.id === 2 ? [4] : []),
      sub(root + 3, laptops, 2, []),
    ];
  }),
];
const folderById = (id: number | null | undefined) => folderRows.find((f) => f.id === id);
const clientRoot = (clientId: number) => folderRows.find((f) => f.kind === "client" && f.client_id === clientId)!;
/** Servers in Servers, desktops in the second folder, laptops in the third. */
for (const d of devices) {
  const root = clientRoot(d.client_id).id;
  d.folder_id = isServer(d) ? root + 1 : isLaptop(d) ? root + 3 : root + 2;
}
/** A folder and the folders above it, deepest first, then the global level. */
function folderChain(id: number | null): FolderRow[] {
  const out: FolderRow[] = [];
  for (let f = folderById(id); f; f = folderById(f.parent_id)) out.push(f);
  out.push(folderRows[0]!);
  return out;
}
const folderPath = (d: DemoDevice) => folderChain(d.folder_id).filter((f) => f.kind !== "global").reverse().map((f) => f.name).join(" › ");
function subtree(id: number): Set<number> {
  const out = new Set<number>([id]);
  for (const f of folderRows) if (f.parent_id === id) for (const x of subtree(f.id)) out.add(x);
  return out;
}

type Layer = { kind: "global" | "client" | "folder" | "overrides"; folder_id?: number; folder_name?: string; policy_id?: number; policy_name?: string; position: number; applied: boolean; reason?: string };

/** Per-device policy overrides (PATCH policy_overrides). HVD-WS-101 runs an imaging add-in that the Office child-process rule would block. */
const overrides: Record<number, Config> = {
  [HVD_WS101.id]: { antivirus: { asr_rules: { [ASR.officeChild]: "off" } } },
};

/** GET /rmm/devices/{id}/policy: the policies on the device's folder path, strongest first, and the merged config. */
function devicePolicy(d: DemoDevice) {
  const layers: Layer[] = [];
  for (const f of folderChain(d.folder_id)) {
    // Within a level, the later policy is the stronger one.
    [...f.policyIds].reverse().forEach((pid) => {
      const p = policyDef(pid);
      const applied = p.enabled && (p.device_class === "all" || p.device_class === deviceClass(d));
      layers.push({
        kind: f.kind, folder_id: f.id, folder_name: f.kind === "global" ? "All clients" : f.name, policy_id: p.id, policy_name: p.name,
        position: f.policyIds.indexOf(pid), applied, ...(applied ? {} : { reason: p.enabled ? "other_class" : "disabled" }),
      });
    });
  }
  const own = overrides[d.id] ?? null;
  if (own) layers.unshift({ kind: "overrides", position: 0, applied: true });
  const sources: Record<string, number> = {};
  let policyConfig: Config = {};
  // Weakest first, so stronger layers overwrite.
  for (let i = layers.length - 1; i >= 0; i--) {
    const l = layers[i]!;
    if (!l.applied || l.kind === "overrides") continue;
    const p = policyDef(l.policy_id!);
    policyConfig = merge(policyConfig, policyChainConfig(p));
    for (const path of settingPaths(policyChainConfig(p))) sources[path] = i;
  }
  if (own) for (const path of settingPaths(own)) sources[path] = 0;
  const config = own ? merge(policyConfig, own) : policyConfig;
  const strongest = layers.find((l) => l.applied && l.kind !== "overrides");
  return {
    policy_id: strongest?.policy_id ?? null, policy_name: strongest?.policy_name ?? "", layers, sources, config, policy_config: policyConfig, overrides: own,
    antivirus_turns_off: {} as Record<string, string>,
    resolved: { ghost: { nightly_scan: true, nightly_scan_time: "03:00", ...config.ghost }, desktop_preview: { enabled: true, interval_minutes: 5, notify_user: true, keep: 6, ...config.desktop_preview } },
  };
}
/**
 * The configurations a device's policies list (configurations.ts), strongest first, each with the policies that list
 * it. Items switched off in a stronger policy are left out.
 */
export function configurationsOf(d: DemoDevice): { configuration_id: number; sources: { kind: "policy"; policy_id: number; policy_name: string }[] }[] {
  const out = new Map<number, { kind: "policy"; policy_id: number; policy_name: string }[]>();
  const off = new Set<number>();
  for (const l of devicePolicy(d).layers) {
    if (!l.applied || l.kind === "overrides") continue;
    // A policy's own items are stronger than the ones it inherits from its parents.
    const chain: Config[] = [];
    for (let p: PolicyDef | null = policyDef(l.policy_id!); p; p = p.parent_id ? policyDef(p.parent_id) : null) chain.push(p.config);
    for (const item of chain.flatMap((c) => (c.configurations ?? []) as { configuration_id: number; disabled?: boolean }[])) {
      if (item.disabled) { off.add(item.configuration_id); continue; }
      if (off.has(item.configuration_id)) continue;
      const list = out.get(item.configuration_id) ?? [];
      if (!list.some((x) => x.policy_id === l.policy_id)) list.push({ kind: "policy", policy_id: l.policy_id!, policy_name: l.policy_name! });
      out.set(item.configuration_id, list);
    }
  }
  return [...out].map(([configuration_id, sources]) => ({ configuration_id, sources }));
}
/** Policies whose own config lists a configuration, for its Used by tab. */
export function policiesListing(configurationId: number) {
  return policyDefs
    .filter((p) => ((p.config.configurations ?? []) as { configuration_id: number }[]).some((x) => x.configuration_id === configurationId))
    .map((p) => ({ policy_id: p.id, policy_name: p.name, disabled: ((p.config.configurations ?? []) as { configuration_id: number; disabled?: boolean }[]).every((x) => x.configuration_id !== configurationId || x.disabled) }));
}

/** The Ghost Shell part of a device's effective policy, for the Ghost Shell fixtures (ghost.ts). */
export function ghostPolicyOf(d: DemoDevice) {
  const p = devicePolicy(d);
  return { policy_id: p.policy_id, policy_name: p.policy_name, policy: p.resolved.ghost as GhostPolicyShape };
}
export type GhostPolicyShape = { enabled: boolean; read: string[]; write: string[]; terminal: "system" | "off"; require_code: boolean; notice: "tray" | "none"; hours: number };
const appliedPolicies = (d: DemoDevice) => devicePolicy(d).layers.filter((l) => l.applied && l.kind !== "overrides");

/** Policy rows (`GET /rmm/policies`). Exported so the automation fixtures can reuse them. */
export const policies = () => policyDefs.map((p) => ({
  id: p.id, name: p.name, description: p.description, device_class: p.device_class, parent_id: p.parent_id,
  parent_name: p.parent_id ? policyDef(p.parent_id).name : null, enabled: p.enabled, version: p.version, updated_at: p.updated_at,
  devices: devices.filter((d) => appliedPolicies(d).some((l) => l.policy_id === p.id)).length,
  assignments: folderRows.filter((f) => f.policyIds.includes(p.id)).length,
  global: folderRows[0]!.policyIds.includes(p.id), children: policyDefs.filter((c) => c.parent_id === p.id).length,
}));
/** GET /rmm/policies/{id}: the policy, what it sets, what it inherits, and the folder levels that list it. */
function policyDetail(id: string) {
  const p = policyDefs.find((x) => String(x.id) === id);
  if (!p) throw new DemoError(404, "policy not found", "not_found");
  const parent = p.parent_id ? policyDef(p.parent_id) : null;
  const parentEffective = parent ? policyChainConfig(parent) : undefined;
  const levels = folderRows.filter((f) => f.policyIds.includes(p.id));
  return {
    ...policies().find((x) => x.id === p.id)!, config: p.config, effective: policyChainConfig(p), parent_effective: parentEffective,
    inherited_sections: parentEffective ? Object.keys(parentEffective).filter((k) => !(k in p.config)) : [],
    assignments: levels.map((f) => ({
      folder_id: f.id, kind: f.kind, client_id: f.client_id, folder_name: f.kind === "folder" ? `${f.client_name} › ${f.name}` : f.name,
      position: f.policyIds.indexOf(p.id), level_policies: f.policyIds.length,
    })),
  };
}

/** A GUID that looks real and stays the same for a folder between visits. */
function demoDeployId(id: number): string {
  let x = (id * 2654435761) >>> 0;
  let hex = "";
  while (hex.length < 32) {
    x = (Math.imul(x ^ (x >>> 15), 2246822519) + 0x9e3779b9) >>> 0;
    hex += x.toString(16).padStart(8, "0");
  }
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

const folderList = (clientId: number | null) => folderRows
  .filter((f) => f.kind === "global" || !clientId || f.client_id === clientId)
  .map(({ policyIds, ...f }) => ({
    ...f,
    policies: policyIds.map((id) => {
      const p = policyDef(id);
      return { id: p.id, name: p.name, device_class: p.device_class, enabled: p.enabled };
    }),
    devices: devices.filter((d) => d.folder_id === f.id).length,
  }));

// Saved device searches (Devices > Save as group).
type GroupSeed = { id: number; name: string; description: string | null; filters: Record<string, string>; shared: boolean; created_by: number };
const groupSeeds: GroupSeed[] = [
  { id: 1, name: "Needs a restart", description: "Restart pending after updates.", filters: { reboot_pending: "true" }, shared: true, created_by: PRIYA.id },
  { id: 2, name: "Servers with issues", description: null, filters: { role: "server", health: "attention,unhealthy" }, shared: true, created_by: MARCUS.id },
  { id: 3, name: "Failed patches", description: "Anything a patch run could not finish.", filters: { patches_failed: "true" }, shared: true, created_by: ALEX.id },
  { id: 4, name: "Windows 10 stragglers", description: "Replace before support runs out.", filters: { os: "Windows 10" }, shared: false, created_by: ALEX.id },
];
const groups = groupSeeds.map((g, i) => ({ ...g, created_by_name: userById(g.created_by)?.name ?? null, created_at: daysAgo(80 - i * 15), updated_at: daysAgo(20 - i * 4) }));

// ---------------------------------------------------------------- software

type SoftwareDef = { name: string; publisher: string; version: string; source: "registry" | "choco" | "appx"; package_id: string | null; size_mb: number };
const sw = (name: string, publisher: string, version: string, size_mb: number, source: SoftwareDef["source"] = "registry", package_id: string | null = null): SoftwareDef =>
  ({ name, publisher, version, source, package_id, size_mb });

/** Chocolatey packages with a newer version out. `key` matches the catalog below. As from a real agent, a third-party
 * update has no severity or release date and the category "software"; `category` here is the package catalog's, and
 * `released` only dates when the device found the update. */
const softwareUpdates = [
  { key: "chrome", id: "googlechrome", title: "Google Chrome", old: "143.0.7499.41", new: "143.0.7499.110", category: "Browsers", released: 2 },
  { key: "acrobat", id: "adobereader", title: "Adobe Acrobat Reader", old: "25.001.20937", new: "25.001.20982", category: "Documents", released: 6 },
  { key: "firefox", id: "firefox", title: "Mozilla Firefox", old: "145.0.1", new: "146.0", category: "Browsers", released: 3 },
  { key: "zoom", id: "zoom", title: "Zoom Workplace", old: "6.6.11", new: "6.7.0", category: "Office and collaboration", released: 5 },
  { key: "sevenzip", id: "7zip", title: "7-Zip", old: "25.00", new: "25.01", category: "Utilities", released: 9 },
  { key: "vlc", id: "vlc", title: "VLC media player", old: "3.0.21", new: "3.0.22", category: "Media and graphics", released: 12 },
  { key: "npp", id: "notepadplusplus", title: "Notepad++", old: "8.8.7", new: "8.8.8", category: "Utilities", released: 4 },
];

const catalog: Record<string, SoftwareDef> = {
  edge: sw("Microsoft Edge", "Microsoft Corporation", "143.0.3650.66", 612),
  webview: sw("Microsoft Edge WebView2 Runtime", "Microsoft Corporation", "143.0.3650.66", 598),
  vcredist: sw("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.44.35211", "Microsoft Corporation", "14.44.35211.0", 21),
  agent: sw("IT-Kajigger Agent", "IT-Kajigger", AGENT_VERSION, 14),
  remote: sw("ITKJ Remote", "IT-Kajigger", REMOTE_VERSION, 31),
  m365: sw("Microsoft 365 Apps for business - en-us", "Microsoft Corporation", "16.0.19328.20190", 2870),
  teams: sw("Microsoft Teams", "Microsoft Corporation", "25306.804.4102.7193", 410, "appx", "MSTeams"),
  onedrive: sw("Microsoft OneDrive", "Microsoft Corporation", "25.214.1104.0003", 320),
  chrome: sw("Google Chrome", "Google LLC", "143.0.7499.110", 540, "choco", "googlechrome"),
  acrobat: sw("Adobe Acrobat (64-bit)", "Adobe", "25.001.20982", 1240, "choco", "adobereader"),
  firefox: sw("Mozilla Firefox (x64 en-US)", "Mozilla", "146.0", 245, "choco", "firefox"),
  zoom: sw("Zoom Workplace (64-bit)", "Zoom Communications, Inc.", "6.7.0", 380, "choco", "zoom"),
  sevenzip: sw("7-Zip (x64)", "Igor Pavlov", "25.01", 6, "choco", "7zip"),
  vlc: sw("VLC media player", "VideoLAN", "3.0.22", 168, "choco", "vlc"),
  npp: sw("Notepad++ (64-bit x64)", "Notepad++ Team", "8.8.8", 15, "choco", "notepadplusplus"),
  pwsh: sw("PowerShell 7-x64", "Microsoft Corporation", "7.5.4.0", 260, "choco", "powershell-core"),
  sql: sw("Microsoft SQL Server 2022 (64-bit)", "Microsoft Corporation", "16.0.4215.2", 1980),
  // Client line-of-business software (fictional products).
  ledger: sw("Ledgerline Tax Pro 2026", "Ledgerline Software", "26.4.1180", 1830),
  ledgerDb: sw("Ledgerline Practice Database Server", "Ledgerline Software", "26.4.1180", 640),
  dentaChart: sw("DentaChart Practice Manager", "DentaChart Systems", "11.2.7", 920),
  dentaChartSrv: sw("DentaChart Database Service", "DentaChart Systems", "11.2.7", 510),
  imaging: sw("ClearView Imaging Bridge", "ClearView Dental Imaging", "9.0.3.412", 730),
  dispatch: sw("Bluewater Dispatch Console", "Bluewater Logistics", "4.18.2", 88),
  dispatchSrv: sw("Bluewater Dispatch Server", "Bluewater Logistics", "4.18.2", 120),
  labels: sw("LabelStation Print Client", "LabelStation", "3.2.0", 64),
};

/** Which catalog entries a device has installed. */
function installedKeys(d: DemoDevice): string[] {
  const out = ["edge", "webview", "vcredist", "agent", "remote", "sevenzip"];
  const c = clientCode(d);
  if (isServer(d)) {
    out.push("pwsh", "npp");
    if (shortName(d) === "APP01") out.push("sql", c === "SRA" ? "ledgerDb" : c === "HVD" ? "dentaChartSrv" : "dispatchSrv");
    return out;
  }
  out.push("m365", "teams", "onedrive", "chrome", "acrobat");
  if (hash(d.id, "zoom") % 3 !== 0) out.push("zoom");
  if (hash(d.id, "vlc") % 2 === 0) out.push("vlc");
  if (c === "SRA") out.push("ledger");
  if (c === "HVD") out.push("dentaChart", ...(isLaptop(d) ? [] : ["imaging"]));
  if (c === "BWL") out.push("firefox", "dispatch", ...(isLaptop(d) ? [] : ["labels"]));
  return out;
}

/** The state of a Chocolatey update on a device, or null when the device has no row for it. */
function softwareUpdateState(d: DemoDevice, key: string): { status: string; decided_by: string | null } | null {
  const h = hash(d.id, key);
  switch (key) {
    case "chrome": // an Auto approve rule covers Chrome
      return h % 2 ? { status: "installed", decided_by: "rule" } : { status: "approved", decided_by: "rule" };
    case "acrobat":
      return h % 3 === 0 ? { status: "installed", decided_by: PRIYA.name } : { status: "pending", decided_by: null };
    case "sevenzip":
      return isServer(d) ? { status: "pending", decided_by: null } : { status: "installed", decided_by: "policy" };
    case "npp":
      return { status: "approved", decided_by: MARCUS.name };
    case "zoom":
    case "vlc":
    case "firefox":
      return { status: "pending", decided_by: null };
  }
  return null;
}

export const softwareByDevice = new Map<number, { name: string; version: string | null; publisher: string | null; install_date: string | null; source: string; package_id: string | null; size_bytes: number | null; icon_hash: null }[]>();
for (const d of devices) {
  const rows = installedKeys(d).map((key) => {
    const s = catalog[key]!;
    const upd = softwareUpdates.find((u) => u.key === key);
    const state = upd ? softwareUpdateState(d, key) : null;
    let version = s.version;
    if (key === "agent") version = d.agent_version;
    if (upd && state && state.status !== "installed") version = upd.old;
    const name = key === "sevenzip" ? `7-Zip ${version} (x64)` : s.name;
    const installedDaysAgo = upd && state?.status === "installed" ? 1 + (hash(d.id, key, "i") % 3) : 20 + (hash(d.id, key) % 300);
    return { name, version, publisher: s.publisher, install_date: day(-installedDaysAgo), source: s.source, package_id: s.package_id, size_bytes: Math.round(s.size_mb * MB), icon_hash: null };
  });
  softwareByDevice.set(d.id, rows.sort((a, b) => a.name.localeCompare(b.name)));
}

// ---------------------------------------------------------------- patches

export type PatchRow = {
  id: number; device_id: number; update_id: string; kind: "os" | "software"; kb: string | null; title: string; severity: string; category: string | null;
  current_version: string | null; new_version: string | null; size_bytes: number | null; released_at: string | null; status: string; decided_by: string | null;
  reboot_required: boolean; error: string | null; detected_at: string | null; installed_at: string | null; optional?: boolean;
  /** Installs that failed in a row; a failed update keeps trying, every window for 3 failures and then less often. */
  failed_tries?: number;
  /** When the last install failed, and the earliest time an install window tries it again (null: the next one). */
  last_failed_at?: string | null;
  retry_after?: string | null;
  /** A pending update that waits out its deferral: when it approves itself. */
  auto_approve_at?: string | null;
};
export const patches: PatchRow[] = [];
let patchId = 1000;
const addPatch = (d: DemoDevice, p: Omit<PatchRow, "id" | "device_id">) =>
  patches.push({
    id: ++patchId, device_id: d.id, ...p, failed_tries: p.status === "failed" ? (p.failed_tries ?? 1) : 0,
    last_failed_at: p.status === "failed" ? (p.last_failed_at ?? hoursAgo(13)) : null, retry_after: p.status === "failed" ? (p.retry_after ?? null) : null,
  });

const ymCur = day(-3).slice(0, 7);
const ymPrev = day(-33).slice(0, 7);
type OsFam = "w11" | "w10" | "s2022" | "s2025";
const osFam = (d: DemoDevice): OsFam => (d.os_name.startsWith("Windows 11") ? "w11" : d.os_name.startsWith("Windows 10") ? "w10" : d.os_name.includes("2022") ? "s2022" : "s2025");
const osTitle = (d: DemoDevice) => {
  const f = osFam(d);
  return f === "w11" ? `Windows 11 Version ${d.os_version}` : f === "w10" ? "Windows 10 Version 22H2" : `Microsoft server operating system version ${d.os_version}`;
};
const KB = {
  cur: { w11: "KB5072033", w10: "KB5071546", s2022: "KB5071547", s2025: "KB5072033" },
  prev: { w11: "KB5068861", w10: "KB5068781", s2022: "KB5068787", s2025: "KB5068861" },
  net: { w11: "KB5070962", w10: "KB5070963", s2022: "KB5070964", s2025: "KB5070962" },
};
// Agents report Windows Update's classification by these short keys.
const agentCategory: Record<string, string> = { "Security Updates": "security", "Update Rollups": "rollup", "Definition Updates": "definition", Drivers: "driver", Updates: "update" };
const osPatchFailures: Record<number, string> = {
  [SRA_WS103.id]: "Installation failed (0x800F0922)",
  [HVD_WS101.id]: "Installation failed (0x80073712)",
};

for (const d of devices) {
  const fam = osFam(d);
  const os = osTitle(d);
  const t = d.trait;
  const scanned = d.patch_summary.last_scan_at;
  const osRow = (title: string, kb: string | null, severity: string, category: string, sizeMb: number, released: string, status: string, extra: Partial<PatchRow> = {}) =>
    addPatch(d, {
      update_id: guid(`update:${title}`), kind: "os", kb, title, severity, category: agentCategory[category] ?? category, current_version: null, new_version: null, size_bytes: Math.round(sizeMb * MB),
      released_at: released, status, decided_by: null, reboot_required: category !== "Definition Updates" && category !== "Update Rollups",
      error: null, detected_at: status === "installed" ? null : scanned, installed_at: null, ...extra,
    });

  // Last month's cumulative update: installed everywhere.
  osRow(`${ymPrev} Cumulative Update for ${os} for x64-based Systems (${KB.prev[fam]})`, KB.prev[fam], "critical", "Security Updates", fam === "w10" ? 690 : 860, daysAgo(31), "installed",
    { decided_by: "rule", installed_at: daysAgo(isServer(d) ? 27 : 29 - (d.id % 3)), detected_at: daysAgo(31) });

  // This month's cumulative update.
  const cu = `${ymCur} Cumulative Update for ${os} for x64-based Systems (${KB.cur[fam]})`;
  // The damaged component store fails every night until someone repairs it: after 3 nights the install windows wait 2
  // days (less 12 hours of slack) before trying it again.
  if (osPatchFailures[d.id]) {
    const chronic = d === HVD_WS101;
    const last = hoursAgo(chronic ? 13.8 : 12.8);
    osRow(cu, KB.cur[fam], "critical", "Security Updates", 880, daysAgo(3), "failed", {
      decided_by: "rule", error: osPatchFailures[d.id]!, failed_tries: chronic ? 3 : 1, last_failed_at: last,
      retry_after: chronic ? new Date(Date.parse(last) + 36 * 3600_000).toISOString() : null,
    });
  }
  else if (t === "reboot") osRow(cu, KB.cur[fam], "critical", "Security Updates", 880, daysAgo(3), "installed", { decided_by: "rule", installed_at: hoursAgo(21 + d.id) });
  else if (isServer(d) || !d.online || d.id % 2) osRow(cu, KB.cur[fam], "critical", "Security Updates", 880, daysAgo(3), "approved", { decided_by: "rule" });
  else osRow(cu, KB.cur[fam], "critical", "Security Updates", 880, daysAgo(3), "installed", { decided_by: "rule", installed_at: hoursAgo(26 + d.id) });

  // .NET Framework: important, so it waits for a person on workstations.
  const netTitle = fam === "w10"
    ? `${ymCur} Cumulative Update for .NET Framework 3.5, 4.8 and 4.8.1 for Windows 10 Version 22H2 for x64 (${KB.net[fam]})`
    : fam === "w11"
      ? `${ymCur} Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version ${d.os_version} for x64 (${KB.net[fam]})`
      : `${ymCur} Cumulative Update for .NET Framework 3.5, 4.8 and 4.8.1 for ${os} for x64 (${KB.net[fam]})`;
  if (isServer(d)) osRow(netTitle, KB.net[fam], "important", "Security Updates", 74, daysAgo(3), "approved", { decided_by: "rule" });
  else if (d.id % 3 === 0) osRow(netTitle, KB.net[fam], "important", "Security Updates", 74, daysAgo(3), "approved", { decided_by: PRIYA.name });
  else osRow(netTitle, KB.net[fam], "important", "Security Updates", 74, daysAgo(3), "pending");

  // The optional preview of next month's cumulative update: the workstation policy holds optional updates for a
  // technician, but the front desk's Auto approve rule takes them 3 days after release, so it approves itself then.
  if (!isServer(d) && d.online) {
    const previewKb = `KB${Number(KB.cur[fam].slice(2)) + 7}`;
    osRow(`${ymCur} Cumulative Update Preview for ${os} for x64-based Systems (${previewKb})`, previewKb, "unspecified", "Updates", 910, daysAgo(1), "pending",
      { optional: true, auto_approve_at: daysAgo(1 - 3) });
  }

  // Malicious Software Removal Tool and the Defender platform.
  osRow("Windows Malicious Software Removal Tool x64 - v5.137 (KB890830)", "KB890830", "unspecified", "Update Rollups", 78, daysAgo(3),
    d.id % 2 && d.online ? "installed" : "approved", d.id % 2 && d.online ? { decided_by: "policy", installed_at: hoursAgo(30 + d.id) } : { decided_by: "policy" });
  osRow("Update for Microsoft Defender Antivirus antimalware platform - KB4052623 (Version 4.18.25110.2) - Current Channel (Broad)", "KB4052623", "unspecified",
    "Definition Updates", 14, daysAgo(8), "installed", { decided_by: "policy", installed_at: daysAgo(5 + (d.id % 3)), reboot_required: false });

  // A display driver on the Dell desktops; the clinical PCs block it (imaging software is certified on the current driver).
  if (d.manufacturer === "Dell Inc.") {
    const clinical = d.folder_id === 8;
    osRow("Intel Corporation - Display - 32.0.101.6979", null, "unspecified", "Drivers", 410, daysAgo(14), clinical ? "rejected" : "pending",
      { decided_by: clinical ? "rule" : null, reboot_required: false });
  }

  // Chocolatey updates for what the device has installed. The first device with Notepad++ failed to update it.
  for (const u of softwareUpdates) {
    if (!installedKeys(d).includes(u.key)) continue;
    const state = softwareUpdateState(d, u.key);
    if (!state) continue;
    const failed = u.key === "npp" && !patches.some((p) => p.update_id === u.id);
    addPatch(d, {
      update_id: u.id, kind: "software", kb: null, title: u.title, severity: "unspecified", category: "software",
      current_version: u.old, new_version: u.new, size_bytes: null, released_at: null,
      status: failed ? "failed" : state.status, decided_by: state.decided_by, reboot_required: false,
      error: failed ? "Exit code 1: The process cannot access the file 'C:\\Program Files\\Notepad++\\notepad++.exe' because it is being used by another process." : null,
      detected_at: daysAgo(Math.max(0, u.released - 1)), installed_at: state.status === "installed" ? hoursAgo(18 + (hash(d.id, u.key) % 40)) : null,
    });
  }
}

/** The severity an update counts as (migration 0321): an unrated security update is important, a critical one critical. */
export const ratedSeverity = (p: PatchRow) => (p.kind === "os" && p.severity === "unspecified" && (p.category === "security" ? "important" : p.category === "critical" && "critical")) || p.severity;

const failureCode = (p: PatchRow) => (p.status === "failed" && p.kind === "os" && /0x[0-9A-F]{8}/.exec(p.error ?? "")?.[0]) || "";
const patchRow = (p: PatchRow) => ({
  ...p, rated_severity: ratedSeverity(p), failure_code: failureCode(p) || null, cause: updateCauses[failureCode(p)], ...deviceRef(devById(p.device_id)!),
});

/** Causes of the failed Windows updates, in the server's words (server/internal/rmm/update_causes.go). */
const updateCauses: Record<string, Record<string, unknown>> = {
  "0x800F0922": {
    key: "unknown", title: "This error code has more than one cause.", confidence: "unknown",
    detail: "Microsoft names two: the device could not reach the update servers, or the system partition is too full.",
    next: "Restart the device and try again. If it fails again, the details on the device's Patching tab can help to find out why.", repairs: ["restart"],
  },
  "0x80073712": { key: "component_store", title: "Windows' own files are damaged.", confidence: "likely", next: "Repair the system files, then try again.", repairs: ["repair_system_files"] },
};

function updateFailures(d: DemoDevice) {
  const items = patches.filter((p) => p.device_id === d.id && p.status === "failed" && p.kind === "os").map((p) => {
    const code = failureCode(p);
    return {
      id: p.id, update_id: p.update_id, kb: p.kb, title: p.title, status: p.status, error: p.error, code, failed_at: p.last_failed_at, times: p.failed_tries ?? 1, retry_after: p.retry_after,
      cause: updateCauses[code]!, evidence: { free_bytes: d.metrics?.volumes[0]?.free }, repairs_did_not_help: false,
      // The chronic one was reset by hand yesterday, which was not its problem.
      repairs: d !== HVD_WS101 ? [] : [{
        id: 1, update_id: p.update_id, title: p.title, repair: "reset_update_files", source: "manual", by: PRIYA.name, status: "success", job_id: null, install_job_id: null,
        created_at: hoursAgo(16), finished_at: hoursAgo(15.9),
      }],
    };
  });
  return { items, total: items.length, repair_blocked: d.online ? "" : "The device is offline.", active_repair: null };
}

/** One row per update across devices, as the Patching page lists them. */
function patchUpdates(rows: PatchRow[]) {
  const groupsByKey = new Map<string, PatchRow[]>();
  for (const p of rows) {
    const key = `${p.kind}:${p.update_id}`;
    groupsByKey.set(key, [...(groupsByKey.get(key) ?? []), p]);
  }
  const sevRank = ["critical", "important", "moderate", "low", "unspecified"];
  return [...groupsByKey.values()].map((g) => {
    const f = g[0]!;
    const count = (s: string) => g.filter((p) => p.status === s).length;
    const waiting = g.filter((p) => p.status === "pending" && p.auto_approve_at).map((p) => p.auto_approve_at!).sort();
    return {
      kind: f.kind, update_id: f.update_id, kb: f.kb, title: f.title, severity: f.severity, rated_severity: ratedSeverity(f), category: f.category, optional: g.some((p) => !!p.optional),
      new_version: f.new_version, released_at: f.released_at,
      devices: g.length, pending: count("pending"), approved: count("approved"), rejected: count("rejected"), installed: count("installed"), failed: count("failed"),
      waiting: waiting.length, auto_approve_from: waiting[0] ?? null, auto_approve_until: waiting[waiting.length - 1] ?? null,
    };
  }).sort((a, b) => sevRank.indexOf(a.rated_severity) - sevRank.indexOf(b.rated_severity) || a.title.localeCompare(b.title));
}

// Patching > Auto approve and Blocked.
type PatchRuleRow = {
  id: number; action: string; match_type: string; match: string; kind: string | null; kb: string | null; title: string | null; global: boolean; note: string | null;
  policies: { id: number; name: string }[]; created_by: number; created_at: string; updated_at: string; created_by_name: string | null;
  optional: boolean; defer_days: number | null;
};
const patchRules: PatchRuleRow[] = [
  { id: 1, action: "approve", match_type: "severity", match: "critical", kind: "os", kb: null, title: null, global: true, note: "Security fixes go out with the next install window.", policies: [], created_by: ALEX.id, created_at: daysAgo(160) },
  { id: 2, action: "approve", match_type: "update", match: "googlechrome", kind: "software", kb: null, title: "Google Chrome", global: true, note: null, policies: [], created_by: PRIYA.id, created_at: daysAgo(95) },
  { id: 3, action: "approve", match_type: "update", match: "kb890830", kind: "os", kb: "KB890830", title: "Windows Malicious Software Removal Tool x64", global: true, note: null, policies: [], created_by: MARCUS.id, created_at: daysAgo(70) },
  {
    id: 4, action: "reject", match_type: "update", match: guid("update:Intel Corporation - Display - 32.0.101.6979"), kind: "os", kb: null, title: "Intel Corporation - Display - 32.0.101.6979",
    global: false, note: "The imaging bridge is certified on the current display driver only.", policies: [{ id: 4, name: "Clinical workstations" }], created_by: MARCUS.id, created_at: daysAgo(12),
  },
  {
    id: 5, action: "approve", match_type: "category", match: "security:important+", kind: "os", kb: null, title: null, global: false, defer_days: 0,
    note: "Servers take important and critical security fixes in the next Sunday window.", policies: [{ id: 3, name: "Windows servers" }], created_by: ALEX.id, created_at: daysAgo(6),
  },
  {
    id: 6, action: "approve", match_type: "category", match: "updates", kind: "os", kb: null, title: null, global: false, optional: true, defer_days: 3,
    note: "The front desk PCs try next month's fixes early.", policies: [{ id: 2, name: "Windows workstations" }], created_by: PRIYA.id, created_at: daysAgo(3),
  },
].map((r) => ({ optional: false, defer_days: null, ...r, updated_at: r.created_at, created_by_name: userById(r.created_by)?.name ?? null }));

// ---------------------------------------------------------------- threats

export type ThreatRow = {
  id: number; device_id: number; threat_key: string; name: string; severity: string; category: string | null; status: string; resources: string[] | null;
  process_name: string | null; user_name: string | null; action: string | null; detected_at: string | null; resolved_at: string | null;
};
const userOf = (d: DemoDevice) => d.last_user?.split("\\")[1] ?? "user";
export const threats: ThreatRow[] = [
  {
    id: 1, device_id: SRA_LT201.id, threat_key: "2147735503", name: "Trojan:Win32/Wacatac.H!ml", severity: "severe", category: "Trojan", status: "active",
    resources: [`file:C:\\Users\\${userOf(SRA_LT201)}\\Downloads\\Statement_Nov_2026.pdf.exe`], process_name: "msedge.exe", user_name: SRA_LT201.last_user,
    action: null, detected_at: minutesAgo(41), resolved_at: null,
  },
  {
    id: 2, device_id: HVD_WS102.id, threat_key: "2147814523", name: "PUA:Win32/OfferCore", severity: "low", category: "Potentially unwanted software", status: "quarantined",
    resources: [`file:C:\\Users\\${userOf(HVD_WS102)}\\Downloads\\PDFConverterSetup.exe`], process_name: "chrome.exe", user_name: HVD_WS102.last_user,
    action: "quarantine", detected_at: daysAgo(2.1), resolved_at: daysAgo(2.1),
  },
  {
    id: 3, device_id: BWL_LT201.id, threat_key: "2147727392", name: "TrojanDownloader:O97M/Donoff.SBR!MTB", severity: "high", category: "Trojan downloader", status: "removed",
    resources: [`file:C:\\Users\\${userOf(BWL_LT201)}\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\X7Q2M1ZP\\Remittance advice 1187.docm`],
    process_name: "OUTLOOK.EXE", user_name: BWL_LT201.last_user, action: "remove", detected_at: daysAgo(4.3), resolved_at: daysAgo(4.3),
  },
  {
    id: 4, device_id: SRA_WS101.id, threat_key: "2147760253", name: "PUA:Win32/Presenoker", severity: "low", category: "Potentially unwanted software", status: "quarantined",
    resources: [`file:C:\\Users\\${userOf(SRA_WS101)}\\AppData\\Local\\Temp\\setup_helper.exe`], process_name: "explorer.exe", user_name: SRA_WS101.last_user,
    action: "quarantine", detected_at: daysAgo(9), resolved_at: daysAgo(9),
  },
  {
    id: 5, device_id: HVD_LT201.id, threat_key: "2147793361", name: "Trojan:HTML/Phish.AMQ!MTB", severity: "severe", category: "Phishing", status: "removed",
    resources: [`file:C:\\Users\\${userOf(HVD_LT201)}\\Downloads\\SharedDocument_Review.html`], process_name: "msedge.exe", user_name: HVD_LT201.last_user,
    action: "remove", detected_at: daysAgo(16), resolved_at: daysAgo(16),
  },
];
const threatRow = (t: ThreatRow) => {
  const d = devById(t.device_id)!;
  return { ...t, ...deviceRef(d), isolation_actual: d.isolation_actual };
};

// ---------------------------------------------------------------- alerts

export type AlertRow = {
  id: number; device_id: number | null; client_id: number | null; condition_key: string; kind: string; severity: string; title: string; message: string | null;
  data: Record<string, unknown> | null; ticket_id: number | null; status: "open" | "acknowledged" | "resolved"; triggered_at: string;
  acknowledged_at: string | null; acknowledged_by: number | null; resolved_at: string | null;
};
let alertId = 300;
function alert(d: DemoDevice | null, kind: string, key: string, severity: string, title: string, message: string, triggered: string,
  state: { acked?: [number, string]; resolved?: string; clientId?: number; data?: Record<string, unknown> } = {}): AlertRow {
  return {
    id: ++alertId, device_id: d?.id ?? null, client_id: d?.client_id ?? state.clientId ?? null, condition_key: key, kind, severity, title, message, data: state.data ?? null,
    ticket_id: null, status: state.resolved ? "resolved" : state.acked ? "acknowledged" : "open", triggered_at: triggered,
    acknowledged_at: state.acked?.[1] ?? null, acknowledged_by: state.acked?.[0] ?? null, resolved_at: state.resolved ?? null,
  };
}
/** An Update failed alert at Important and above, listing the device's failed Windows updates as the server does. */
function patchFailedAlert(d: DemoDevice, severity: string, triggered: string, state: { acked?: [number, string] } = {}): AlertRow {
  const failed = patches.filter((p) => p.device_id === d.id && p.status === "failed" && p.kind === "os");
  const updates = failed.map((p) => ({ id: p.id, kind: p.kind, update_id: p.update_id, kb: p.kb ?? undefined, title: p.title, severity: p.severity, error: p.error ?? undefined }));
  const lines = updates.map((u) => `\n- ${u.title}${u.error ? `: ${u.error}` : ""}`).join("");
  const message = `${updates.length === 1 ? "1 update" : `${updates.length} updates`} failed to install:${lines}`;
  return alert(d, "patch_failed", "cond:patch-failed", severity, "Update failed to install", message, triggered, { ...state, data: { updates } });
}

const fsVolume = SRA_FS01.metrics!.volumes[0]!;
const fsFree = `Volume C: has ${(fsVolume.free / GB).toFixed(1)} GB free (${Math.round((fsVolume.free / fsVolume.total) * 100)}%)`;

export const alerts: AlertRow[] = [
  // Resolved history (oldest first).
  alert(BWL_DC01, "uptime", "cond:uptime", "minor", "Up for more than 45 days", "Device has been up for 46 days (threshold 45)", daysAgo(9), { resolved: daysAgo(6) }),
  alert(SRA_APP01, "offline", "offline", "critical", "Server offline", "SRA-APP01 has not checked in for 12 minutes", daysAgo(5.1), { resolved: daysAgo(5.09), acked: [MARCUS.id, daysAgo(5.095)] }),
  alert(BWL_LT201, "threat", "threat", "critical", "Active threat: TrojanDownloader:O97M/Donoff.SBR!MTB", "Microsoft Defender reports threats that have not been remediated.", daysAgo(4.3), { resolved: daysAgo(4.29) }),
  alert(named("BWL-FS01"), "disk_free", "cond:disk-low", "major", "Low disk space", "Volume C: has 152.4 GB free (8%)", daysAgo(3.6), { acked: [JORDAN.id, daysAgo(3.5)], resolved: daysAgo(3), data: { volume: "C:" } }),
  alert(HVD_WS102, "threat", "threat", "critical", "Active threat: PUA:Win32/OfferCore", "Microsoft Defender reports threats that have not been remediated.", daysAgo(2.1), { resolved: daysAgo(2.09) }),
  alert(SRA_DC01, "cpu", "cond:cpu-high", "moderate", "CPU above 85%", "CPU usage is 93% (threshold 85%) for 15 minutes", hoursAgo(31), { resolved: hoursAgo(30) }),
  // Open and acknowledged.
  patchFailedAlert(SRA_WS103, "minor", hoursAgo(12.8), { acked: [PRIYA.id, hoursAgo(11)] }),
  patchFailedAlert(HVD_WS101, "minor", hoursAgo(13.8)),
  alert(SRA_WS102, "reboot_pending", "cond:reboot-pending", "minor", "Restart pending", "A restart is pending", hoursAgo(22 + SRA_WS102.id - 24)),
  alert(BWL_LT202, "reboot_pending", "cond:reboot-pending", "minor", "Restart pending", "A restart is pending", hoursAgo(22 + BWL_LT202.id - 24)),
  alert(SRA_FS01, "disk_free", "cond:disk-low", "major", "Low disk space", fsFree, hoursAgo(5), { acked: [MARCUS.id, hoursAgo(4)], data: { volume: "C:" } }),
  alert(null, "backup", "backup:3", "major", "Backup failed: Offsite copy of BWL-FS01", "Job finished with errors: 2 files could not be read because they were in use.", hoursAgo(7),
    { clientId: BWL_FS01.client_id, data: { backup_monitor_id: 3 } }),
  alert(HVD_LT202, "av_health", "cond:av-health", "major", "Antivirus protection is off", "Real-time protection is turned off", hoursAgo(3)),
  alert(HVD_APP01, "memory", "cond:memory-high", "moderate", "Memory above 90%", "Memory usage is 91% (threshold 90%) for 15 minutes", minutesAgo(95)),
  alert(HVD_APP01, "cpu", "cond:cpu-high", "moderate", "CPU above 85%", "CPU usage is 87% (threshold 85%) for 15 minutes", minutesAgo(70)),
  alert(BWL_WS102, "enroll_claim", "enroll_claim", "moderate", "A computer wants to connect as this device",
    `An agent enrolled as this device but did not prove that it holds the device's key. That is normal after the agent was reinstalled or Windows was reset. It gets nothing until a technician accepts or rejects it on the device's page, and the device is unchanged.\n${BWL_WS102.hostname} from ${BWL_WS102.public_ip}. Same: host name, serial number, model, Windows version, internet address. Different: domain (WORKGROUP, was ${BWL_WS102.domain}).`,
    minutesAgo(48)),
  alert(SRA_LT201, "threat", "threat", "critical", "Active threat: Trojan:Win32/Wacatac.H!ml", "Microsoft Defender reports threats that have not been remediated.", minutesAgo(40)),
];

const severityRank: Record<string, number> = { critical: 0, major: 1, moderate: 2, minor: 3 };
function alertRow(a: AlertRow) {
  const d = devById(a.device_id);
  return {
    ...a, device_name: d?.hostname ?? null, device_online: d ? d.online : null, client_name: clients.find((c) => c.id === a.client_id)?.name ?? null,
    ticket_number: null, acknowledged_by_name: userById(a.acknowledged_by)?.name ?? null,
  };
}

// ---------------------------------------------------------------- jobs

export type JobRow = {
  id: number; device_id: number; kind: string; name: string; status: string; source: string; script_id: number | null; run_as: string; created_at: string;
  sent_at: string | null; started_at: string | null; finished_at: string | null; exit_code: number | null; error: string | null; timeout_seconds: number;
  created_by: number | null; output: string; result: Record<string, unknown> | null; payload: Record<string, unknown> | null;
};
export const jobs: JobRow[] = [];
let jobId = 4000;
function job(d: DemoDevice, kind: string, name: string, status: string, source: string, created: string, seconds: number,
  opts: Partial<Pick<JobRow, "output" | "error" | "exit_code" | "result" | "payload" | "script_id" | "run_as">> & { by?: number } = {}) {
  const queued = status === "queued";
  const started = queued ? null : after(created, 2);
  const final = !["queued", "sent", "running"].includes(status);
  const row: JobRow = {
    id: ++jobId, device_id: d.id, kind, name, status, source, script_id: opts.script_id ?? null, run_as: opts.run_as ?? "system", created_at: created,
    sent_at: queued ? null : after(created, 1), started_at: started, finished_at: final && started ? after(started, seconds) : null,
    exit_code: opts.exit_code ?? (final ? (status === "success" ? 0 : 1) : null), error: opts.error ?? null, timeout_seconds: kind === "script" ? 300 : 3600,
    created_by: opts.by ?? null, output: opts.output ?? "", result: opts.result ?? null, payload: opts.payload ?? null,
  };
  jobs.push(row);
  return row;
}

// Daily update scans on every device (policy).
for (const d of devices) {
  for (const n of [1, 0]) {
    const when = d.online ? hoursAgo(3 + (d.id % 6) + n * 24) : daysAgo(1 + n + 0.1);
    const pending = patches.filter((p) => p.device_id === d.id && p.status !== "installed");
    job(d, "patch_scan", "Scan for updates", "success", "policy", when, 40 + (d.id % 50), {
      output: `Searching for Windows updates…\nFound ${pending.filter((p) => p.kind === "os").length} applicable updates.\nChecking Chocolatey packages…\n` +
        `${pending.filter((p) => p.kind === "software").length} packages are outdated.\nReported to the server.`,
    });
  }
}
// Policy install runs, including the two that failed.
for (const d of [SRA_WS103, HVD_WS101]) {
  const failure = patches.find((p) => p.device_id === d.id && p.status === "failed")!;
  job(d, "patch_install", "Install Windows updates", "failed", "schedule", hoursAgo(d === SRA_WS103 ? 13.2 : 14.2), 1260, {
    error: "1 of 2 updates failed",
    output: `Downloading 2 updates…\nInstalling ${failure.title}…\n  Failed: ${failure.error}\nInstalling Windows Malicious Software Removal Tool x64 - v5.137 (KB890830)…\n  Installed.\n`,
    result: { updates: [{ update_id: failure.update_id, status: "failed", error: failure.error }] },
  });
}
for (const d of [SRA_WS102, BWL_LT202]) {
  job(d, "patch_install", "Install Windows updates", "success", "schedule", hoursAgo(22 + d.id), 1430, {
    output: `Downloading 2 updates…\nInstalling ${ymCur} Cumulative Update…\n  Installed. A restart is required to finish.\nInstalling Windows Malicious Software Removal Tool x64 - v5.137 (KB890830)…\n  Installed.\nThe user postponed the restart.`,
  });
}
// Scripts and actions technicians ran.
job(SRA_FS01, "script", "Disk usage report", "success", "manual", hoursAgo(4.2), 48, {
  by: MARCUS.id, script_id: 5,
  output: "Largest folders on C:\n\n  Size (GB)  Path\n  ---------  ----\n     812.4  C:\\Shares\\Clients\n     506.9  C:\\Shares\\Scans\n     214.7  C:\\Shares\\Archive\\2019-2022\n" +
    "     148.2  C:\\Windows\n      61.0  C:\\Shares\\Templates\n\nScans older than 3 years: 388.1 GB in 41,227 files.",
});
job(HVD_APP01, "script", "Top processes by CPU", "success", "manual", hoursAgo(1.1), 6, {
  by: MARCUS.id, script_id: 7,
  output: "  CPU %  Memory (MB)  Process\n  -----  -----------  -------\n   61.4      9,842.0  DentaChart.DbService.exe\n   12.8      1,204.5  sqlservr.exe\n" +
    "    4.1        612.3  MsMpEng.exe\n    2.0        188.9  svchost.exe (netsvcs)\n    1.2         96.4  kajigger-agent.exe",
});
job(HVD_APP01, "script", "Restart DentaChart database service", "success", "manual", minutesAgo(52), 31, {
  by: PRIYA.id, script_id: 8, output: "Stopping DentaChart Database Service…\nService stopped.\nStarting DentaChart Database Service…\nService is running.",
});
job(SRA_LT201, "av_update", "Update definitions", "success", "manual", minutesAgo(33), 24, {
  by: PRIYA.id, output: "Security intelligence updated from 1.443.497.0 to 1.443.512.0.",
});
job(SRA_LT201, "av_scan", "Antivirus full scan", "running", "manual", minutesAgo(31), 0, {
  by: PRIYA.id, payload: { scan_type: "full" }, output: "Full scan started.\nScanning C:\\…\n",
});
job(BWL_WS102, "script", "Clear Windows Update cache", "queued", "manual", hoursAgo(3), 0, { by: JORDAN.id, script_id: 9 });
job(HVD_LT202, "av_scan", "Antivirus quick scan", "success", "manual", hoursAgo(2.6), 312, {
  by: PRIYA.id, payload: { scan_type: "quick" }, output: "Quick scan started.\nQuick scan finished. No threats found.\nNote: real-time protection is off on this device.",
});
job(SRA_WS102, "script", "Reset Outlook profile cache", "success", "manual", hoursAgo(5.3), 14, {
  by: PRIYA.id, script_id: 10, run_as: "user", output: "Closed Outlook.\nRenamed the offline cache to Outlook.ost.bak.\nOutlook rebuilds the cache when it opens.",
});
job(BWL_LT201, "software_upgrade", "Install third-party updates", "success", "manual", hoursAgo(20), 96, {
  by: JORDAN.id, payload: { packages: ["firefox"] }, output: "Chocolatey v2.5.1\nUpgrading the following packages:\nfirefox\nfirefox v146.0 [Approved]\nThe upgrade of firefox was successful.",
});
job(SRA_APP01, "reboot", "Restart", "success", "manual", daysAgo(5.11), 4, { by: MARCUS.id, output: "Restart scheduled in 0 seconds." });
for (const d of devices.filter((x) => !isServer(x) && x.online).slice(0, 9)) {
  job(d, "script", "Clear temp files", "success", "policy", daysAgo(6 - (d.id % 3) * 0.01), 22 + (d.id % 30), {
    script_id: 3, output: `Removed ${120 + (hash(d.id, "tmp") % 900)} files (${(0.3 + frac(d.id, "tmp") * 2.4).toFixed(1)} GB) from temp folders and the Windows Update download cache.`,
  });
}
const jobRow = (j: JobRow) => {
  const d = devById(j.device_id)!;
  const { created_by, output, result, payload, ...rest } = j;
  return { ...rest, device_name: d.hostname, client_id: d.client_id, client_name: d.client_name, created_by_name: userById(created_by)?.name ?? null };
};
const ACTIVE_JOB = ["queued", "sent", "running"];

// ---------------------------------------------------------------- remote sessions

type SessionRow = {
  id: string; device_id: number; user_id: number; mode: "unattended" | "prompt"; reason: string | null; status: string; error: string | null; created_at: string;
  armed_at: string | null; launched_at: string | null; connected_at: string | null; ended_at: string | null; peer_ip: string | null; peer_name: string | null;
  guest_link_id?: string; ends_at?: string;
};
function session(d: DemoDevice, user: { id: number }, mode: SessionRow["mode"], reason: string | null, status: string, created: string, minutes: number, error: string | null = null): SessionRow {
  const connected = status === "ended" ? after(created, 35) : null;
  return {
    id: guid(`session:${d.id}:${created}`), device_id: d.id, user_id: user.id, mode, reason, status, error, created_at: created, armed_at: after(created, 3),
    launched_at: after(created, 6), connected_at: connected, ended_at: status === "expired" || status === "failed" ? after(created, 120) : connected ? after(connected, minutes * 60) : null,
    peer_ip: connected ? `192.0.2.${200 + user.id}` : null, peer_name: connected ? `BRIGHTLINE-${user.id === 1 ? "AM" : user.id === 2 ? "PS" : user.id === 3 ? "ML" : "JE"}01` : null,
  };
}
// Its connection dropped a minute before the demo loaded: Reconnecting for the 3 minutes the viewer keeps trying.
const dropped = session(BWL_WS101, MARCUS, "unattended", "Scanner software update", "ended", minutesAgo(17.6), 16);
const outlookHelp = session(SRA_WS102, PRIYA, "prompt", "Outlook keeps asking for the password", "ended", hoursAgo(5.4), 22);
const sessions: SessionRow[] = [
  dropped,
  outlookHelp,
  session(HVD_WS101, MARCUS, "unattended", "Imaging bridge does not detect the sensor", "ended", hoursAgo(19), 41),
  session(BWL_LT202, JORDAN, "prompt", "Printer mapping for the new dispatch office", "failed", hoursAgo(26), 0, "The signed-in user declined the request."),
  session(SRA_DC01, ALEX, "unattended", "Check replication after the update", "ended", daysAgo(2.2), 12),
  session(HVD_LT201, PRIYA, "prompt", null, "expired", daysAgo(2.6), 0),
  session(BWL_WS101, JORDAN, "unattended", "Label printer driver", "ended", daysAgo(3.3), 18),
  session(SRA_LT201, PRIYA, "prompt", "VPN does not connect from home", "ended", daysAgo(6.2), 27),
];
// Guest links (docs/remote-access.md "Guest access"): a vendor's support connected to the imaging PC now, a payroll
// vendor's link not used yet, and one that was used two days ago. Fictional vendors.
type GuestLinkRow = {
  id: string; device_id: number; created_by: number; guest_name: string; guest_org: string | null; guest_email: string | null; reason: string;
  message: string | null; device_label: string; access: "prompt" | "unattended"; control: boolean; clipboard: boolean; file_transfer: boolean; audio: boolean;
  session_minutes: number; max_sessions: number | null; sessions_used: number; expires_at: string; withdrawn_at: string | null; opened_count: number;
  first_opened_at: string | null; last_opened_at: string | null; last_opened_ip: string | null; created_at: string;
};
const imagingGuest: GuestLinkRow = {
  id: guid("guest:imaging"), device_id: HVD_WS101.id, created_by: MARCUS.id, guest_name: "Sam Ortiz", guest_org: "Clearview Imaging", guest_email: "support@clearview-imaging.example",
  reason: "Sensor driver update after the imaging bridge upgrade", message: "Thanks for looking at this. Dr. Hale's office is expecting you around 2 PM.",
  device_label: "Operatory 1 PC", access: "prompt", control: true, clipboard: true, file_transfer: true, audio: false, session_minutes: 180, max_sessions: null,
  sessions_used: 1, expires_at: hoursAgo(-20), withdrawn_at: null, opened_count: 2, first_opened_at: hoursAgo(1.2), last_opened_at: minutesAgo(27),
  last_opened_ip: "198.51.100.23", created_at: hoursAgo(4),
};
const guestLinks: GuestLinkRow[] = [
  imagingGuest,
  {
    id: guid("guest:payroll"), device_id: SRA_WS102.id, created_by: PRIYA.id, guest_name: "Dana Kim", guest_org: "Ledgerline Payroll", guest_email: null,
    reason: "Payroll export fails after the year-end update", message: null, device_label: "SRA-WS-102", access: "unattended", control: true, clipboard: false,
    file_transfer: false, audio: false, session_minutes: 60, max_sessions: 1, sessions_used: 0, expires_at: hoursAgo(-18), withdrawn_at: null, opened_count: 0,
    first_opened_at: null, last_opened_at: null, last_opened_ip: null, created_at: hoursAgo(6),
  },
  {
    id: guid("guest:dispatch"), device_id: BWL_LT202.id, created_by: JORDAN.id, guest_name: "Chris Patel", guest_org: "Routewise Dispatch", guest_email: null,
    reason: "Dispatch board training", message: null, device_label: "BWL-LT-202", access: "prompt", control: false, clipboard: false, file_transfer: false, audio: true,
    session_minutes: 180, max_sessions: 1, sessions_used: 1, expires_at: daysAgo(1.5), withdrawn_at: null, opened_count: 1, first_opened_at: daysAgo(2.1),
    last_opened_at: daysAgo(2.1), last_opened_ip: "203.0.113.88", created_at: daysAgo(2.4),
  },
];
// The imaging vendor's session: connected 25 minutes ago, 3 hours long.
const guestSession: SessionRow = {
  id: guid("session:guest:imaging"), device_id: HVD_WS101.id, user_id: 0, mode: "prompt", reason: imagingGuest.reason, status: "connected", error: null,
  created_at: minutesAgo(26), armed_at: minutesAgo(25.9), launched_at: minutesAgo(25.8), connected_at: minutesAgo(25), ended_at: null,
  peer_ip: "198.51.100.23", peer_name: "CLEARVIEW-SUP7", guest_link_id: imagingGuest.id, ends_at: after(minutesAgo(26), 180 * 60),
};
sessions.unshift(guestSession);
const guestLinkRow = (l: GuestLinkRow) => {
  const d = devById(l.device_id)!;
  const live = sessions.find((s) => s.guest_link_id === l.id && ["arming", "armed", "launched", "connected"].includes(s.status));
  const state = l.withdrawn_at ? "withdrawn" : Date.parse(l.expires_at) <= Date.now() ? "expired" : l.max_sessions !== null && l.sessions_used >= l.max_sessions ? "used" : "active";
  return {
    ...l, device_name: d.hostname, client_id: d.client_id, client_name: d.client_name, created_by_name: userById(l.created_by)?.name ?? "", created_via: "technician",
    withdrawn_by_name: null, withdrawn_reason: null, state,
    live_session: live ? { id: live.id, status: live.status, mode: live.mode, connected_at: live.connected_at, ends_at: live.ends_at, peer_ip: live.peer_ip, reconnecting: false } : null,
  };
};
const chats: Record<string, { sender: "technician" | "user"; sender_name: string; body: string; offset: number }[]> = {
  [outlookHelp.id]: [
    { sender: "technician", sender_name: PRIYA.name, body: "Hi, this is Priya from Brightline IT. I'm connected now and will look at Outlook.", offset: 40 },
    { sender: "user", sender_name: SRA_WS102.last_user!, body: "Thanks! It pops up every few minutes.", offset: 75 },
    { sender: "technician", sender_name: PRIYA.name, body: "All set. I reset the cached profile, so Outlook may take a minute to open the first time.", offset: 1260 },
  ],
};
const sessionRow = (s: SessionRow) => {
  const d = devById(s.device_id)!;
  return {
    ...s, device_name: d.hostname, client_id: d.client_id, client_name: d.client_name, user_name: userById(s.user_id)?.name ?? null,
    guest: s.guest_link_id ? (({ guest_name, guest_org, created_by }) => ({ name: guest_name, org: guest_org, invited_by: userById(created_by)?.name ?? "" }))(guestLinks.find((l) => l.id === s.guest_link_id)!) : null,
    chat_count: chats[s.id]?.length ?? 0, no_answer: false,
    reconnecting: s === dropped && !!s.ended_at && Date.now() - Date.parse(s.ended_at) < 3 * 60_000,
  };
};

// Remote support with a code (docs/remote-access.md "Remote support"): someone at Harborview Dental waiting on her home
// computer, a code sent ahead that nobody has entered yet, and yesterday's session on a Brightwell laptop. Fictional people.
type SupportRow = {
  id: string; state: string; code_digits: 6 | 9; code_expires_at: string; created_by: number; created_at: string; client_id: number; note: string | null;
  for_name: string | null; person_name: string | null; computer_name: string | null; windows_user: string | null; os: string | null; entered_at: string | null;
  entered_ip: string | null; connected_at: string | null; ended_at: string | null; end_reason: string | null; tech: number | null;
};
const supportRequests: SupportRow[] = [
  {
    id: guid("support:waiting"), state: "waiting", code_digits: 9, code_expires_at: hoursAgo(-21), created_by: PRIYA.id, created_at: hoursAgo(3), client_id: HVD_WS101.client_id,
    note: "Home computer cannot open the patient portal", for_name: "Linda Osei", person_name: "Linda Osei", computer_name: "LINDA-HOMEPC", windows_user: "linda",
    os: "Windows 11 Home", entered_at: minutesAgo(3), entered_ip: "198.51.100.61", connected_at: null, ended_at: null, end_reason: null, tech: null,
  },
  {
    id: guid("support:code"), state: "code", code_digits: 9, code_expires_at: hoursAgo(-22), created_by: MARCUS.id, created_at: hoursAgo(2), client_id: SRA_WS102.client_id,
    note: "Scanner setup at home", for_name: "Ray Duncan", person_name: null, computer_name: null, windows_user: null, os: null, entered_at: null, entered_ip: null,
    connected_at: null, ended_at: null, end_reason: null, tech: null,
  },
  {
    id: guid("support:ended"), state: "ended", code_digits: 6, code_expires_at: hoursAgo(25), created_by: JORDAN.id, created_at: hoursAgo(26.5), client_id: BWL_LT202.client_id,
    note: "Personal laptop for the dispatch board", for_name: "Tom Becker", person_name: "Tom Becker", computer_name: "TBECKER-LAPTOP", windows_user: "tom",
    os: "Windows 11 Pro", entered_at: hoursAgo(26.2), entered_ip: "203.0.113.140", connected_at: hoursAgo(26.1), ended_at: hoursAgo(25.8),
    end_reason: `${JORDAN.name} ended the support session.`, tech: JORDAN.id,
  },
];
const supportSessions = supportRequests.filter((r) => r.connected_at).map((r) => ({
  id: guid(`session:${r.id}`), device_id: null, user_id: r.tech!, mode: "prompt" as const, reason: r.note, status: "ended", error: r.end_reason, created_at: after(r.connected_at!, -40),
  armed_at: after(r.connected_at!, -39), launched_at: after(r.connected_at!, -38), connected_at: r.connected_at, ended_at: r.ended_at, peer_ip: "192.0.2.204",
  peer_name: "BRIGHTLINE-JE01", support_request_id: r.id, ends_at: after(r.connected_at!, 240 * 60), request: r,
}));
const supportRow = (r: SupportRow) => ({
  ...r, created_by_name: userById(r.created_by)?.name ?? "", client_name: clients.find((c) => c.id === r.client_id)?.name ?? null, ticket_id: null, ticket_number: null,
  ticket_subject: null, app_version: r.person_name ? REMOTE_VERSION : null, entered_count: r.person_name ? 1 : 0, app_ready: r.state === "waiting",
  last_seen_at: r.state === "waiting" ? minutesAgo(0.05) : null, wait_until: r.state === "waiting" ? after(r.entered_at!, 30 * 60) : null,
  ended_by_name: r.tech ? userById(r.tech)?.name ?? null : null, reused_at: null, reused_ip: null, reused_name: null, name_differs: false, code_expired: false,
  live_session: null,
});
const supportSessionRow = (s: (typeof supportSessions)[number]) => {
  const { request: r, ...rest } = s;
  return {
    ...rest, device_name: r.computer_name, client_id: r.client_id, client_name: clients.find((c) => c.id === r.client_id)?.name ?? null,
    user_name: userById(s.user_id)?.name ?? null, guest: null, chat_count: 0, no_answer: false, reconnecting: false,
    support: { person_name: r.person_name, computer_name: r.computer_name, os: r.os, entered_ip: r.entered_ip, code_by: userById(r.created_by)?.name ?? null, state: r.state, ticket_id: null },
  };
};

// ---------------------------------------------------------------- BitLocker

/**
 * Desktops and laptops have BitLocker on, except: the old Windows 10 desktop SRA-WS-103 and the offline BWL-WS-102 (both
 * ready to turn on; the offline one's request would wait in the queue), HVD-LT-201 (Windows encrypted it but has not
 * protected it yet, also ready), BWL-LT-201 (being encrypted), and BWL-LT-202 (protection suspended by an update that
 * waits for a restart). Servers are virtual machines without a TPM, so BitLocker cannot be turned on there.
 */
type BitLockerState = "protected" | "ready" | "waiting" | "suspended" | "encrypting" | "no_tpm" | "tpm_off" | "secure_boot_off";
// The servers have no TPM; two workstations wait on a firmware setting, so the Not ready view has workstations too.
export const bitlockerState = (d: DemoDevice): BitLockerState =>
  isServer(d) ? "no_tpm" : d === SRA_WS103 || d === BWL_WS102 ? "ready" : d === HVD_LT201 ? "waiting" : d === BWL_LT201 ? "encrypting"
    : d === BWL_LT202 ? "suspended" : d === SRA_WS101 ? "tpm_off" : d === HVD_WS102 ? "secure_boot_off" : "protected";
const encrypted = (d: DemoDevice) => bitlockerState(d) === "protected";
type KeyRow = {
  id: number; device_id: number | null; client_id: number; device_name: string; serial: string | null; mount_point: string; volume_label: string | null;
  volume_type: string; protector_id: string; active: boolean; first_seen_at: string; last_seen_at: string;
};
const keyId = (seed: string) => guid(`protector:${seed}`).toUpperCase();
export const recoveryKeys: KeyRow[] = [];
// The drive being encrypted has its key stored already: the agent sends it before encryption starts. The suspended
// drive keeps the key it had.
for (const d of devices.filter((x) => encrypted(x) || bitlockerState(x) === "encrypting" || bitlockerState(x) === "suspended")) {
  recoveryKeys.push({
    id: 700 + d.id, device_id: d.id, client_id: d.client_id, device_name: d.hostname, serial: d.serial, mount_point: "C:", volume_label: "Windows", volume_type: "os",
    protector_id: keyId(`${d.id}:C`), active: true, first_seen_at: daysAgo(100 - d.id), last_seen_at: d.online ? hoursAgo(2 + (d.id % 5)) : daysAgo(1),
  });
}
// The laptop whose key was rotated after a recovery, and a key kept for a laptop that was retired.
recoveryKeys.push(
  { id: 790, device_id: SRA_LT202.id, client_id: SRA_LT202.client_id, device_name: SRA_LT202.hostname, serial: SRA_LT202.serial, mount_point: "C:", volume_label: "Windows",
    volume_type: "os", protector_id: keyId("SRA-LT-202:old"), active: false, first_seen_at: daysAgo(118), last_seen_at: daysAgo(41) },
  { id: 791, device_id: null, client_id: 1, device_name: "SRA-LT-198", serial: "LESRA4Q7N", mount_point: "C:", volume_label: "Windows", volume_type: "os",
    protector_id: keyId("SRA-LT-198"), active: true, first_seen_at: daysAgo(400), last_seen_at: daysAgo(63) },
);
const keyRow = (k: KeyRow) => {
  const d = devById(k.device_id);
  return { ...k, client_name: clients.find((c) => c.id === k.client_id)?.name ?? null, device_exists: !!d, device_online: d ? d.online : null };
};

const check = (id: string, label: string, status: "pass" | "warn" | "fail" | "info", detail: string, fix?: string) => ({ id, label, status, detail, ...(fix ? { fix } : {}) });
function encryption(d: DemoDevice) {
  const keys = recoveryKeys.filter((k) => k.device_id === d.id);
  const active = keys.filter((k) => k.active);
  const capacity = Math.round((d.metrics?.volumes[0]?.total ?? 256 * GB) / GB);
  const base = { reported: true, reported_at: d.online ? hoursAgo(2 + (d.id % 5)) : daysAgo(1), supported: true, escrow: true, reason: "", keys: keys.map(keyRow) };
  if (encrypted(d)) {
    return {
      ...base,
      volumes: [{
        mount_point: "C:", label: "Windows", volume_type: "os", protection: "on", status: "fully_encrypted", percent: 100, method: "XtsAes128", locked: false,
        auto_unlock: false, capacity_gb: capacity, protectors: ["tpm", "recovery_password"], recovery_key_ids: active.map((k) => k.protector_id),
      }],
      readiness: { mount_point: "C:", state: "protected", ready: false, checks: [] }, server_checks: [], can_enable: false, enable_job: null,
    };
  }
  const state = bitlockerState(d);
  const volume = {
    mount_point: "C:", label: isServer(d) ? "System" : "Windows", volume_type: "os", protection: "off", status: "fully_decrypted", percent: 0, method: "None",
    locked: false, auto_unlock: false, capacity_gb: capacity, protectors: [] as string[], recovery_key_ids: [] as string[],
  };
  if (state === "encrypting") {
    return {
      ...base,
      volumes: [{ ...volume, status: "encryption_in_progress", percent: 64, method: "XtsAes128", protectors: ["tpm", "recovery_password"], recovery_key_ids: active.map((k) => k.protector_id) }],
      readiness: {
        mount_point: "C:", state: "in_progress", ready: false,
        checks: [check("os_volume", "Windows drive", "fail", "C: is being encrypted (64%).", "Wait until it finishes.")],
      },
      server_checks: [], can_enable: false, enable_job: null,
    };
  }
  // As this server answers: the agent line (an offline device's request waits in the queue), recovery key storage, and
  // a job line only while one waits or runs.
  const agentCheck = (able: string) => (d.online
    ? check("agent", "Agent", "pass", `Online, and able to ${able}.`)
    : check("agent", "Agent", "info", "The device is offline. The request waits in the queue for up to 30 days and starts when the device is next online."));
  if (state === "suspended") {
    // BitLocker is set up, but its protection is off: the server shows the drive as suspended, with what bears on resuming it.
    return {
      ...base,
      volumes: [{ ...volume, status: "fully_encrypted", percent: 100, method: "XtsAes128", protectors: ["tpm", "recovery_password"], recovery_key_ids: active.map((k) => k.protector_id) }],
      readiness: {
        mount_point: "C:", state: "suspended", ready: false, checks: [
          check("os_volume", "Windows drive", "warn", "BitLocker is set up on C:, but its protection is suspended: the drive's key can be read from the disk.", "Resume protection. Nothing is encrypted again."),
          check("pending_restart", "Pending restart", "warn", "Windows has a restart pending (updates or servicing).", "Restart the device before resuming: an update that waits for the restart may be what suspended BitLocker."),
        ],
      },
      server_checks: [agentCheck("resume BitLocker"), check("escrow", "Recovery key storage", "pass", "A recovery key for the drive is stored here.")],
      can_enable: true, enable_job: null,
    };
  }
  const serverChecks = [agentCheck("turn BitLocker on"), check("escrow", "Recovery key storage", "pass", "The device's policy stores recovery keys here.")];
  if (state === "no_tpm" || state === "tpm_off" || state === "secure_boot_off") {
    const tpm = state === "no_tpm"
      ? check("tpm", "TPM", "fail", "No TPM was found.", "Add a virtual TPM to the virtual machine (it needs to be a generation 2 machine with Secure Boot), then refresh the inventory.")
      : state === "tpm_off"
        ? check("tpm", "TPM", "fail", "The TPM is turned off in the firmware.", "Turn the TPM (Intel PTT or AMD fTPM) on in the firmware setup, then refresh the inventory.")
        : check("tpm", "TPM", "pass", "TPM 2.0 is ready.");
    return {
      ...base, volumes: [volume],
      readiness: {
        mount_point: "C:", state: "blocked", ready: false, checks: [
          check("edition", "Windows edition", "pass", `${d.os_name} supports BitLocker.`),
          check("os_volume", "Windows drive", "pass", "C: is not encrypted."),
          tpm,
          check("firmware", "Firmware", "pass", "UEFI."),
          state === "secure_boot_off"
            ? check("secure_boot", "Secure Boot", "fail", "Secure Boot is off, so the TPM cannot protect the key on its own.", "Turn Secure Boot on in the firmware setup, then refresh the inventory.")
            : check("secure_boot", "Secure Boot", "pass", "Secure Boot is on."),
          check("system_partition", "System partition", "pass", "A separate 100 MB system partition exists."),
          isServer(d)
            ? check("winre", "Windows Recovery Environment", "warn", "The Windows Recovery Environment is turned off.", "Run reagentc /enable on the server.")
            : check("winre", "Windows Recovery Environment", "pass", "The Windows Recovery Environment is enabled."),
          check("pending_restart", "Pending restart", "pass", "None."),
        ],
      },
      server_checks: serverChecks, can_enable: false, enable_job: null,
    };
  }
  const waiting = state === "waiting";
  return {
    ...base, volumes: [waiting ? { ...volume, status: "fully_encrypted", percent: 100, method: "XtsAes128" } : volume],
    readiness: {
      mount_point: "C:", state: "ready", ready: true, policy_method: undefined, checks: [
        check("edition", "Windows edition", "pass", `${d.os_name} supports BitLocker.`),
        check("os_volume", "Windows drive", "pass", waiting
          ? "Windows encrypted C: but has not protected it yet (waiting for activation). Turning BitLocker on protects it."
          : "C: is not encrypted."),
        check("tpm", "TPM", "pass", "TPM 2.0 is ready."),
        check("firmware", "Firmware", "pass", "UEFI."),
        check("secure_boot", "Secure Boot", "pass", "Secure Boot is on."),
        check("system_partition", "System partition", "pass", "A separate 100 MB system partition exists."),
        check("winre", "Windows Recovery Environment", "pass", "The Windows Recovery Environment is enabled."),
        check("group_policy", "BitLocker group policy", "info", "No group policy sets BitLocker options on this device."),
        check("boot_media", "Bootable disc", "pass", "No disc is in an optical drive."),
        d === BWL_WS102
          ? check("pending_restart", "Pending restart", "warn", "A restart is pending.", "Restart the device first, so the TPM test at the next restart is not mixed up with the pending changes.")
          : check("pending_restart", "Pending restart", "pass", "None."),
      ],
    },
    server_checks: serverChecks, can_enable: true, enable_job: null,
  };
}

/** A row of GET /rmm/bitlocker/devices. */
function bitlockerRow(d: DemoDevice) {
  const e = encryption(d);
  return {
    id: d.id, name: d.hostname, client_id: d.client_id, client_name: clients.find((c) => c.id === d.client_id)?.name ?? null, online: d.online,
    os_name: d.os_name, agent_version: d.agent_version, reported_at: e.reported_at, readiness: e.readiness, volume: e.volumes[0] ?? null,
    encrypted_by_windows: bitlockerState(d) === "waiting" ? "XtsAes128" : null, server_checks: e.server_checks.filter((c) => c.status !== "pass"),
    can_enable: e.can_enable, enable_job: null,
  };
}
const bitlockerViews: Record<string, string[]> = { ready: ["ready", "suspended"], blocked: ["blocked"], in_progress: ["in_progress", "pending_restart"] };

// ---------------------------------------------------------------- backups

type Day = { date: string; status: "success" | "warning" | "failed" | "missed" | "none"; count: number };
type MonitorSeed = {
  id: number; client: number; name: string; source: string; source_name: string; job_match: string; channel: "email" | "webhook" | "agent"; device: DemoDevice;
  health: string; health_reason: string; sizeGb: number; minutes: number; days: Day["status"][]; message: string;
  /** For a monitor that watches every job: the jobs its results come from, in turn. */
  jobs?: string[];
  /** A system database that never had a backup: shown, without an alert. */
  neverBackedUp?: string;
};
const okDays = (n: number): Day["status"][] => Array.from({ length: n }, () => "success" as const);
const monitorSeeds: MonitorSeed[] = [
  { id: 1, client: 1, name: "Nightly file server backup", source: "windows_server_backup", source_name: "Windows Server Backup", job_match: "", channel: "agent", device: SRA_FS01,
    health: "ok", health_reason: "", sizeGb: 1184, minutes: 96, days: okDays(14), message: "The backup operation completed." },
  { id: 2, client: 1, name: "Practice database", source: "sql_server", source_name: "Microsoft SQL Server", job_match: "Ledgerline nightly full", channel: "webhook", device: SRA_APP01,
    health: "ok", health_reason: "", sizeGb: 38, minutes: 7, days: okDays(14), message: "The job succeeded." },
  { id: 3, client: 3, name: "Offsite copy of BWL-FS01", source: "generic", source_name: "Generic (your own rules)", job_match: "FS01 offsite", channel: "email", device: BWL_FS01,
    health: "failed", health_reason: "The last result failed.", sizeGb: 846, minutes: 141, days: [...okDays(11), "warning", "success", "failed"],
    message: "Job finished with errors: 2 files could not be read because they were in use." },
  { id: 4, client: 2, name: "DentaChart SQL Server", source: "sql_server", source_name: "Microsoft SQL Server", job_match: "", channel: "agent", device: HVD_APP01,
    health: "ok", health_reason: "The last backup of each job succeeded (2 jobs). No backup yet: Database master", sizeGb: 22, minutes: 5, days: [...okDays(6), "warning", ...okDays(7)], message: "The job succeeded.",
    jobs: ["DentaChart full backup", "Database DentaChart"], neverBackedUp: "Database master" },
];
type Run = { id: number; status: string; channel: string; job: string; part: string; started_at: string | null; finished_at: string | null; received_at: string; size_bytes: number | null; duration_seconds: number | null; message: string; has_raw: boolean };
const runsByMonitor = new Map<number, Run[]>();
for (const m of monitorSeeds) {
  const runs: Run[] = [];
  m.days.forEach((status, i) => {
    const ago = 13 - i; // the last entry is today
    const started = iso(-ago * 86400 - 9 * 3600 - m.id * 600);
    const finished = after(started, m.minutes * 60);
    runs.push({
      id: m.id * 100 + i, status: status === "none" || status === "missed" ? "failed" : status, channel: m.channel, job: m.jobs ? m.jobs[i % m.jobs.length]! : m.job_match || "Daily backup",
      part: m.channel === "webhook" ? m.device.hostname : "", // the sample scripts send the computer's name
      started_at: started, finished_at: finished, received_at: after(finished, 20), size_bytes: Math.round((m.sizeGb + i * 0.7) * GB), duration_seconds: m.minutes * 60,
      message: status === "success" ? m.message : status === "warning" ? "Completed with warnings: 1 file was skipped because it was locked." : m.message, has_raw: false,
    });
  });
  runs.reverse();
  if (m.neverBackedUp) {
    runs.push({
      id: m.id * 100 + 99, status: "failed", channel: m.channel, job: m.neverBackedUp, part: "", started_at: null, finished_at: null, received_at: daysAgo(150 - m.id * 20),
      size_bytes: null, duration_seconds: null, message: "No full or differential backup is on record.", has_raw: false,
    });
  }
  runsByMonitor.set(m.id, runs);
}
function monitorRow(m: MonitorSeed) {
  const runs = runsByMonitor.get(m.id)!;
  const last = runs[0]!;
  const lastOk = runs.find((r) => r.status === "success");
  const c = clients.find((x) => x.id === m.client)!;
  const days: Day[] = m.days.map((status, i) => ({ date: day(i - 13), status, count: 1 }));
  return {
    id: m.id, client_id: m.client, client_name: c.name, name: m.name, source: m.source, source_name: m.source_name, job_match: m.job_match, notes: "",
    enabled: true, email_enabled: m.channel === "email", email_address: `backup+${hex(`mon${m.id}`, 10)}@kajigger.brightline-it.example`, email_from: m.channel === "email" ? "@bluewater-logistics.example" : "",
    webhook_enabled: m.channel === "webhook", snmp_enabled: false, snmp_source: "", has_snmp_community: false, snmp_relay_device_id: null, snmp_relay_device_name: null,
    snmp_relay_port: 162, agent_enabled: m.channel === "agent", agent_device_id: m.channel === "agent" ? m.device.id : null, agent_device_name: m.channel === "agent" ? m.device.hostname : null,
    agent_every_minutes: 240, agent_last_run_at: m.channel === "agent" ? hoursAgo(1.5) : null, agent_problem: "", rules: null, schedule: { type: "interval", hours: 26 }, timezone: "America/Denver",
    alert_failure: true, alert_warning: false, alert_missed: true, failures_to_alert: 1, severity: "major", notify: true, create_ticket: false,
    health: m.health, health_reason: m.health_reason, last_status: last.status, last_result_at: last.received_at, last_success_at: lastOk?.received_at ?? null,
    last_message: last.message, last_job: last.job, last_size_bytes: last.size_bytes, consecutive_failures: last.status === "failed" ? 1 : 0, created_at: daysAgo(150 - m.id * 20),
    devices: [{ id: m.device.id, name: m.device.hostname, online: m.device.online }], open_alert_id: alerts.find((a) => a.condition_key === `backup:${m.id}` && a.status !== "resolved")?.id ?? null,
    days,
  };
}
/** A single monitor also has its jobs, each with its own state. */
function monitorDetail(m: MonitorSeed) {
  const runs = runsByMonitor.get(m.id)!;
  const row = monitorRow(m);
  return {
    ...row, jobs_limit: 500,
    jobs: [...new Set(runs.map((r) => r.job))].sort().map((job, i) => {
      const own = runs.filter((r) => r.job === job);
      const last = own[0]!;
      const none = job === m.neverBackedUp;
      const health = none ? "pending" : last.status === "success" ? "ok" : last.status;
      return {
        id: m.id * 10 + i, job, part: last.part, health,
        health_reason: none ? `${job} has no backup yet: ${last.message}` : health === "ok" ? `${job}${last.part && ` (${last.part})`} succeeded` : row.health_reason, last_status: last.status, last_result_at: last.received_at,
        last_success_at: own.find((r) => r.status === "success")?.received_at ?? null, last_message: last.message, last_size_bytes: last.size_bytes,
        consecutive_failures: last.status === "failed" ? 1 : 0, schedule: null, created_at: row.created_at,
      };
    }),
  };
}
const emptyRules = { failure: [], warning: [], success: [], otherwise: "warning" };
/** The line-of-business database on each client's SQL Server, for the job list a device reports. */
const sqlApp: Record<string, string> = { HVD: "DentaChart", SRA: "Ledgerline" };
const SQL_GRANT = `-- Lets the IT-Kajigger agent (running as SYSTEM) read SQL Server Agent job history and backup history.
USE [master];
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = N'NT AUTHORITY\\SYSTEM')
    CREATE LOGIN [NT AUTHORITY\\SYSTEM] FROM WINDOWS;
USE [msdb];
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'NT AUTHORITY\\SYSTEM')
    CREATE USER [NT AUTHORITY\\SYSTEM] FOR LOGIN [NT AUTHORITY\\SYSTEM];
ALTER ROLE SQLAgentReaderRole ADD MEMBER [NT AUTHORITY\\SYSTEM];
GRANT SELECT ON dbo.backupset TO [NT AUTHORITY\\SYSTEM];`;
/** A shortened Setup tab: the address or URL, and the steps that matter for the demo's monitors. */
function backupSetup(m: MonitorSeed) {
  const src = backupSources.find((s) => s.key === m.source)!;
  const row = monitorRow(m);
  const url = "https://kajigger.brightline-it.example/api/v1/public/backup-hooks/••••••••";
  const job = m.job_match || "YOUR JOB NAME";
  const out: Record<string, unknown> = { source: src.key, source_name: src.name, channels: src.channels, revealed: false, job_missing: !m.job_match };
  for (const ch of src.channels) {
    const enabled = ch === m.channel;
    const one_per = (src as { one_per?: Record<string, string> }).one_per?.[ch] ?? "";
    if (ch === "email") out.email = { enabled, one_per, address: row.email_address, shared: "backups@kajigger.brightline-it.example", sender: row.email_from, steps: [{ text: "Send the backup product's job notifications to this address, successes too, so a missing success shows as missed." }] };
    if (ch === "webhook") out.webhook = { enabled, one_per, url, steps: [{ title: "Test it", text: "Run this in PowerShell on the backup server to send a test success.", lang: "powershell", code: `Invoke-RestMethod -Method Post -Uri '${url}' -Body @{ status = 'success'; job = '${job}'; host = $env:COMPUTERNAME; message = 'Test from ' + $env:COMPUTERNAME }` }] };
    if (ch === "agent") out.agent = {
      enabled, one_per, script: (src as { agent_script?: string }).agent_script ?? "", device_id: row.agent_device_id, every_minutes: 240,
      steps: src.key === "sql_server"
        ? [{ text: 'Choose the SQL Server as the device that collects. The agent runs "Report backup status: SQL Server", which reports each SQL Server Agent job\'s last run and each database\'s last full or differential backup ("Database <name>").' },
          { title: "Let the agent read msdb", text: "The agent runs as SYSTEM, which cannot read job history by default. Run this once on each SQL Server instance.", lang: "sql", code: SQL_GRANT }]
        : [{ text: "Choose the backup server as the device that collects. The agent reads its backup event log." }],
    };
  }
  return out;
}
const backupSources = [
  { key: "windows_server_backup", name: "Windows Server Backup", platform: "Windows", summary: "The agent reads the backup event log on the server.", channels: ["agent", "webhook"], job_label: "Backup", job_hint: "Leave empty for every backup on the server.", schedule: { type: "interval", hours: 26 }, webhook: emptyRules },
  { key: "sql_server", name: "Microsoft SQL Server", platform: "Windows", summary: "SQL Server Agent backup jobs and database backups: by job steps that call a webhook, the job's notification email, or the agent reading msdb.", channels: ["webhook", "agent", "email"], job_label: "Job or database", job_hint: 'The SQL Server Agent job name (for example "DatabaseBackup - USER_DATABASES - FULL"). With the agent you can also watch one database\'s backups: "Database Sales".', agent_script: "Report backup status: SQL Server", agent_product: "SQL Server", lists_jobs: true, schedule: { type: "interval", hours: 26 }, webhook: emptyRules, email: emptyRules },
  { key: "generic", name: "Generic (your own rules)", platform: "Any", summary: "Anything that can send an email, a webhook, or an SNMP trap, with your own rules.", channels: ["email", "webhook"], job_label: "Job", job_hint: "Text that identifies the job in the message.", schedule: { type: "interval", hours: 26 }, email: emptyRules, webhook: emptyRules,
    one_per: {
      email: "The starting rules read no job name from an email, so all results count as one backup and one job's success hides another's failure. Use one monitor per job, or say on the Rules tab where the job's name is.",
      webhook: "Send the job's name as job, and the computer's as host when several use this URL. Results without them count as one backup: use one monitor per job.",
    } },
];

// ---------------------------------------------------------------- device detail

const tzName: Record<string, string> = { SRA: "(UTC-07:00) Mountain Time (US & Canada)", HVD: "(UTC-08:00) Pacific Time (US & Canada)", BWL: "(UTC-05:00) Eastern Time (US & Canada)" };
const mac = (d: DemoDevice, n = 0) => (d.is_virtual ? "00:15:5D" : "02:4B:3E").concat(":", hex(`mac${d.id}${n}`, 6).toUpperCase().match(/../g)!.join(":"));
const lan = (d: DemoDevice) => d.local_ips[0]!;
const dcIp = (d: DemoDevice) => named(`${clientCode(d)}-DC01`).local_ips[0]!;

function systemInventory(d: DemoDevice) {
  const ip = lan(d);
  const gateway = ip.split(".").slice(0, 3).concat("1").join(".");
  const bios = d.is_virtual ? { vendor: "Microsoft Corporation", version: "Hyper-V UEFI Release v4.1", date: "2024-03-06" }
    : d.manufacturer === "Dell Inc." ? { vendor: "Dell Inc.", version: d.model === "OptiPlex 5090" ? "1.29.0" : "1.14.0", date: d.model === "OptiPlex 5090" ? "2025-06-10" : "2025-08-12" }
      : d.manufacturer === "LENOVO" ? { vendor: "LENOVO", version: "N47ET21W (1.08 )", date: "2025-07-22" } : { vendor: "HP", version: "W70 Ver. 01.05.02", date: "2025-09-03" };
  const diskSize = d.metrics?.volumes[0]?.total ?? (shortName(d) === "WS-102" ? 512 : 256) * GB;
  return {
    bios,
    disks: [{ model: d.is_virtual ? "Microsoft Virtual Disk" : `NVMe PC SSD ${Math.round(diskSize / GB) >= 1000 ? "1TB" : `${Math.round(diskSize / GB)}GB`}`, size: diskSize, media_type: "SSD", serial: d.is_virtual ? null : hex(`disk${d.id}`, 16).toUpperCase(), health: "Healthy" }],
    nics: [{
      name: isLaptop(d) ? "Wi-Fi" : "Ethernet",
      description: d.is_virtual ? "Microsoft Hyper-V Network Adapter" : isLaptop(d) ? "Intel(R) Wi-Fi 7 BE200 320MHz" : "Intel(R) Ethernet Connection (17) I219-LM",
      mac: mac(d), ips: [ip, `fe80::${hex(`v6${d.id}`, 4)}:${hex(`v6b${d.id}`, 4)}:${hex(`v6c${d.id}`, 4)}:${hex(`v6d${d.id}`, 4)}`], gateway,
      dns: shortName(d) === "DC01" ? ["127.0.0.1", ip] : [dcIp(d)], dhcp: !isServer(d), speed_bps: d.is_virtual ? 10_000_000_000 : isLaptop(d) ? 2_402_000_000 : 1_000_000_000,
    }],
    gpus: [{ name: d.is_virtual ? "Microsoft Hyper-V Video" : d.model === "OptiPlex 5090" ? "Intel(R) UHD Graphics 630" : "Intel(R) Graphics", driver_version: d.is_virtual ? "10.0.20348.1" : "32.0.101.6874" }],
    bitlocker: [{ volume: "C:", protection_status: encrypted(d) ? "On" : "Off" }],
    tpm: d.is_virtual ? { present: false } : { present: true, version: "2.0" },
    secure_boot: true,
  };
}

export function avStatus(d: DemoDevice) {
  const off = d.trait === "avoff";
  return {
    am_service_enabled: true, antivirus_enabled: true, antispyware_enabled: true, realtime_enabled: !off, behavior_monitor_enabled: !off, ioav_enabled: true, nis_enabled: !off,
    tamper_protected: !isServer(d), running_mode: "Normal", engine_version: "1.1.25110.1", product_version: "4.18.25110.2",
    signature_version: d.online ? "1.443.512.0" : "1.443.468.0", signature_updated_at: d.online ? hoursAgo(1 + (d.id % 5)) : daysAgo(1.2), signature_age_days: d.online ? 0 : 1,
    quick_scan_at: d.online ? hoursAgo(8 + (d.id % 14)) : daysAgo(1.4), full_scan_at: daysAgo(4 + (d.id % 9)),
  };
}
const avPreferences = (d: DemoDevice) => ({ cloud_protection: "advanced", pua_protection: "enabled", network_protection: isServer(d) ? "audit" : "enabled" });
function avInfo(d: DemoDevice) {
  const asr = devicePolicy(d).config.antivirus?.asr_rules ?? {};
  return {
    product: "Microsoft Defender Antivirus", status: avStatus(d), other_products: [], preferences: avPreferences(d), policy_locks: [],
    asr_rules: Object.entries(asr).map(([id, action]) => ({ id, action })), asr_exclusions: null,
  };
}
/**
 * When the device last reported its antivirus: with the hourly inventory while it was online. A device that is offline keeps
 * its answer from when it was last online (server/internal/antivirus): none has been away for 30 days.
 */
export const avReport = (d: DemoDevice) => ({
  av_reported_at: d.online ? minutesAgo(5 + (d.id % 50)) : d.last_seen_at, av_report_overdue: false, av_report_state: d.online ? "current" : "kept",
  av_last_online_at: d.online ? null : d.last_seen_at,
  av_known_product: null, av_known_product_at: null,
});

function agentUpdate(d: DemoDevice) {
  const behind = d.agent_version !== AGENT_VERSION;
  return {
    current_version: d.agent_version, newest_version: AGENT_VERSION, target_version: behind ? AGENT_VERSION : null, source: behind ? "rollout" : null,
    state: behind ? (d.online ? "waiting" : "pending") : "current",
    reason: behind ? (d.online ? "waiting for the update window (01:00 to 05:00, device time)" : "the device is offline; the update is offered when it reconnects") : null, requested: null,
    policy: { auto: true, pin_version: null, window: { enabled: true, days: [1, 2, 3, 4, 5], start: "01:00", end: "05:00" } },
    last_attempt: behind
      ? { version: AGENT_VERSION, from_version: AGENT_PREVIOUS, source: "rollout", status: "offered", reason: null, offers: 1, failures: 0, offered_at: daysAgo(1.1), started_at: null, finished_at: null, next_offer_at: null }
      : { version: AGENT_VERSION, from_version: AGENT_PREVIOUS, source: "rollout", status: "succeeded", reason: null, offers: 1, failures: 0, offered_at: daysAgo(9 - (d.id % 3) * 0.5), started_at: daysAgo(9 - (d.id % 3) * 0.5), finished_at: daysAgo(9 - (d.id % 3) * 0.5 - 0.002), next_offer_at: null },
  };
}

const deviceNotes: Record<number, string> = {
  [SRA_FS01.id]: "Scans share grows fast during tax season. Archive anything older than three years to the NAS before April.",
  [HVD_APP01.id]: "DentaChart database server. Restart the database service only after 6 PM Pacific unless the clinic agrees.",
  [BWL_WS102.id]: "Dispatch desk 2. Turned off when the night shift is not staffed.",
};

function detail(d: DemoDevice) {
  const pol = devicePolicy(d);
  const own = patches.filter((p) => p.device_id === d.id);
  const applied = appliedPolicies(d);
  const { trait: _trait, ...row } = d;
  return {
    ...row,
    machine_id: hex(`machine${d.id}`, 32), mac_addresses: [mac(d)], timezone: tzName[clientCode(d)] ?? null, last_inventory_at: d.online ? hoursAgo(2 + (d.id % 5)) : daysAgo(1.1),
    notes: deviceNotes[d.id] ?? null, av: avInfo(d), ...avReport(d), inventory: { system: systemInventory(d) }, policy_version_applied: 14,
    isolation_changed_at: null, isolation_changed_by_name: null, software_count: softwareByDevice.get(d.id)!.length,
    patches_pending: own.filter((p) => p.status === "pending").length, patches_approved: own.filter((p) => p.status === "approved").length,
    patches_failed: own.filter((p) => p.status === "failed").length, jobs_active: jobs.filter((j) => j.device_id === d.id && ACTIVE_JOB.includes(j.status)).length,
    open_tickets: 0, credential_count: 0, connected: d.online, safe_mode: false, connected_since: d.online ? hoursAgo(2 + (d.id % 7) * 3) : null,
    effective_policy: { id: pol.policy_id, name: pol.policy_name, policies: applied.length, agent_version: 3 },
    folder_path: folderPath(d), netbox_url: null, agent_update: agentUpdate(d), policy_overrides: overrides[d.id] ?? null,
    unmonitored_volumes: unmonitoredVolumes(d), volume_exclusions: exclusionsOf(d), claims: claimsOf(d),
  };
}
const listRow = (d: DemoDevice) => {
  const { trait: _trait, ...row } = d;
  return { ...row, unmonitored_volumes: unmonitoredVolumes(d) };
};

// One computer was reset and its agent installed again; it waits to be accepted as the device it was.
const claims: { deviceId: number; claim: DeviceClaim }[] = [BWL_WS102].map((d) => ({
  deviceId: d.id,
  claim: {
    id: 71, hostname: d.hostname, address: d.public_ip, agent_version: AGENT_VERSION, created_at: minutesAgo(48), last_seen_at: minutesAgo(0), connected: true,
    held_key_until: null, can_separate: false, isolated: false,
    facts: [
      { field: "hostname", known: d.hostname, claimed: d.hostname, match: "same" }, { field: "serial", known: d.serial, claimed: d.serial, match: "same" },
      { field: "model", known: `${d.manufacturer} ${d.model}`, claimed: `${d.manufacturer} ${d.model}`, match: "same" },
      { field: "os", known: `${d.os_name} ${d.os_version}`, claimed: `${d.os_name} ${d.os_version}`, match: "same" },
      { field: "domain", known: d.domain, claimed: "WORKGROUP", match: "different" }, { field: "address", known: d.public_ip, claimed: d.public_ip, match: "same" },
    ],
  },
}));
const claimsOf = (d: DemoDevice) => claims.filter((c) => c.deviceId === d.id).map((c) => c.claim);
for (const c of claims) devById(c.deviceId)!.claims_waiting = 1;

/** 24-hour (or 1-hour, 7-day) performance samples. */
function metricSeries(d: DemoDevice, hours: number) {
  const step = hours <= 1 ? 60 : hours <= 24 ? 300 : 3600;
  const end = d.online ? Date.now() : Date.parse(d.last_seen_at);
  const start = Date.now() - hours * 3600_000;
  const m = d.metrics;
  const cpuBase = d.trait === "busy" ? 52 : 6 + (d.id % 7);
  const memBase = m ? (m.mem_used / m.mem_total) * 100 : 45;
  const vol = m?.volumes[0];
  const diskNow = vol ? ((vol.total - vol.free) / vol.total) * 100 : 60;
  const items: { ts: string; cpu: number; mem: number; disk: number; rx: number; tx: number }[] = [];
  for (let t = Math.ceil(start / (step * 1000)) * step * 1000; t <= end; t += step * 1000) {
    const hoursBack = (Date.now() - t) / 3600_000;
    const local = new Date(t).getUTCHours() - 7; // the clients work US hours
    const workday = local >= 8 && local <= 17 ? 1 : 0.35;
    const n = frac(d.id, Math.floor(t / (step * 1000)));
    let cpu = cpuBase * (isServer(d) ? 1 : workday) + n * 9 + (n > 0.97 ? 35 : 0);
    if (d.trait === "busy" && hoursBack < 2.2) cpu = 84 + n * 12;
    const mem = d.trait === "busy" && hoursBack < 3 ? 89 + n * 3 : memBase - 4 + n * 6 + (isServer(d) ? 0 : workday * 6);
    // Disk fills slowly; the low-disk file server climbs through the day.
    const disk = diskNow - (d.trait === "lowdisk" ? hoursBack * 0.05 : hoursBack * 0.004);
    items.push({
      ts: new Date(t).toISOString(), cpu: Math.round(Math.min(100, cpu) * 10) / 10, mem: Math.round(Math.min(100, mem) * 10) / 10, disk: Math.round(disk * 10) / 10,
      rx: Math.round((m?.net_rx_bps ?? 20_000) * 8 * (0.4 + n * 1.2 * workday)), tx: Math.round((m?.net_tx_bps ?? 8_000) * 8 * (0.4 + frac(n) * workday)),
    });
  }
  return { items, total: items.length };
}

function desktopPreview(d: DemoDevice) {
  const cfg = devicePolicy(d).resolved.desktop_preview;
  return {
    enabled: !!cfg.enabled, interval_minutes: cfg.interval_minutes, notify_user: cfg.notify_user, keep: cfg.keep, retention_hours: 24, online: d.online, supported: true,
    agent_version: d.agent_version,
    // Pictures need a live device, so every preview reads as "nobody at the console" or "locked".
    state: d.online ? { status: isServer(d) ? "no_user" : "locked", message: "", user: isServer(d) ? "" : d.last_user ?? "", reported_at: minutesAgo(2 + (d.id % 4)) } : null,
    items: [], pending_since: null,
  };
}

/** A device's custom field values (definitions in fields.ts), with what the visitor saved over them. */
function customFields(d: DemoDevice) {
  const own = savedDeviceValues(d.id);
  const field = (id: number, key: string, label: string, type: string, start: string | boolean | null, startBy: string | null, description = "") => {
    const s = own[key];
    const value = s ? s.value : start;
    const by = s ? s.by : startBy;
    const has = value !== null && value !== "";
    return {
      id, key, label, type, options: [], description, required: false, technicians: "edit", scripts: key === "warranty_expires" ? "read_write" : "read", value, has_value: has,
      source: !has ? null : by ? "technician" : "script", updated_at: !has ? null : s ? s.at : daysAgo(30 + (d.id % 40)), updated_by_name: has ? by : null,
    };
  };
  const location = isServer(d) ? "Server closet, rack 1" : clientCode(d) === "HVD" && d.folder_id === 8 ? `Operatory ${(d.id % 4) + 1}` : isLaptop(d) ? "Mobile" : "Main office";
  return [
    field(1, "asset_tag", "Asset tag", "text", `BL-${clientCode(d)}-${String(1040 + d.id * 7).padStart(5, "0")}`, PRIYA.name),
    field(2, "location", "Location", "text", location, MARCUS.name),
    field(3, "warranty_expires", "Warranty expires", "date", d.is_virtual ? null : day(120 + (hash(d.id, "w") % 600)), null, "Filled in by the warranty lookup script."),
    field(4, "backup_verified", "Backup restore tested", "checkbox", isServer(d) ? d.id % 2 === 1 : null, isServer(d) ? JORDAN.name : null),
  ];
}

// ---------------------------------------------------------------- activity feed

export type ActivityRow = {
  id: number; ts: string; kind: string; severity: string; message: string; device_id: number | null; device_name: string | null; client_id: number | null;
  client_name: string | null; user_name: string | null; data: Record<string, unknown> | null;
};
export const activities: ActivityRow[] = [];
function activity(ts: string, kind: string, severity: string, message: string, d: DemoDevice | null, opts: { clientId?: number; user?: string | null; data?: Record<string, unknown> } = {}) {
  const clientId = d?.client_id ?? opts.clientId ?? null;
  activities.push({
    id: 0, ts, kind, severity, message, device_id: d?.id ?? null, device_name: d?.hostname ?? null, client_id: clientId,
    client_name: clients.find((c) => c.id === clientId)?.name ?? null, user_name: opts.user ?? null, data: opts.data ?? null,
  });
}
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const alertSeverity = (s: string) => (s === "critical" || s === "major" ? "error" : "warning");
for (const a of alerts) {
  const d = devById(a.device_id) ?? null;
  activity(a.triggered_at, "alert.triggered", alertSeverity(a.severity), `Alert: ${a.title}`, d, { clientId: a.client_id ?? undefined, data: { alert_id: a.id } });
  if (a.resolved_at) activity(a.resolved_at, "alert.reset", "success", `Alert reset: ${a.title}`, d, { clientId: a.client_id ?? undefined, data: { alert_id: a.id } });
}
for (const t of threats) {
  activity(t.detected_at!, "threat.detected", t.status === "active" ? "error" : "warning", `Threat detected: ${t.name} (${cap(t.severity)}, ${cap(t.status === "removed" ? "active" : t.status)})`, devById(t.device_id)!);
}
for (const j of jobs) {
  if (j.kind === "patch_scan" || !j.finished_at) continue;
  const d = devById(j.device_id)!;
  activity(j.finished_at, `job.${j.status}`, j.status === "success" ? "success" : "error", `${j.name} ${j.status === "success" ? "completed" : j.status}${j.error ? `: ${j.error}` : ""}`, d,
    { user: userById(j.created_by)?.name ?? null, data: { job_id: j.id, kind: j.kind, source: j.source } });
  if (j.kind === "patch_install") {
    const failed = j.status === "failed" ? 1 : 0;
    activity(after(j.finished_at, 1), "patch.installed", failed ? "warning" : "success", `Windows updates: ${2 - failed} installed, ${failed} failed`, d);
  }
}
for (const s of sessions) {
  const d = devById(s.device_id)!;
  const guest = s.guest_link_id ? guestLinks.find((l) => l.id === s.guest_link_id) : undefined;
  if (guest) {
    const who = guest.guest_org ? `${guest.guest_name} (${guest.guest_org})` : guest.guest_name;
    const maker = userById(guest.created_by)!.name;
    activity(guest.created_at, "remote.guest_link", "info", `${maker} invited ${who} to remote control: ${guest.reason}`, d, { user: maker, data: { guest_link_id: guest.id } });
    activity(s.created_at, "remote.requested", "info", `Remote control requested by guest ${who} (the signed-in user is asked to accept), invited by ${maker}`, d, { data: { session_id: s.id, guest_link_id: guest.id } });
    if (s.connected_at) activity(s.connected_at, "remote.connected", "success", `Remote control connected from ${s.peer_ip} (${s.peer_name})`, d, { data: { session_id: s.id } });
    continue;
  }
  const by = userById(s.user_id)!.name;
  activity(s.created_at, "remote.requested", "info", `Remote control requested by ${by}${s.reason ? `: ${s.reason}` : ""}`, d, { user: by, data: { session_id: s.id } });
  if (s.status === "ended") activity(s.ended_at!, "remote.ended", "info", `Remote control ended by ${by}`, d, { user: by, data: { session_id: s.id } });
  if (s.status === "failed") activity(s.ended_at!, "remote.failed", "warning", `Remote control could not start. ${s.error}`, d, { user: by, data: { session_id: s.id } });
  if (s.status === "expired") activity(s.ended_at!, "remote.failed", "warning", "Remote control request expired without a connection being accepted.", d, { user: by, data: { session_id: s.id, expired: true } });
}
activity(hoursAgo(26), "device.offline", "warning", "BWL-WS-102 went offline", BWL_WS102);
activity(hoursAgo(7), "backup.failed", "error", "Backup failed: Offsite copy of BWL-FS01 (Job finished with errors: 2 files could not be read because they were in use.)", null, { clientId: 3, data: { backup_monitor_id: 3 } });
activity(daysAgo(1.2), "agent.update_offered", "info", `Agent update to ${AGENT_VERSION} offered (rollout); the device is offline, so it updates when it reconnects`, BWL_WS102);
activity(daysAgo(1.6), "device.recovery_key_stored", "success", "BitLocker recovery key stored for C:", HVD_LT202);
activity(hoursAgo(2.4), "fields.updated", "info", "Custom field Location changed", SRA_LT201, { user: MARCUS.name });
activities.sort(byNewest("ts"));
activities.forEach((a, i) => (a.id = 90_000 - i));

// ---------------------------------------------------------------- keep the device rows in step

function syncDevice(d: DemoDevice) {
  const own = patches.filter((p) => p.device_id === d.id);
  const count = (s: string) => own.filter((p) => p.status === s).length;
  const installed = own.map((p) => p.installed_at).filter(Boolean).sort() as string[];
  d.patch_summary.pending = count("pending");
  d.patch_summary.approved = count("approved");
  d.patch_summary.failed = count("failed");
  d.patch_summary.rejected = count("rejected");
  if (installed.length) d.patch_summary.last_install_at = installed[installed.length - 1]!;
  d.open_alerts = alerts.filter((a) => a.device_id === d.id && a.status !== "resolved").length;
  d.active_threats = threats.filter((t) => t.device_id === d.id && (t.status === "active" || t.status === "failed")).length;
}
devices.forEach(syncDevice);

// ---------------------------------------------------------------- device list filters

const healthRank: Record<string, number> = { unhealthy: 0, attention: 1, unknown: 2, healthy: 3 };
const truthy = (v: string | null) => (v === null ? null : v === "true" || v === "1");
function matchesDeviceFilters(d: DemoDevice, get: (k: string) => string | null): boolean {
  const bool = (k: string, value: boolean) => {
    const want = truthy(get(k));
    return want === null || want === value;
  };
  const approval = get("approval") || "approved";
  if (approval !== "all" && d.approval !== approval) return false;
  if (get("role") && d.role !== get("role")) return false;
  if (get("health") && !get("health")!.split(",").includes(d.health)) return false;
  if (get("os") && !`${d.os_name} ${d.os_version}`.toLowerCase().includes(get("os")!.toLowerCase())) return false;
  if (get("tag") && !d.tags.includes(get("tag")!)) return false;
  if (get("folder_id")) {
    const f = folderById(Number(get("folder_id")));
    if (f && f.kind !== "global" && !subtree(f.id).has(d.folder_id ?? -1)) return false;
  }
  if (get("policy_id") && !appliedPolicies(d).some((l) => String(l.policy_id) === get("policy_id"))) return false;
  const titles = () => softwareByDevice.get(d.id)!.map((s) => s.name.toLowerCase());
  if (get("software") && !titles().some((t) => t.includes(get("software")!.toLowerCase()))) return false;
  if (get("missing_software") && titles().some((t) => t.includes(get("missing_software")!.toLowerCase()))) return false;
  if (get("patch") && !patches.some((p) => p.device_id === d.id && p.update_id === get("patch") && p.status !== "installed")) return false;
  const text = (get("q") ?? "").trim().toLowerCase();
  if (text && ![d.hostname, d.display_name, d.last_user, d.serial, d.os_name, d.client_name, ...d.local_ips].some((v) => (v ?? "").toLowerCase().includes(text))) return false;
  return bool("online", d.online) && bool("reboot_pending", d.reboot_pending) && bool("isolated", d.isolation_desired || d.isolation_actual)
    && bool("maintenance", d.in_maintenance) && bool("virtual", d.is_virtual) && bool("threats", d.active_threats > 0) && bool("alerts", d.open_alerts > 0)
    && bool("patches_pending", d.patch_summary.pending > 0) && bool("patches_failed", d.patch_summary.failed > 0)
    && bool("claims", d.claims_waiting > 0);
}
/** The approved devices in a saved group, for a configuration's pilot. */
export function groupDevices(id: number): DemoDevice[] {
  const group = groups.find((g) => g.id === id);
  return group ? devices.filter((d) => matchesDeviceFilters(d, (k) => group.filters[k] ?? null)) : [];
}
export const groupName = (id: number) => groups.find((g) => g.id === id)?.name ?? "";
function deviceList(ctx: Ctx) {
  const q = ctx.query;
  let rows = devices.filter((d) => inClient(ctx, d.client_id) && matchesDeviceFilters(d, (k) => q.get(k)));
  const group = groups.find((g) => String(g.id) === q.get("group_id"));
  if (group) rows = rows.filter((d) => matchesDeviceFilters(d, (k) => group.filters[k] ?? null));
  const sort = q.get("sort") || "";
  const desc = sort.startsWith("-");
  const key = sort.replace(/^-/, "");
  // The meters and Updates column, as the list shows them; a device without a value sorts last either way.
  const value = (d: DemoDevice): string | number | null => {
    const m = d.metrics;
    switch (key) {
      case "cpu": return m?.cpu_percent ?? null;
      case "mem": return m?.mem_total ? (m.mem_used ?? 0) / m.mem_total : null;
      case "disk": {
        const off = unmonitoredVolumes(d) ?? [];
        const used = (m?.volumes ?? []).filter((v) => v.total > 0 && !off.some((o) => sameVolume(o, v.name))).map((v) => (v.total - v.free) / v.total);
        return used.length ? Math.max(...used) : null;
      }
      case "patches": return (d.patch_summary?.pending ?? 0) + (d.patch_summary?.failed ?? 0);
      case "client": return d.client_name;
      case "os": return d.os_name;
      case "last_seen_at": return d.last_seen_at;
      case "health": return healthRank[d.health] ?? 9;
      case "last_user": return d.last_user ?? "";
      case "role": return d.role;
      case "created_at": return d.created_at;
      default: return d.hostname;
    }
  };
  rows = [...rows].sort((a, b) => {
    const x = value(a);
    const y = value(b);
    if (x === null || y === null) return (x === null ? 1 : 0) - (y === null ? 1 : 0) || a.hostname.localeCompare(b.hostname);
    const c = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
    return (desc ? -c : c) || a.hostname.localeCompare(b.hostname);
  });
  return paged(rows.map(listRow), ctx);
}

// ---------------------------------------------------------------- what needs a live device

const actionNames: Record<string, string> = {
  reboot: "Restarting devices", shutdown: "Shutting down devices", inventory: "Refreshing inventory", patch_scan: "Scanning for updates",
  patch_install: "Installing updates", av_scan: "Antivirus scans", av_update: "Updating definitions", av_threat_action: "Acting on threats",
  av_enable: "Turning on Defender protections", software_install: "Installing software", software_uninstall: "Uninstalling software",
  software_upgrade: "Upgrading software", process_kill: "Ending processes", list_processes: "Listing processes", run: "Running scripts",
  isolate: "Lockdown", release: "Lockdown", update_agent: "Agent updates", policy_refresh: "Refreshing a policy",
};
const actionUnavailable = (action: string) => unavailable(actionNames[action] ?? "This action");

function remember(kind: string, severity: string, message: string, d: DemoDevice | null, clientId: number | null, data: Record<string, unknown> | null) {
  activities.unshift({
    id: newId(), ts: nowIso(), kind, severity, message, device_id: d?.id ?? null, device_name: d?.hostname ?? null, client_id: clientId,
    client_name: clients.find((c) => c.id === clientId)?.name ?? null, user_name: ALEX.name, data,
  });
}

// ---------------------------------------------------------------- folder changes, kept for the visit

const MAX_FOLDER_DEPTH = 8; // folders below a client root
const AUTO_CLASSES = ["windows_workstation", "windows_server", "linux", "macos"];
/** Folders between a folder and its client root, the folder included (a client root is 0). */
const folderDepth = (id: number) => folderChain(id).filter((f) => f.kind === "folder").length;
function folderName(v: unknown): string {
  const name = String(v ?? "").trim();
  if (!name) throw new DemoError(400, "name is required", "bad_request");
  if (name.length > 100) throw new DemoError(400, "a folder name can be at most 100 characters", "bad_request");
  return name;
}
const nameTaken = (parentId: number, name: string, except?: number) =>
  folderRows.some((f) => f.parent_id === parentId && f.id !== except && f.name.toLowerCase() === name.toLowerCase());
function autoClasses(v: unknown): string[] {
  const list = Array.isArray(v) ? v.map(String) : [];
  if (list.some((c) => !AUTO_CLASSES.includes(c))) throw new DemoError(400, "auto_classes can hold windows_workstation, windows_server, linux, and macos", "bad_request");
  return [...new Set(list)];
}
function levelPolicies(v: unknown): number[] {
  const ids = Array.isArray(v) ? v.map(Number) : [];
  if (ids.length > 20) throw new DemoError(400, "a folder can have at most 20 policies", "bad_request");
  if (new Set(ids).size !== ids.length) throw new DemoError(400, "a policy can be listed only once per folder", "bad_request");
  if (ids.some((id) => !policyDefs.some((p) => p.id === id))) throw new DemoError(400, "one of the policies does not exist", "bad_request");
  return ids;
}
const nextPosition = (parentId: number) => Math.max(-1, ...folderRows.filter((f) => f.parent_id === parentId).map((f) => f.position)) + 1;

/** POST /rmm/device-folders {parent_id, name, auto_classes?, policy_ids?}: a folder under a client root or another folder. */
function createFolder(c: Ctx) {
  const b = (c.body ?? {}) as Record<string, unknown>;
  if (b.parent_id == null) throw new DemoError(400, "parent_id is required (the client root or another folder)", "bad_request");
  const name = folderName(b.name);
  const parent = folderById(Number(b.parent_id));
  if (!parent) throw new DemoError(404, "folder not found", "not_found");
  if (parent.kind === "global") throw new DemoError(400, "folders belong to a client: create it under a client", "bad_request");
  if (folderDepth(parent.id) + 1 > MAX_FOLDER_DEPTH) throw new DemoError(400, `folders can be at most ${MAX_FOLDER_DEPTH} levels deep`, "bad_request");
  if (nameTaken(parent.id, name)) throw new DemoError(409, "a folder with that name already exists here", "conflict");
  const row: FolderRow = {
    id: newId(), client_id: parent.client_id, client_name: parent.client_name, parent_id: parent.id, kind: "folder", name, position: nextPosition(parent.id),
    replace_inherited: b.replace_inherited === true, auto_classes: autoClasses(b.auto_classes), policyIds: b.policy_ids === undefined ? [] : levelPolicies(b.policy_ids),
  };
  folderRows.push(row);
  return { id: row.id };
}

/** PATCH /rmm/device-folders/{id} {name?, parent_id?, position?, replace_inherited?, auto_classes?, policy_ids?}, with the server's rules. */
function updateFolder(c: Ctx) {
  const f = folderById(Number(c.params.id));
  if (!f) throw new DemoError(404, "folder not found", "not_found");
  const b = (c.body ?? {}) as Record<string, unknown>;
  const has = (k: string) => b[k] !== undefined;
  if (f.kind === "global" && ["name", "parent_id", "position", "replace_inherited", "auto_classes"].some(has)) {
    throw new DemoError(400, "the global level has only a policy list", "bad_request");
  }
  if (f.kind === "client" && ["name", "parent_id", "position", "auto_classes"].some(has)) {
    throw new DemoError(400, "a client's root folder has only a policy list and the replace-inherited setting", "bad_request");
  }
  // Check everything first, so a refused change leaves the folder as it was.
  const name = has("name") ? folderName(b.name) : f.name;
  if (has("name") && nameTaken(f.parent_id!, name, f.id)) throw new DemoError(409, "a folder with that name already exists here", "conflict");
  let into: FolderRow | undefined;
  if (has("parent_id") && Number(b.parent_id) !== f.parent_id) {
    into = folderById(Number(b.parent_id));
    if (!into) throw new DemoError(404, "folder not found", "not_found");
    if (into.client_id == null || into.client_id !== f.client_id) throw new DemoError(400, "a folder can move only within its client", "bad_request");
    if (subtree(f.id).has(into.id)) throw new DemoError(400, "a folder cannot move into itself or one of its subfolders", "bad_request");
    const below = Math.max(...[...subtree(f.id)].map((id) => folderDepth(id) - folderDepth(f.id)));
    if (folderDepth(into.id) + 1 + below > MAX_FOLDER_DEPTH) throw new DemoError(400, `folders can be at most ${MAX_FOLDER_DEPTH} levels deep`, "bad_request");
    if (nameTaken(into.id, name, f.id)) throw new DemoError(409, "a folder with that name already exists there", "conflict");
  }
  const classes = has("auto_classes") ? autoClasses(b.auto_classes) : f.auto_classes;
  const policyIds = has("policy_ids") ? levelPolicies(b.policy_ids) : f.policyIds;

  f.name = name;
  if (into) {
    f.position = nextPosition(into.id);
    f.parent_id = into.id;
  }
  if (has("position")) {
    // Move to that place among its siblings; the others keep their order.
    const at = Math.max(0, Number(b.position) || 0);
    const siblings = folderRows.filter((x) => x.parent_id === f.parent_id && x.id !== f.id)
      .sort((x, y) => x.position - y.position || x.name.toLowerCase().localeCompare(y.name.toLowerCase()) || x.id - y.id);
    siblings.forEach((x, i) => (x.position = i >= at ? i + 1 : i));
    f.position = Math.min(at, siblings.length);
  }
  if (has("replace_inherited")) f.replace_inherited = b.replace_inherited === true;
  f.auto_classes = classes;
  f.policyIds = policyIds;
  return { id: f.id };
}

/** DELETE /rmm/device-folders/{id}: its devices move up to the parent folder; a folder with subfolders is refused. */
function deleteFolder(c: Ctx) {
  const f = folderById(Number(c.params.id));
  if (!f) throw new DemoError(404, "folder not found", "not_found");
  if (f.kind !== "folder") throw new DemoError(400, "the global level and client roots cannot be deleted", "bad_request");
  if (folderRows.some((x) => x.parent_id === f.id)) throw new DemoError(409, "this folder has subfolders; move or delete them first", "conflict");
  const moving = devices.filter((d) => d.folder_id === f.id);
  for (const d of moving) d.folder_id = f.parent_id;
  folderRows.splice(folderRows.indexOf(f), 1);
  return { ok: true, devices_moved: moving.length };
}

/** The bulk "move_folder" action: each device into a folder of its own client. */
function moveDevices(ids: number[], folderId: number) {
  const folder = folderById(folderId);
  let done = 0;
  const failed: { device_id: number; error: string }[] = [];
  for (const id of ids) {
    const d = devices.find((x) => x.id === id);
    if (!d) failed.push({ device_id: id, error: "device not found" });
    else if (!folder || folder.client_id !== d.client_id) failed.push({ device_id: id, error: "that folder belongs to another client" });
    else {
      d.folder_id = folder.id;
      done++;
    }
  }
  return { done, failed, warnings: [] };
}

/** Settings > Device folders: the structure a new client starts with, kept for the visit. */
type TemplateNode = { id?: number; name: string; replace_inherited: boolean; auto_classes: string[]; policy_ids: number[]; children: TemplateNode[] };
let folderTemplate: TemplateNode[] = [
  { name: "Servers", replace_inherited: false, auto_classes: ["windows_server"], policy_ids: [], children: [] },
  { name: "Workstations", replace_inherited: false, auto_classes: ["windows_workstation"], policy_ids: [], children: [] },
  { name: "Laptops", replace_inherited: false, auto_classes: [], policy_ids: [], children: [] },
];
function templateJson(list: TemplateNode[], next = { id: 1 }): unknown[] {
  return list.map((n) => {
    const id = next.id++;
    return {
      id, name: n.name, replace_inherited: n.replace_inherited, auto_classes: n.auto_classes, policy_ids: n.policy_ids,
      policies: n.policy_ids.map((pid) => {
        const p = policyDef(pid);
        return { id: p.id, name: p.name, device_class: p.device_class, enabled: p.enabled };
      }),
      children: templateJson(n.children, next),
    };
  });
}
function putFolderTemplate(c: Ctx) {
  const read = (v: unknown, depth: number): TemplateNode[] => {
    const list = Array.isArray(v) ? v : [];
    if (depth > MAX_FOLDER_DEPTH && list.length) throw new DemoError(400, `folders can be at most ${MAX_FOLDER_DEPTH} levels deep`, "bad_request");
    const seen = new Set<string>();
    return list.map((raw: Record<string, unknown>) => {
      const name = folderName(raw?.name);
      if (seen.has(name.toLowerCase())) throw new DemoError(400, `two folders named "${name}" sit side by side`, "bad_request");
      seen.add(name.toLowerCase());
      return {
        name, replace_inherited: raw.replace_inherited === true, auto_classes: autoClasses(raw.auto_classes), policy_ids: levelPolicies(raw.policy_ids),
        children: read(raw.children, depth + 1),
      };
    });
  };
  folderTemplate = read((c.body as { folders?: unknown } | null)?.folders, 1);
  return { folders: templateJson(folderTemplate) };
}

// ---------------------------------------------------------------- routes

export function register() {
  // Devices
  get("/rmm/devices", deviceList);
  get("/rmm/devices/:id", (c) => detail(find(devices, c.params.id!, "device")));
  // The device Settings tab's General card and folder, kept until the page reloads. Anything else (client, overrides) is not saved.
  on("PATCH", "/rmm/devices/:id", (c) => {
    const d = find(devices, c.params.id!, "device");
    const b = (c.body ?? {}) as Record<string, unknown>;
    if (Object.keys(b).some((k) => !["display_name", "description", "role", "tags", "notes", "type_override", "folder_id"].includes(k))) throw notSaved();
    if ("folder_id" in b) {
      const f = folderById(Number(b.folder_id));
      if (!f || f.client_id !== d.client_id) throw new DemoError(400, "that folder does not belong to the device's client", "bad_request");
      d.folder_id = f.id;
    }
    const text = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim() : null);
    if ("role" in b) {
      if (b.role !== "workstation" && b.role !== "server") throw new DemoError(400, "role must be workstation or server", "bad_request");
      d.role = b.role;
    }
    if ("type_override" in b) {
      const t = b.type_override === "" ? null : b.type_override;
      if (t !== null && !["laptop", "desktop", "tablet", "server", "vm"].includes(String(t))) {
        throw new DemoError(400, "type_override must be laptop, desktop, tablet, server, vm, or null", "bad_request");
      }
      d.type_override = t as DemoDeviceType | null;
    }
    if ("display_name" in b) d.display_name = text(b.display_name);
    if ("description" in b) d.description = text(b.description);
    if ("tags" in b && Array.isArray(b.tags)) d.tags = b.tags.map(String);
    if ("notes" in b) {
      const n = text(b.notes);
      if (n) deviceNotes[d.id] = n;
      else delete deviceNotes[d.id];
    }
    d.device_type_detected = detectedType(d.is_virtual, d.role, d.model, deviceChassis(d.id));
    d.device_type = d.type_override ?? d.device_type_detected;
    return detail(d);
  });
  // The decision about a waiting computer, kept until the page reloads.
  on("POST", "/rmm/devices/:id/claims/:cid/:decision", (c) => {
    const d = find(devices, c.params.id!, "device");
    const at = claims.findIndex((x) => x.deviceId === d.id && String(x.claim.id) === c.params.cid);
    if (at < 0) throw new DemoError(409, "this computer does not wait for a decision any more; reload the page", "conflict");
    claims.splice(at, 1);
    d.claims_waiting = claimsOf(d).length;
    for (const a of alerts) {
      if (a.device_id === d.id && a.condition_key === "enroll_claim" && a.status !== "resolved") Object.assign(a, { status: "resolved", resolved_at: new Date().toISOString() });
    }
    d.open_alerts = alerts.filter((a) => a.device_id === d.id && a.status !== "resolved").length;
    return detail(d);
  });
  get("/rmm/devices/:id/metrics", (c) => metricSeries(find(devices, c.params.id!, "device"), Math.min(168, Math.max(1, Number(c.query.get("hours") || 24)))));
  get("/rmm/devices/:id/software", (c) => {
    const rows = softwareByDevice.get(find(devices, c.params.id!, "device").id)!;
    return list(rows, c, { search: ["name", "publisher", "package_id"] });
  });
  get("/rmm/devices/:id/policy", (c) => devicePolicy(find(devices, c.params.id!, "device")));
  get("/rmm/devices/:id/threats", (c) => {
    const d = find(devices, c.params.id!, "device");
    const statuses = qList(c, "status");
    return paged(threats.filter((t) => t.device_id === d.id && (!statuses || statuses.includes(t.status))).sort(byNewest("detected_at")).map(threatRow), c);
  });
  get("/rmm/devices/:id/encryption", (c) => encryption(find(devices, c.params.id!, "device")));
  get("/rmm/devices/:id/volume-exclusions", (c) => {
    const items = exclusionsOf(find(devices, c.params.id!, "device"));
    return { items, total: items.length };
  });
  on("POST", "/rmm/devices/:id/volume-exclusions", (c) => {
    const d = find(devices, c.params.id!, "device");
    const typed = volumeKey(String(c.body?.volume ?? ""));
    const reason = String(c.body?.reason ?? "").trim();
    if (!typed) throw new DemoError(400, "volume is required, as the device reports it (for example E:)");
    if (!reason) throw new DemoError(400, "say why this volume is not monitored");
    const reported = d.metrics?.volumes.find((v) => sameVolume(v.name, typed));
    const own = volumeExclusions.get(d.id) ?? [];
    const existing = own.find((x) => sameVolume(x.volume, typed));
    const volume = reported ? volumeKey(reported.name) : existing?.volume ?? typed;
    const row: VolumeExclusionRow = { volume, label: reported?.label ?? existing?.label ?? null, reason, excluded_at: nowIso(), excluded_by_name: ALEX.name };
    volumeExclusions.set(d.id, [...own.filter((x) => x !== existing), row]);
    // Its open low disk space alerts are resolved, as on the server.
    const open = alerts.filter((a) => a.device_id === d.id && a.kind === "disk_free" && a.status !== "resolved"
      && (typeof a.data?.volume === "string" ? sameVolume(a.data.volume, volume) : (a.message ?? "").toLowerCase().startsWith(`volume ${volume.toLowerCase()} has `)));
    for (const a of open) {
      Object.assign(a, { status: "resolved", resolved_at: nowIso() });
      remember("alert.reset", "success", `Alert reset: ${a.title}`, d, d.client_id, { alert_id: a.id });
    }
    syncDevice(d);
    remember("device.volume_monitoring", "info", existing ? `Changed the reason volume ${volume} is not monitored: ${reason}` : `Stopped monitoring volume ${volume}: ${reason}`,
      d, d.client_id, { volume, monitored: false });
    return { ok: true, volume, resolved_alerts: open.length };
  });
  on("DELETE", "/rmm/devices/:id/volume-exclusions", (c) => {
    const d = find(devices, c.params.id!, "device");
    const typed = volumeKey(c.query.get("volume") ?? "");
    const own = volumeExclusions.get(d.id) ?? [];
    const existing = own.find((x) => sameVolume(x.volume, typed));
    if (!existing) throw new DemoError(404, `volume ${typed} among the volumes not monitored on this device not found`, "not_found");
    volumeExclusions.set(d.id, own.filter((x) => x !== existing));
    remember("device.volume_monitoring", "info", `Resumed monitoring volume ${existing.volume}`, d, d.client_id, { volume: existing.volume, monitored: true });
    return { ok: true, volume: existing.volume };
  });
  get("/rmm/devices/:id/desktop-preview", (c) => desktopPreview(find(devices, c.params.id!, "device")));
  on("POST", "/rmm/devices/:id/desktop-preview/capture", () => { throw unavailable("Desktop preview capture"); });
  get("/rmm/devices/:id/custom-fields", (c) => {
    const items = customFields(find(devices, c.params.id!, "device"));
    return { items, total: items.length };
  });
  on("PUT", "/rmm/devices/:id/custom-fields", (c) => {
    const d = find(devices, c.params.id!, "device");
    saveValues("device", d.id, c, ALEX.name);
    const items = customFields(d);
    return { items, total: items.length };
  });
  on("POST", "/rmm/devices/:id/custom-fields/:key/reveal", () => { throw unavailable("Showing secret fields"); });
  get("/rmm/devices/:id/update-failures", (c) => updateFailures(find(devices, c.params.id!, "device")));
  on("POST", "/rmm/devices/:id/update-repairs", () => { throw unavailable("Repairing Windows Update"); });
  // Ghost Shell (eligibility, workspaces, panels, and the terminal) lives in ghost.ts.
  on("POST", "/rmm/devices/:id/actions", (c) => { throw actionUnavailable(String(c.body?.action ?? "")); });
  on("POST", "/rmm/devices/:id/run", () => { throw unavailable("Running scripts"); });
  on("POST", "/rmm/devices/:id/isolate", () => { throw unavailable("Lockdown"); });
  on("POST", "/rmm/devices/:id/release", () => { throw unavailable("Lockdown"); });
  on("POST", "/rmm/devices/:id/remote", () => { throw unavailable("Remote control"); });
  on("POST", "/rmm/devices/:id/bitlocker", () => { throw unavailable("Turning BitLocker on"); });
  on("POST", "/rmm/devices/:id/update-agent", () => { throw unavailable("Agent updates"); });
  on("POST", "/rmm/devices/:id/netbox-sync", () => { throw unavailable("NetBox sync"); });
  on("POST", "/rmm/devices/bulk", (c) => {
    const action = String(c.body?.action ?? "");
    if (action === "move_folder") {
      const folderId = Number(c.body?.params?.folder_id);
      if (!(folderId > 0)) throw new DemoError(400, "params.folder_id is required", "bad_request");
      return moveDevices(((c.body?.device_ids ?? []) as unknown[]).map(Number), folderId);
    }
    if (["approve", "reject", "maintenance", "end_maintenance"].includes(action)) throw notSaved();
    throw actionUnavailable(action);
  });

  // Folders, groups, policies
  get("/rmm/device-folders", (c) => {
    const items = folderList(qNum(c, "client_id"));
    return { items, total: items.length };
  });
  on("POST", "/rmm/device-folders", createFolder);
  on("PATCH", "/rmm/device-folders/:id", updateFolder);
  on("DELETE", "/rmm/device-folders/:id", deleteFolder);
  get("/rmm/folder-template", () => ({ folders: templateJson(folderTemplate) }));
  on("PUT", "/rmm/folder-template", putFolderTemplate);
  on("POST", "/rmm/folder-template/apply", () => { throw notSaved(); });
  // Add device: a made-up deployment ID per folder, and the commands built from it as the server does.
  get("/rmm/device-folders/:id/install", (c) => {
    const f = folderRows.find((x) => x.id === Number(c.params.id));
    if (!f || f.kind === "global") throw new DemoError(404, "folder not found", "not_found");
    const client = clients.find((x) => x.id === f.client_id)!;
    const deployId = demoDeployId(f.id);
    // The address the HTTPS page shows (core.ts).
    const server = "https://kajigger.brightline-it.example";
    const install = `& ([scriptblock]::Create((irm '${server}/agent/v1/install.ps1'))) -Deploy '${deployId}'`;
    return {
      folder_id: f.id, kind: f.kind, name: f.kind === "client" ? client.name : f.name, deploy_id: deployId,
      client_id: client.id, client_name: client.name, device_approval: client.device_approval,
      // The install command leaves a computer that has the agent alone; the reinstall command replaces it there.
      install_command: install, reinstall_command: `${install} -Force`,
      manual_command: `.\\itkj-agent.exe install --server ${server} --deploy ${deployId}`,
      download_url: "https://github.com/Slopapalooza/it-kajigger/releases/latest", agent_published: true, plain_http: false,
    };
  });
  get("/rmm/enrollment-tokens", () => ({ items: [], total: 0 }));
  get("/rmm/groups", (c) => list(groups, c, { defaultSort: "name" }));
  get("/rmm/groups/:id", (c) => find(groups, c.params.id!, "group"));
  get("/rmm/policies", (c) => list(policies(), c, { defaultSort: "name" }));
  get("/rmm/policies/:id", (c) => policyDetail(c.params.id!));
  on("POST", "/rmm/policies/:id/refresh", () => { throw actionUnavailable("policy_refresh"); });
  get("/rmm/asr-rules", () => ({ items: asrCatalog, total: asrCatalog.length }));

  // Alerts
  get("/rmm/alerts", (c) => {
    const status = c.query.get("status") || "active";
    const severities = qList(c, "severity");
    const text = qText(c);
    const rows = alerts.map(alertRow).filter((a) =>
      inClient(c, a.client_id)
      && (!qNum(c, "device_id") || a.device_id === qNum(c, "device_id"))
      && (!qNum(c, "id") || a.id === qNum(c, "id"))
      && (status === "all" || (status === "active" ? a.status !== "resolved" : a.status === status))
      && (!severities || severities.includes(a.severity))
      && (!text || `${a.title} ${a.message ?? ""} ${a.device_name ?? ""}`.toLowerCase().includes(text)))
      .sort((a, b) => Number(a.status === "resolved") - Number(b.status === "resolved") || (severityRank[a.severity] ?? 4) - (severityRank[b.severity] ?? 4) || b.triggered_at.localeCompare(a.triggered_at));
    return paged(rows, c);
  });
  on("POST", "/rmm/alerts/:id/ack", (c) => {
    const a = find(alerts, c.params.id!, "alert");
    if (a.status === "open") {
      Object.assign(a, { status: "acknowledged", acknowledged_at: nowIso(), acknowledged_by: ALEX.id });
      remember("alert.acknowledged", "info", `Alert acknowledged by ${ALEX.name}: ${a.title}`, devById(a.device_id) ?? null, a.client_id, { alert_id: a.id });
    }
    return { ok: true };
  });
  on("POST", "/rmm/alerts/:id/resolve", (c) => {
    const a = find(alerts, c.params.id!, "alert");
    if (a.status !== "resolved") {
      Object.assign(a, { status: "resolved", resolved_at: nowIso() });
      const d = devById(a.device_id) ?? null;
      if (d) syncDevice(d);
      remember("alert.reset", "success", `Alert resolved by ${ALEX.name}: ${a.title}`, d, a.client_id, { alert_id: a.id });
    }
    return { ok: true };
  });
  on("POST", "/rmm/alerts/:id/ticket", () => { throw notSaved(); });

  // Patching
  get("/rmm/patches", (c) => {
    const statuses = qList(c, "status");
    const severities = qList(c, "severity");
    const kind = c.query.get("kind");
    const deviceId = qNum(c, "device_id");
    const updateId = c.query.get("update_id");
    const text = qText(c);
    const rows = patches.filter((p) => {
      const d = devById(p.device_id)!;
      return inClient(c, d.client_id) && (!deviceId || p.device_id === deviceId) && (!updateId || p.update_id === updateId)
        && (kind !== "os" && kind !== "software" || p.kind === kind) && (!statuses || statuses.includes(p.status)) && (!severities || severities.includes(ratedSeverity(p)))
        && (!text || `${p.title} ${p.kb ?? ""} ${p.update_id}`.toLowerCase().includes(text));
    });
    if (deviceId || updateId) {
      const sevRank = ["critical", "important", "moderate", "low", "unspecified"];
      return paged([...rows].sort((a, b) => sevRank.indexOf(ratedSeverity(a)) - sevRank.indexOf(ratedSeverity(b)) || a.title.localeCompare(b.title) || a.id - b.id).map(patchRow), c);
    }
    return paged(patchUpdates(rows), c);
  });
  on("POST", "/rmm/patches/decide", (c) => {
    const body = c.body ?? {};
    const action = String(body.action ?? "");
    if (!["approve", "reject", "reset"].includes(action)) throw new DemoError(400, "action must be approve, reject, or reset", "bad_request");
    const ids: number[] = Array.isArray(body.ids) ? body.ids.map(Number) : [];
    const targets = ids.length
      ? patches.filter((p) => ids.includes(p.id))
      : patches.filter((p) => p.update_id === body.update_id && (!body.kind || p.kind === body.kind) && (!body.client_id || devById(p.device_id)!.client_id === Number(body.client_id)));
    let updated = 0;
    for (const p of targets) {
      if (p.status === "installed") continue;
      p.status = action === "approve" ? "approved" : action === "reject" ? "rejected" : "pending";
      p.decided_by = action === "reset" ? null : ALEX.name;
      p.error = null;
      p.failed_tries = 0;
      p.last_failed_at = null;
      p.retry_after = null;
      p.auto_approve_at = null;
      updated++;
    }
    new Set(targets.map((p) => p.device_id)).forEach((id) => syncDevice(devById(id)!));
    if (updated && action !== "reset") {
      const first = targets[0]!;
      remember(`patch.${action === "approve" ? "approved" : "rejected"}`, "info", `${action === "approve" ? "Approved" : "Rejected"} ${first.title} on ${updated} ${updated === 1 ? "device" : "devices"}`,
        targets.length === 1 ? devById(first.device_id)! : null, targets.length === 1 ? devById(first.device_id)!.client_id : null, null);
    }
    let ruleId: number | undefined;
    if (body.rule && body.update_id && action !== "reset") {
      const first = targets[0];
      ruleId = newId();
      patchRules.unshift({
        id: ruleId, action, match_type: "update", match: String(body.update_id).toLowerCase(), kind: first?.kind ?? body.kind ?? "os", kb: first?.kb ?? null, title: first?.title ?? null,
        optional: false, defer_days: null,
        global: !!body.rule.global, note: body.rule.note || null, policies: (body.rule.policy_ids ?? []).map((id: number) => ({ id, name: policyDef(id)?.name ?? `Policy ${id}` })),
        created_by: ALEX.id, created_at: nowIso(), updated_at: nowIso(), created_by_name: ALEX.name,
      });
    }
    return { updated, ...(ruleId ? { rule_id: ruleId, rule_updated: 0 } : {}) };
  });
  get("/rmm/patch-rules", (c) => {
    const action = c.query.get("action");
    const items = patchRules.filter((r) => !action || r.action === action);
    return { items, total: items.length };
  });
  on("POST", "/rmm/patch-rules", (c) => {
    const b = c.body ?? {};
    const id = newId();
    patchRules.unshift({
      id, action: b.action, match_type: b.match_type, match: /^kb\d+$/i.test(b.match ?? "") ? String(b.match).toUpperCase() : String(b.match ?? "").toLowerCase(),
      kind: b.match_type === "update" ? (b.kind === "os" || b.kind === "software" ? b.kind : null) : "os", kb: /^kb\d+$/i.test(b.match ?? "") ? String(b.match).toUpperCase() : null,
      title: b.match_type === "update" && b.title ? String(b.title) : null, global: !!b.global, note: b.note || null, policies: (b.policy_ids ?? []).map((pid: number) => ({ id: pid, name: policyDef(pid)?.name ?? `Policy ${pid}` })),
      created_by: ALEX.id, created_at: nowIso(), updated_at: nowIso(), created_by_name: ALEX.name,
      optional: b.match_type !== "update" && !!b.optional, defer_days: b.match_type !== "update" && typeof b.defer_days === "number" ? b.defer_days : null,
    });
    return { id, updated: 0 };
  });
  on("PATCH", "/rmm/patch-rules/:id", (c) => {
    const r = find(patchRules, c.params.id!, "rule");
    const b = c.body ?? {};
    Object.assign(r, {
      ...(b.global !== undefined ? { global: !!b.global } : {}), ...(b.note !== undefined ? { note: b.note || null } : {}),
      ...(r.match_type !== "update" && b.optional !== undefined ? { optional: !!b.optional } : {}),
      ...(r.match_type !== "update" && b.defer_days !== undefined ? { defer_days: typeof b.defer_days === "number" ? b.defer_days : null } : {}),
      ...(b.policy_ids ? { policies: b.policy_ids.map((pid: number) => ({ id: pid, name: policyDef(pid)?.name ?? `Policy ${pid}` })) } : {}), updated_at: nowIso(),
    });
    return { updated: 0 };
  });
  on("DELETE", "/rmm/patch-rules/:id", (c) => {
    const i = patchRules.findIndex((r) => String(r.id) === c.params.id);
    if (i < 0) throw new DemoError(404, "rule not found", "not_found");
    patchRules.splice(i, 1);
    return { ok: true };
  });

  // Antivirus and threats
  get("/rmm/antivirus", (c) => {
    const text = qText(c);
    const rows = devices.filter((d) => inClient(c, d.client_id) && (!text || d.hostname.toLowerCase().includes(text)))
      .sort((a, b) => b.active_threats - a.active_threats || Number(b.online) - Number(a.online) || Number(a.av_realtime) - Number(b.av_realtime) || a.hostname.localeCompare(b.hostname))
      .map((d) => {
        const av = avInfo(d);
        return {
          id: d.id, client_id: d.client_id, client_name: d.client_name, device_name: d.hostname, online: d.online, role: d.role, health: d.health,
          isolation_actual: d.isolation_actual, isolation_desired: d.isolation_desired, product: av.product, status: av.status, other_products: av.other_products,
          preferences: av.preferences, policy_locks: av.policy_locks, active_threats: d.active_threats, total_threats: threats.filter((t) => t.device_id === d.id).length,
          defender_managed: devicePolicy(d).config.antivirus?.manage === true, status_error: null, ...avReport(d),
        };
      });
    return paged(rows, c);
  });
  get("/rmm/threats", (c) => {
    const statuses = qList(c, "status") ?? ["active", "failed"];
    const rows = threats.map(threatRow).filter((t) => inClient(c, t.client_id) && statuses.includes(t.status) && (!qNum(c, "device_id") || t.device_id === qNum(c, "device_id")))
      .sort(byNewest("detected_at"));
    return paged(rows, c);
  });

  // Software inventory
  get("/rmm/software", (c) => {
    const titles = new Map<string, { name: string; publisher: string | null; devices: number; versions: Set<string>; latest_version: string | null; package_id: string | null; icon_hash: null }>();
    for (const d of devices) {
      if (!inClient(c, d.client_id)) continue;
      for (const s of softwareByDevice.get(d.id)!) {
        const key = s.name.replace(/^7-Zip [\d.]+ /, "7-Zip ");
        const t = titles.get(key) ?? { name: key === "7-Zip (x64)" ? "7-Zip (x64)" : s.name, publisher: s.publisher, devices: 0, versions: new Set<string>(), latest_version: null, package_id: s.package_id, icon_hash: null };
        t.devices++;
        if (s.version) t.versions.add(s.version);
        titles.set(key, t);
      }
    }
    const text = qText(c);
    const rows = [...titles.values()].map((t) => {
      const versions = [...t.versions].sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
      return { ...t, versions: versions.length, latest_version: versions[0] ?? null };
    }).filter((t) => !text || `${t.name} ${t.publisher ?? ""}`.toLowerCase().includes(text));
    const sort = c.query.get("sort") || "-devices";
    const key = sort.replace(/^-/, "") as "name" | "devices" | "publisher" | "versions";
    rows.sort((a, b) => {
      const x = a[key] ?? "";
      const y = b[key] ?? "";
      const cmp = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y));
      return (sort.startsWith("-") ? -cmp : cmp) || a.name.localeCompare(b.name);
    });
    return paged(rows, c);
  });
  get("/rmm/software/devices", (c) => {
    const name = c.query.get("name") ?? "";
    const rows = devices.filter((d) => inClient(c, d.client_id)).flatMap((d) => softwareByDevice.get(d.id)!
      .filter((s) => s.name === name || (name.startsWith("7-Zip") && s.name.startsWith("7-Zip")))
      .map((s) => ({ device_id: d.id, device_name: d.hostname, client_id: d.client_id, client_name: d.client_name, online: d.online, version: s.version, install_date: s.install_date, source: s.source, package_id: s.package_id })));
    return paged(rows, c);
  });
  get("/rmm/choco/packages", () => {
    const items = softwareUpdates.map((u) => ({
      id: u.id, name: u.title, category: u.category, listed: true, devices: devices.filter((d) => installedKeys(d).includes(u.key)).length, seen_as: catalog[u.key]?.name ?? null,
    }));
    return { items, total: items.length };
  });
  get("/rmm/choco/search", () => ({ items: [], total: 0 }));

  // Jobs
  get("/rmm/jobs", (c) => {
    const status = c.query.get("status");
    const statuses = status === "active" ? ACTIVE_JOB : status ? status.split(",") : null;
    const text = qText(c);
    const rows = jobs.filter((j) => {
      const d = devById(j.device_id)!;
      return inClient(c, d.client_id) && (!qNum(c, "device_id") || j.device_id === qNum(c, "device_id")) && (!statuses || statuses.includes(j.status))
        && (!c.query.get("kind") || j.kind === c.query.get("kind")) && (!c.query.get("source") || j.source === c.query.get("source"))
        && (!qNum(c, "script_id") || j.script_id === qNum(c, "script_id")) && (!text || `${j.name} ${d.hostname}`.toLowerCase().includes(text));
    }).sort(byNewest("created_at")).map(jobRow);
    return paged(rows, c);
  });
  get("/rmm/jobs/:id", (c) => {
    const j = find(jobs, c.params.id!, "job");
    return { ...jobRow(j), output: j.output, result: j.result, note: null, payload: j.payload, device_online: devById(j.device_id)!.online };
  });
  on("POST", "/rmm/jobs/:id/cancel", () => { throw unavailable("Canceling jobs"); });

  // Remote sessions
  get("/rmm/remote/settings", () => ({
    enabled: true, rendezvous_address: "remote.brightline-it.example", relay_address: "remote.brightline-it.example", server_key: null, session_ttl_seconds: 600,
    device_token_check: true, effective_rendezvous: "remote.brightline-it.example:21116", effective_relay: "remote.brightline-it.example:21117",
    // A made-up public key, read from the rendezvous server's key file.
    effective_key: btoa(String.fromCharCode(...Array.from({ length: 32 }, (_, i) => hash(i, "remote-key") % 256))),
    key_source: "file", api_url: "https://kajigger.brightline-it.example", token_public_key: null, ready: true, not_ready_reason: null, devices_pending: 0,
    devices_pending_offline: 0, config_changed_at: daysAgo(40),
    guest: {
      enabled: true, url: "", effective_url: "https://kajigger.brightline-it.example", max_link_days: 7, notify_channels: true, ready: true, not_ready_reason: null,
      warnings: [], default_session_minutes: 180, max_session_minutes: 720, warn_minutes: 15,
    },
    support: {
      enabled: true, url: "", effective_url: "https://kajigger.brightline-it.example", page_url: "https://kajigger.brightline-it.example/support/",
      code_minutes: 1440, max_code_days: 3, wait_minutes: 30, session_minutes: 240, clipboard: true, file_transfer: true, audio: false, notify_channels: false,
      ready: true, not_ready_reason: null, warnings: [], short_code_minutes: 60, six_digit_paused_until: null,
    },
    packages: {
      remote: { version: REMOTE_VERSION, sha256: hash("remote-pkg").toString(16).padStart(8, "0").repeat(8), size: 6_291_456, created_at: daysAgo(14) },
      viewer: { version: REMOTE_VERSION, sha256: hash("viewer-pkg").toString(16).padStart(8, "0").repeat(8), size: 7_340_032, created_at: daysAgo(14) },
      support: { version: REMOTE_VERSION, sha256: hash("support-pkg").toString(16).padStart(8, "0").repeat(8), size: 6_815_744, created_at: daysAgo(14) },
    },
  }));
  get("/rmm/remote/sessions", (c) => {
    const status = c.query.get("status");
    const statuses = status === "open" ? ["arming", "armed", "launched", "connected"] : status ? status.split(",") : null;
    const guest = c.query.get("guest");
    const support = c.query.get("support");
    const rows = [...sessions.map(sessionRow), ...supportSessions.map(supportSessionRow)]
      .filter((s) => inClient(c, s.client_id) && (!qNum(c, "device_id") || s.device_id === qNum(c, "device_id")) && (!statuses || statuses.includes(s.status))
        && (!guest || (guest === "true") === ("guest_link_id" in s && !!s.guest_link_id)) && (!support || (support === "true") === ("support_request_id" in s)))
      .sort(byNewest("created_at"));
    return paged(rows, c);
  });
  // Remote support with a code
  get("/rmm/remote/support", (c) => {
    const state = c.query.get("state");
    const states = state === "live" ? ["code", "waiting", "connected"] : state === "entered" ? ["waiting", "connected"] : state ? [state] : null;
    const rows = supportRequests.map(supportRow).filter((r) => inClient(c, r.client_id) && (!states || states.includes(r.state))).sort(byNewest("created_at"));
    return paged(rows, c);
  });
  get("/rmm/remote/support/:id", (c) => supportRow(find(supportRequests, c.params.id!, "support request")));
  on("POST", "/rmm/remote/support", () => { throw unavailable("Remote support codes"); });
  on("POST", "/rmm/remote/support/:id/cancel", () => { throw unavailable("Remote support"); });
  on("POST", "/rmm/remote/support/:id/connect", () => { throw unavailable("Remote support"); });
  on("POST", "/rmm/remote/support/:id/launch", () => { throw unavailable("Remote support"); });
  get("/rmm/remote/sessions/:id", (c) => sessionRow(find(sessions, c.params.id!, "session")));
  get("/rmm/remote/sessions/:id/chat", (c) => {
    const s = find(sessions, c.params.id!, "session");
    const items = (chats[s.id] ?? []).map((m, i) => ({
      id: i + 1, sender: m.sender, sender_name: m.sender_name, body: m.body, sent_at: after(s.connected_at ?? s.created_at, m.offset), received_at: after(s.connected_at ?? s.created_at, m.offset + 1),
    }));
    return { items, total: items.length };
  });
  // Guest links
  get("/rmm/remote/guest-links", (c) => {
    const state = c.query.get("state");
    const text = qText(c);
    const rows = guestLinks.map(guestLinkRow).filter((l) => inClient(c, l.client_id) && (!qNum(c, "device_id") || l.device_id === qNum(c, "device_id"))
      && (!state || (state === "live" ? !!l.live_session : l.state === state))
      && (!text || `${l.guest_name} ${l.guest_org ?? ""} ${l.reason} ${l.device_name}`.toLowerCase().includes(text)))
      .sort(byNewest("created_at"));
    return paged(rows, c);
  });
  get("/rmm/remote/guest-links/:id", (c) => guestLinkRow(find(guestLinks, c.params.id!, "guest link")));
  on("POST", "/rmm/devices/:id/guest-links", () => { throw unavailable("Guest links"); });
  on("POST", "/rmm/remote/guest-links/:id/withdraw", () => { throw unavailable("Guest links"); });
  on("POST", "/rmm/remote/guest-links/:id/extend", () => { throw unavailable("Guest links"); });
  on("POST", "/rmm/remote/sessions/:id/end", () => { throw unavailable("Remote control"); });
  on("POST", "/rmm/remote/sessions/:id/launch", () => { throw unavailable("Remote control"); });
  on("POST", "/rmm/remote/sessions/:id/transfer", () => { throw unavailable("File transfer"); });
  // The viewer that comes with the server. Its download is a file a real server serves, so it does not load here.
  get("/rmm/remote/viewer", () => ({
    published: true, version: REMOTE_VERSION, size: 19_800_000, download_url: "/agent/v1/download/viewer?os=windows&arch=x86_64", scheme: "itkj-remote-viewer",
  }));

  // BitLocker keys
  get("/rmm/recovery-keys", (c) => {
    const text = qText(c);
    const active = c.query.get("active");
    const rows = recoveryKeys.map(keyRow).filter((k) =>
      inClient(c, k.client_id) && (!qNum(c, "device_id") || k.device_id === qNum(c, "device_id"))
      && (active === null || active === "" || k.active === (active === "1")) && (c.query.get("orphaned") !== "1" || !k.device_exists)
      && (!text || k.protector_id.toLowerCase().startsWith(text) || `${k.device_name} ${k.serial ?? ""} ${k.client_name ?? ""}`.toLowerCase().includes(text)))
      .sort((a, b) => a.device_name.localeCompare(b.device_name) || Number(b.active) - Number(a.active));
    return paged(rows, c);
  });
  on("POST", "/rmm/recovery-keys/:id/reveal", () => { throw unavailable("Showing recovery keys"); });
  // The list's filters, as bitlockerFilters in server/internal/rmm/bitlocker_fleet.go reads them; skip leaves some out.
  const bitlockerMatch = (c: Ctx, d: DemoDevice, skip: string[] = []) => {
    const want = (k: string) => (skip.includes(k) ? "" : c.query.get(k) ?? "");
    const reason = want("reason").split(",").filter(Boolean);
    return d.os_family === "windows" && inClient(c, d.client_id) && (!want("role") || d.role === want("role"))
      && (!want("device_type") || d.device_type === want("device_type")) && (!want("online") || String(d.online) === want("online"))
      && (!reason.length || encryption(d).readiness.checks.some((ch) => ch.status === "fail" && reason.includes(ch.id)));
  };
  const bitlockerCounts = (ds: DemoDevice[]) => {
    const out: Record<string, number> = { ready: 0, suspended: 0, blocked: 0, protected: 0, in_progress: 0, pending_restart: 0 };
    for (const d of ds) out[encryption(d).readiness.state]! += 1;
    return out;
  };
  get("/rmm/bitlocker/summary", (c) => {
    const shown = devices.filter((d) => bitlockerMatch(c, d, ["reason"]));
    const reasons = new Map<string, { id: string; label: string; devices: number }>();
    for (const d of shown) {
      const r = encryption(d).readiness;
      if (r.state !== "blocked") continue;
      for (const ch of r.checks.filter((x) => x.status === "fail")) {
        const e = reasons.get(ch.id) ?? { id: ch.id, label: ch.label, devices: 0 };
        e.devices += 1;
        reasons.set(ch.id, e);
      }
    }
    return {
      ...bitlockerCounts(shown),
      servers: bitlockerCounts(devices.filter((d) => isServer(d) && bitlockerMatch(c, d, ["reason", "role"]))),
      reasons: [...reasons.values()].sort((a, b) => b.devices - a.devices || a.label.localeCompare(b.label)),
    };
  });
  get("/rmm/bitlocker/devices", (c) => {
    const text = qText(c);
    const states = bitlockerViews[c.query.get("view") || "ready"] ?? ["ready"];
    const rows = devices.filter((d) => bitlockerMatch(c, d)).map(bitlockerRow)
      .filter((r) => states.includes(r.readiness.state) && (!text || `${r.name} ${r.client_name ?? ""}`.toLowerCase().includes(text)))
      .sort((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name));
    return paged(rows, c);
  });

  // The Windows builds that come with the server, as GET /rmm/build-bundle lists them. Uploads are off, as on a
  // production server.
  get("/rmm/build-bundle", () => ({
    uploads_allowed: false,
    builds: [
      ...["tray", "agent", "jit_broker", "jit_ui", "jit_credprov", "jit_elevprov"].map((component) => ({ component, version: AGENT_VERSION })),
      ...["remote", "viewer"].map((component) => ({ component, version: REMOTE_VERSION })),
    ].map((b) => ({ ...b, os: "windows", arch: "x86_64" })),
  }));

  // Every published build file and its signature (Agent updates and Code signing): this release's builds and the ones
  // before it, signed by this server when they were imported. The agent rows' ids are the overview's release ids.
  get("/rmm/agent-releases", () => {
    const signer = { signed: true, source: "server", subject: "CN=Brightline IT Code Signing,O=Brightline IT,C=US", sha256: hex("brightline-codesign", 64), timestamped: true };
    const build = (id: number, version: string, component: string, size: number, at: string, programs?: string[]) => ({
      id, version, os: "windows", arch: "x86_64", component, sha256: hex(`${component}${version}`, 64), size, active: true, created_at: at,
      signature: { ...signer, signed_at: at, ...(programs ? { programs, programs_kept: [] } : {}) },
    });
    const sizes: Record<string, number> = { agent: 9_830_000, tray: 2_410_000, jit_broker: 3_120_000, jit_ui: 4_870_000, jit_credprov: 612_000, jit_elevprov: 488_000 };
    const rows = [AGENT_VERSION, AGENT_PREVIOUS].flatMap((version, i) => Object.entries(sizes).map(([component, size], j) =>
      build(component === "agent" ? 30 - i : 200 - i * 10 - j, version, component, size - i * 41_000, daysAgo(12 + i * 21))));
    rows.push(
      build(120, REMOTE_VERSION, "remote", 21_400_000, daysAgo(40), ["itkj-remote.exe", "itkj-remote-service.exe"]),
      build(121, REMOTE_VERSION, "viewer", 19_800_000, daysAgo(40), ["itkj-remote-viewer.exe"]),
    );
    rows.sort((a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id);
    return { items: rows, total: rows.length };
  });
  on("POST", "/rmm/agent-releases/:id/sign", () => { throw unavailable("Signing builds"); });

  // Agent updates (the device card and the Update now dialog)
  get("/rmm/agent-updates/overview", () => ({
    releases: [AGENT_VERSION, AGENT_PREVIOUS].map((version, i) => ({
      id: 30 - i, version, os: "windows", arch: "x86_64", sha256: hex(`build${version}`, 64), size: 9_830_000 - i * 41_000, active: true, created_at: daysAgo(12 + i * 21), has_tray: true,
      devices_on: devices.filter((d) => d.agent_version === version).length, offered: i ? 0 : 1, started: 0, succeeded: i ? 22 : 21, failed: 0, rolled_back: 0, never_downloaded: 0,
      rollout: {
        id: 30 - i, version, os: "windows", arch: "x86_64", stage: "all", state: "active", pilot_group_id: null, pilot_group_name: null, pilot_percent: 10, max_failures: null,
        auto_promote_hours: 48, halted_reason: null, started_at: daysAgo(11 + i * 21), promoted_at: daysAgo(9 + i * 21), created_by_name: ALEX.name,
      },
      // The previous build's rollout offers nothing once the current one reaches every device.
      superseded_by: i ? AGENT_VERSION : null,
    })),
    versions: [AGENT_VERSION, AGENT_PREVIOUS].map((version) => ({ version, os: "windows", devices: devices.filter((d) => d.agent_version === version).length, online: devices.filter((d) => d.agent_version === version && d.online).length })),
    attention: [], devices: devices.length, requested: 0,
  }));
  // Update attempts: every device updated to the previous build a month ago, and to the current one since (one is
  // still offered it), matching the overview's counts.
  get("/rmm/agent-updates", (c) => {
    const version = c.query.get("version");
    const status = qList(c, "status");
    const rows = devices.filter((d) => inClient(c, d.client_id)).flatMap((d) => {
      const who = { device_id: d.id, device_name: d.display_name ?? d.hostname, client_id: d.client_id, client_name: d.client_name, online: d.online, agent_version: d.agent_version };
      const earlier = daysAgo(32 - (d.id % 3) * 0.5);
      return [
        { id: d.id * 10 + 1, ...who, version: AGENT_PREVIOUS, from_version: null, source: "rollout", status: "succeeded", reason: null, offers: 1, failures: 0, offered_at: earlier, started_at: earlier, finished_at: earlier, next_offer_at: null },
        { id: d.id * 10 + 2, ...who, ...agentUpdate(d).last_attempt },
      ].map((a) => ({ ...a, never_downloaded: false, moved_on: false }));
    }).filter((a) => (!version || a.version === version) && (!status || status.includes(a.status)))
      .sort((a, b) => String(b.finished_at ?? b.offered_at).localeCompare(String(a.finished_at ?? a.offered_at)));
    return paged(rows, c);
  });
  // The devices on one version, or on any older than the newest build, online first, as on the server.
  get("/rmm/agent-updates/devices", (c) => {
    const version = c.query.get("version");
    const behind = c.query.get("behind") === "true";
    if (!version && !behind) throw new DemoError(400, "version or behind=true is required", "bad_request");
    const rows = devices
      .filter((d) => (behind ? d.agent_version !== AGENT_VERSION : d.agent_version === version) && inClient(c, d.client_id))
      .sort((a, b) => Number(b.online) - Number(a.online) || (a.display_name ?? a.hostname).localeCompare(b.display_name ?? b.hostname))
      .map((d) => ({ id: d.id, name: d.display_name ?? d.hostname, client_id: d.client_id, client_name: d.client_name, online: d.online, last_seen_at: d.last_seen_at, agent_version: d.agent_version, agent_update: agentUpdate(d) }));
    return paged(rows, c);
  });

  // Backups
  get("/rmm/backups", (c) => {
    const state = c.query.get("state");
    const text = qText(c);
    const deviceId = qNum(c, "device_id");
    const problem = ["failed", "blocked", "missed", "warning"];
    const rows = monitorSeeds.map(monitorRow).filter((m) =>
      inClient(c, m.client_id) && (!deviceId || m.devices.some((x) => x.id === deviceId) || m.agent_device_id === deviceId)
      && (!state || (state === "problem" ? problem.includes(m.health) : m.health === state))
      && (!text || `${m.name} ${m.job_match} ${m.client_name} ${m.source_name}`.toLowerCase().includes(text)))
      .sort((a, b) => Number(problem.includes(b.health)) - Number(problem.includes(a.health)) || a.name.localeCompare(b.name));
    return { ...paged(rows, c), unmatched: 0 };
  });
  get("/rmm/backups/:id", (c) => monitorDetail(find(monitorSeeds, c.params.id!, "backup monitor")));
  get("/rmm/backups/:id/runs", (c) => {
    const runs = runsByMonitor.get(find(monitorSeeds, c.params.id!, "backup monitor").id)!;
    const status = c.query.get("status");
    return { ...paged(runs.filter((r) => !status || r.status === status), c), kept_days: 400 };
  });
  get("/rmm/backups/:id/runs/:run", (c) => {
    const runs = runsByMonitor.get(find(monitorSeeds, c.params.id!, "backup monitor").id)!;
    return { ...find(runs, c.params.run!, "result"), raw: "" };
  });
  get("/rmm/backups/:id/setup", (c) => backupSetup(find(monitorSeeds, c.params.id!, "backup monitor")));
  on("POST", "/rmm/backups/:id/setup/reveal", () => { throw unavailable("Showing the webhook URL"); });
  on("POST", "/rmm/backups/:id/collect", () => { throw unavailable("Collecting backup results"); });
  // The jobs a device's SQL Server has, as its last collection listed them.
  get("/rmm/devices/:id/backup-jobs", (c) => {
    const d = find(devices, c.params.id!, "device");
    const host = d.hostname;
    const app = sqlApp[host.split("-")[0]!] ?? host.split("-")[0]!;
    return {
      device_id: d.id, device_name: host, online: d.online, source: c.query.get("source") ?? "", collected_at: hoursAgo(1.5), pending: false, problem: "",
      jobs: [
        { name: `${app} full backup`, type: "SQL Server Agent job", scheduled: true }, { name: "Database master", type: "Database" },
        { name: "Database msdb", type: "Database" }, { name: `Database ${app}`, type: "Database" },
        { name: "Index maintenance", type: "SQL Server Agent job", scheduled: false }, { name: "Transaction log backup", type: "SQL Server Agent job", scheduled: true },
      ],
    };
  });
  on("POST", "/rmm/devices/:id/backup-jobs", () => { throw unavailable("Asking a device for its backup jobs"); });
  on("POST", "/rmm/backups/:id/test", () => { throw unavailable("Testing backup rules"); });
  get("/rmm/backup-sources", () => ({ items: backupSources, total: backupSources.length }));
  get("/rmm/backup-unmatched", () => ({ items: [], total: 0, kept_days: 30 }));
  get("/rmm/backup-settings", () => ({
    email_address: "backups@kajigger.brightline-it.example", shared_address: "backups@kajigger.brightline-it.example", base_address: "kajigger.brightline-it.example",
    defaults: { severity: "major", failures_to_alert: 1, alert_warning: false, notify: true, create_ticket: false, timezone: "America/Denver" }, company_timezone: "America/Denver",
    snmp: { listening: false, configured: "", host: "", port: "162" },
  }));
}
