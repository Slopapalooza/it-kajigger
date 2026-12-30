// The demo's cast: the MSP (Brightline IT), its technicians, its three clients, and their Windows fleets. Every other
// fixture module builds on these ids, so the pages agree with each other. All names are fictional; addresses use
// documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and example domains.

import { daysAgo, hoursAgo, minutesAgo } from "../server";

export const COMPANY = "Brightline IT";

/** The release the demo shows: what the server runs, the newest release, and What's new up to it. */
export const SERVER_VERSION = "0.1.27";
/** The newest agent, matching the latest release. The offline device is one version behind. */
export const AGENT_VERSION = "0.1.51";
/** ITKJ Remote (the module on devices and the viewer), as the latest release ships it. */
export const REMOTE_VERSION = "1.5.3-itkj.15";
/** The version before `v` (same major and minor, patch minus one). */
export const previousVersion = (v: string) => v.replace(/(\d+)$/, (n) => String(Math.max(0, Number(n) - 1)));
export const AGENT_PREVIOUS = previousVersion(AGENT_VERSION);

export const users = [
  { id: 1, name: "Alex Morgan", email: "alex.morgan@brightline-it.example", role: "admin", role_id: 1, role_name: "Administrator", role_builtin: "admin" },
  { id: 2, name: "Priya Shah", email: "priya.shah@brightline-it.example", role: "technician", role_id: 2, role_name: "Technician", role_builtin: "technician" },
  { id: 3, name: "Marcus Lee", email: "marcus.lee@brightline-it.example", role: "technician", role_id: 2, role_name: "Technician", role_builtin: "technician" },
  { id: 4, name: "Jordan Ellis", email: "jordan.ellis@brightline-it.example", role: "technician", role_id: 2, role_name: "Technician", role_builtin: "technician" },
].map((u, i) => ({
  ...u, client_access: "all", client_ids: [], totp_enabled: true, disabled: false, has_password: true, sso_linked: false,
  last_login_at: minutesAgo(5 + i * 47), created_at: daysAgo(300 - i * 40),
}));
export const userName = (id: number | null | undefined) => users.find((u) => u.id === id)?.name ?? null;

/** The signed-in demo user, as `/auth/status` returns it. */
export const me = {
  id: 1, email: users[0]!.email, name: "Alex Morgan", role: "admin" as const, role_name: "Administrator", permissions: [], all_clients: true, client_ids: [],
  totp_enabled: true, has_password: true, sso_linked: false,
  // Seen up to the demo's release, so What's new does not open by itself; the account menu still shows it.
  preferences: { whats_new_seen: SERVER_VERSION } as Record<string, unknown>,
};

type ClientSeed = { id: number; name: string; abbreviation: string; type: string; website: string; phone: string; email: string; address: string; city: string; state: string; postal_code: string; tenant: string; rate: string };
const clientSeeds: ClientSeed[] = [
  { id: 1, name: "Summit Ridge Accounting", abbreviation: "SRA", type: "Accounting", website: "https://summitridge-cpa.example", phone: "(303) 555-0142", email: "office@summitridge-cpa.example",
    address: "1700 Larimer St, Floor 12", city: "Denver", state: "CO", postal_code: "80202", tenant: "summit-ridge-accounting", rate: "145.00" },
  { id: 2, name: "Harborview Dental", abbreviation: "HVD", type: "Healthcare", website: "https://harborviewdental.example", phone: "(253) 555-0187", email: "frontdesk@harborviewdental.example",
    address: "215 Bayfront Ave, Suite 300", city: "Tacoma", state: "WA", postal_code: "98402", tenant: "harborview-dental", rate: "135.00" },
  { id: 3, name: "Bluewater Logistics", abbreviation: "BWL", type: "Logistics", website: "https://bluewater-logistics.example", phone: "(912) 555-0123", email: "it@bluewater-logistics.example",
    address: "4100 Harbor Industrial Pkwy", city: "Savannah", state: "GA", postal_code: "31408", tenant: "bluewater-logistics", rate: "140.00" },
];
export const clientName = (id: number | null | undefined) => clientSeeds.find((c) => c.id === id)?.name ?? null;

// ---------------------------------------------------------------- devices

type Profile = {
  name: string; role: "workstation" | "server"; os: string; ver: string; build: string; maker: string; model: string; virtual?: boolean;
  /** What the agent reports from the computer's chassis (agent 0.1.37 and later). */
  chassis: "laptop" | "desktop" | "tablet" | "other";
  cores: number; ramGB: number; diskGB: number; cpu: string;
  /** What is wrong with it in the demo, if anything. */
  trait?: "lowdisk" | "busy" | "reboot" | "threat" | "avoff" | "offline" | "patchfail";
};
const fleet: Profile[] = [
  { name: "DC01", role: "server", os: "Windows Server 2022 Standard", ver: "21H2", build: "20348.3207", chassis: "other", maker: "Microsoft Corporation", model: "Virtual Machine", virtual: true, cores: 4, ramGB: 16, diskGB: 200, cpu: "Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz" },
  { name: "FS01", role: "server", os: "Windows Server 2022 Standard", ver: "21H2", build: "20348.3207", chassis: "other", maker: "Microsoft Corporation", model: "Virtual Machine", virtual: true, cores: 4, ramGB: 16, diskGB: 2000, cpu: "Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz" },
  { name: "APP01", role: "server", os: "Windows Server 2025 Standard", ver: "24H2", build: "26100.4061", chassis: "other", maker: "Microsoft Corporation", model: "Virtual Machine", virtual: true, cores: 8, ramGB: 32, diskGB: 400, cpu: "Intel(R) Xeon(R) Silver 4314 CPU @ 2.40GHz" },
  { name: "WS-101", role: "workstation", os: "Windows 11 Pro", ver: "25H2", build: "26200.6584", chassis: "desktop", maker: "Dell Inc.", model: "OptiPlex 7020", cores: 8, ramGB: 16, diskGB: 512, cpu: "Intel(R) Core(TM) i5-14500" },
  { name: "WS-102", role: "workstation", os: "Windows 11 Pro", ver: "25H2", build: "26200.6584", chassis: "desktop", maker: "Dell Inc.", model: "OptiPlex 7020", cores: 8, ramGB: 16, diskGB: 512, cpu: "Intel(R) Core(TM) i5-14500" },
  { name: "LT-201", role: "workstation", os: "Windows 11 Pro", ver: "24H2", build: "26100.4061", chassis: "laptop", maker: "LENOVO", model: "ThinkPad T14 Gen 5", cores: 12, ramGB: 32, diskGB: 1000, cpu: "Intel(R) Core(TM) Ultra 7 155U" },
  { name: "LT-202", role: "workstation", os: "Windows 11 Pro", ver: "25H2", build: "26200.6584", chassis: "laptop", maker: "HP", model: "EliteBook 840 G11", cores: 12, ramGB: 16, diskGB: 512, cpu: "Intel(R) Core(TM) Ultra 5 125U" },
  { name: "WS-103", role: "workstation", os: "Windows 10 Pro", ver: "22H2", build: "19045.5371", chassis: "desktop", maker: "Dell Inc.", model: "OptiPlex 5090", cores: 6, ramGB: 8, diskGB: 256, cpu: "Intel(R) Core(TM) i5-10500" },
];
const people: Record<string, string[]> = {
  SRA: ["dwarren", "kokafor", "lbennett", "mhayes", "tross"],
  HVD: ["drkim", "frontdesk", "hygiene2", "nrivera", "sbrooks"],
  BWL: ["dispatch1", "jcarter", "mfoster", "plopez", "rwalsh"],
};
// What each client's fleet has going on (index into `fleet` -> trait).
const traits: Record<string, Record<number, Profile["trait"]>> = {
  SRA: { 1: "lowdisk", 4: "reboot", 5: "threat", 7: "patchfail" },
  HVD: { 2: "busy", 3: "patchfail", 6: "avoff" },
  BWL: { 4: "offline", 6: "reboot" },
};
// Volumes besides C:. BWL-FS01's USB backup disk is always nearly full; it is taken out of disk space monitoring
// (rmm.ts, volumeExclusions).
const extraVolumes: Record<string, { name: string; label: string; fs: string; totalGB: number; freeShare: number }[]> = {
  "BWL-FS01": [{ name: "E:", label: "Backup", fs: "NTFS", totalGB: 4000, freeShare: 0.03 }],
  "HVD-FS01": [{ name: "D:", label: "Imaging", fs: "NTFS", totalGB: 3000, freeShare: 0.41 }],
};
const wanBase: Record<string, string> = { SRA: "192.0.2", HVD: "198.51.100", BWL: "203.0.113" };
const lanOctet: Record<string, number> = { SRA: 30, HVD: 20, BWL: 10 };
const GB = 1024 ** 3;

/** The chassis each device's agent reported. The server keeps it for the device type and does not return it. */
const chassisById = new Map<number, string | null>();
export const deviceChassis = (id: number) => chassisById.get(id) ?? null;

function makeDevice(clientId: number, code: string, p: Profile, index: number, id: number) {
  const trait = traits[code]?.[index] ?? p.trait;
  const online = trait !== "offline";
  const health = trait === "threat" ? "unhealthy" : trait === "lowdisk" || trait === "reboot" || trait === "avoff" || trait === "patchfail" || trait === "busy" ? "attention" : online ? "healthy" : "unknown";
  const user = p.role === "server" ? `${code}\\administrator` : `${code}\\${people[code]![index % people[code]!.length]}`;
  const diskFree = trait === "lowdisk" ? 0.06 : 0.35 + ((id * 7) % 30) / 100;
  const memUsed = trait === "busy" ? 0.91 : 0.38 + ((id * 11) % 30) / 100;
  const lan = `10.${lanOctet[code]}.${p.role === "server" ? 20 : 40}.${10 + index * 3}`;
  // An agent before 0.1.37 reports no chassis.
  const chassis = trait === "offline" ? null : p.chassis;
  chassisById.set(id, chassis);
  const detected = detectedType(!!p.virtual, p.role, p.model, chassis);
  return {
    id, client_id: clientId, client_name: clientName(clientId)!, hostname: `${code}-${p.name}`, display_name: null as string | null,
    device_type: detected, device_type_detected: detected, type_override: null as DemoDeviceType | null,
    description: p.role === "server" ? { DC01: "Domain controller, DNS, DHCP", FS01: "File and print server", APP01: "Line-of-business application server" }[p.name] ?? null : null,
    role: p.role, os_family: "windows", os_name: p.os, os_version: p.ver, os_build: p.build, arch: "x86_64", domain: `${code.toLowerCase()}.local`,
    manufacturer: p.maker, model: p.model, serial: p.virtual ? `${String(4127 + id * 131).padStart(4, "0")}-${String((id * 389) % 10000).padStart(4, "0")}-6052-8436-1180-7731-${String(10 + id).padStart(2, "0")}` : `${p.maker.slice(0, 2).toUpperCase()}${code}${(4100 + id * 13).toString(36).toUpperCase()}`,
    is_virtual: !!p.virtual, cpu_model: p.cpu, cpu_cores: p.cores, ram_bytes: p.ramGB * GB, last_user: user, public_ip: `${wanBase[code]}.${10 + clientId}`,
    local_ips: [lan], agent_version: trait === "offline" ? AGENT_PREVIOUS : AGENT_VERSION, last_boot_at: trait === "reboot" ? daysAgo(19) : daysAgo(2 + (id % 5)),
    last_seen_at: online ? minutesAgo(id % 3) : hoursAgo(26), online, approval: "approved" as const, folder_id: null as number | null,
    reboot_pending: trait === "reboot", health, maintenance_until: null, maintenance_reason: null, in_maintenance: false,
    isolation_desired: false, isolation_actual: false, isolation_reason: null,
    metrics: online ? {
      cpu_percent: trait === "busy" ? 87 : 4 + ((id * 13) % 22), mem_total: p.ramGB * GB, mem_used: Math.round(p.ramGB * GB * memUsed),
      uptime_seconds: trait === "reboot" ? 19 * 86400 : (2 + (id % 5)) * 86400, net_rx_bps: 20_000 + id * 4_100, net_tx_bps: 8_000 + id * 1_900,
      volumes: [
        { name: "C:", label: p.role === "server" ? "System" : "Windows", fs: "NTFS", total: p.diskGB * GB, free: Math.round(p.diskGB * GB * diskFree) },
        ...(extraVolumes[`${code}-${p.name}`] ?? []).map((v) => ({ name: v.name, label: v.label, fs: v.fs, total: v.totalGB * GB, free: Math.round(v.totalGB * GB * v.freeShare) })),
      ],
      logged_in_users: p.role === "server" ? [] : [user], last_user: user, reboot_pending: trait === "reboot",
      // Workstations are locked in the demo, so nobody has used them for at least a few minutes.
      ...(p.role === "server" ? {} : { idle_seconds: 380 + ((id * 1_117) % 9_000) }),
    } : null,
    patch_summary: {
      last_scan_at: online ? hoursAgo(3 + (id % 6)) : daysAgo(1), software_scan_at: online ? hoursAgo(3 + (id % 6)) : daysAgo(1),
      scans: { os: { state: "complete" as const }, software: { state: "complete" as const } }, last_install_at: daysAgo(3 + (id % 4)),
      pending: trait === "patchfail" ? 2 : id % 3, approved: id % 4 === 0 ? 1 : 0, failed: trait === "patchfail" ? 1 : 0, rejected: 0,
    },
    netbox_object_type: p.virtual ? "virtualization.virtualmachine" : null, netbox_object_id: null, tags: p.role === "server" ? ["server"] : [],
    created_at: daysAgo(120 - id), claims_waiting: 0, open_alerts: 0, active_threats: trait === "threat" ? 1 : 0,
    // Not known for a device whose report is overdue (rmm.ts avReport).
    av_realtime: trait !== "avoff", av_product: "Microsoft Defender Antivirus",
    remote: { policy_enabled: true, access: "prompt_if_signed_in", installed: true, version: REMOTE_VERSION, id: String(812_000_000 + id * 7919), service: "running", configured: true, error: null, reported_at: minutesAgo(10) },
    remote_ready: online,
    /** Demo only: what the other fixture modules key their data on. Not part of the server's shape. */
    trait: trait ?? null,
  };
}

export type DemoDeviceType = "laptop" | "desktop" | "tablet" | "server" | "vm";
/** What a device looks like, as the server works it out (deviceDetectedTypeSQL in server/internal/rmm/devices.go): a
 * laptop or tablet by the chassis its agent reports, else (agents before 0.1.37) by its model's name. */
export function detectedType(isVirtual: boolean, role: string, model: string | null, chassis: string | null): DemoDeviceType {
  if (isVirtual) return "vm";
  if (role === "server") return "server";
  if (chassis === "laptop" || chassis === "tablet") return chassis;
  if (chassis && chassis !== "other") return "desktop";
  return /laptop|notebook|book|thinkpad|latitude|surface (pro|go)|yoga|ideapad|xps 1[3-7]/i.test(model ?? "") ? "laptop" : "desktop";
}

let nextDevice = 1;
export const devices = clientSeeds.flatMap((c) => {
  const count = c.abbreviation === "HVD" ? 7 : c.abbreviation === "BWL" ? 7 : 8;
  return fleet.slice(0, count).map((p, i) => makeDevice(c.id, c.abbreviation, p, i, nextDevice++));
});
export type DemoDevice = (typeof devices)[number];
export const deviceByName = (hostname: string) => devices.find((d) => d.hostname === hostname)!;
export const deviceName = (id: number | null | undefined) => devices.find((d) => d.id === id)?.hostname ?? null;

// ---------------------------------------------------------------- clients

export const clients = clientSeeds.map((c) => {
  const own = devices.filter((d) => d.client_id === c.id);
  return {
    id: c.id, name: c.name, abbreviation: c.abbreviation, type: c.type, website: c.website, phone: c.phone, email: c.email, address: c.address,
    city: c.city, state: c.state, postal_code: c.postal_code, country: "US", notes: null, hourly_rate: c.rate, tags: [] as string[],
    netbox_tenant_id: c.id, netbox_tenant_slug: c.tenant, netbox_tenant_name: c.name, device_approval: "automatic" as const, archived_at: null,
    created_at: daysAgo(400 - c.id * 60), contact_count: 0, device_count: own.length, devices_online: own.filter((d) => d.online).length,
    open_tickets: 0, open_alerts: 0, sla_policy_id: 1, auto_bill: false, net_days: 30, tax_exempt: false,
  };
});
