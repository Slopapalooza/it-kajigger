// The catalogs and checks of the stage 3 part types (agent protocol 16.18 to 16.31): what the forms offer and the rules
// they mirror so a field can be highlighted. The server remains the authority.
import type { Choice } from "./configCatalog";

const CTRL = /[\u0000-\u001f\u007f]/;

// ---------------------------------------------------------------- host names, addresses, and paths

export const isIPv4 = (s: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split(".").every((x) => Number(x) <= 255);
const LABEL = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
export const isHostName = (s: string) => s.length > 0 && s.length <= 253 && s.split(".").every((l) => LABEL.test(l));

/** A host name or an IPv4 address (file and print servers, printers). */
export function hostProblem(s: string, what = "server"): string | null {
  if (!s) return `Enter the ${what}'s name or IP address.`;
  if (/^\d+(\.\d+)*$/.test(s)) return isIPv4(s) ? null : "Not a valid IPv4 address.";
  return isHostName(s) ? null : "Use a host name (files01.corp.example) or an IPv4 address.";
}

/** `\\server\share[\folder...]` (16.23), or `\\server\printer` with `printer` true (16.24). */
export function uncProblem(path: string, opts: { printer?: boolean } = {}): string | null {
  if (!path) return opts.printer ? "Enter the printer's path, such as \\\\print01\\Accounting." : "Enter the path, such as \\\\files01\\shared.";
  if (path.length > 260) return "A path is at most 260 characters.";
  if (!path.startsWith("\\\\")) return "Start with \\\\ and the server's name.";
  if (path.includes("@")) return "WebDAV paths (with @) are not offered.";
  const segs = path.slice(2).split("\\");
  const server = segs[0] ?? "";
  if (hostProblem(server)) return `The server: ${hostProblem(server)!.toLowerCase()}`;
  const rest = segs.slice(1);
  if (opts.printer) {
    if (rest.length !== 1) return "Use \\\\server\\printer: one name after the server.";
    const p = rest[0]!;
    if (!p || p.length > 80) return "The printer's name is 1 to 80 characters.";
    if (/[\\,!]/.test(p) || CTRL.test(p)) return "The printer's name cannot hold \\ , or !.";
    return null;
  }
  if (!rest.length || !rest[0]) return "Add the share after the server: \\\\server\\share.";
  for (const s of rest) {
    if (!s || s.length > 80) return "The share and each folder are 1 to 80 characters.";
    if (s === "." || s === "..") return "The path cannot hold . or .. parts.";
    if (/[/:*?"<>|]/.test(s.replace(/%USERNAME%/gi, "")) || CTRL.test(s)) return "The share and folders cannot hold / : * ? \" < > |.";
  }
  return null;
}

// ---------------------------------------------------------------- domain join (16.19) and device name (16.20)

export function domainProblem(d: string): string | null {
  if (!d) return "Enter the domain's DNS name, such as corp.example.";
  if (d.length < 3 || d.length > 253) return "A domain name is 3 to 253 characters.";
  const labels = d.split(".");
  if (labels.length < 2) return "Use the DNS name with at least two parts (corp.example); single-label domains are not supported.";
  return labels.every((l) => LABEL.test(l)) ? null : "Each part is letters, digits, and hyphens (not at either end).";
}

export function joinUserProblem(u: string): string | null {
  if (!u) return "Enter the join account, as DOMAIN\\name or name@corp.example.";
  if (u.length > 256 || CTRL.test(u)) return "The account is at most 256 characters, without control characters.";
  if (/^[^\\@]+\\[^\\@]+$/.test(u) || /^[^\\@]+@[^\\@]+\.[^\\@]+$/.test(u)) return null;
  return "Use DOMAIN\\name or name@corp.example.";
}

/** The OU must end with the DC= parts of the domain. */
export function ouProblem(ou: string, domain: string): string | null {
  if (!ou) return null;
  if (ou.length > 1024) return "At most 1,024 characters.";
  if (!/^(OU|CN)=/i.test(ou)) return "Start with OU= or CN=.";
  const dc = domain.split(".").map((l) => `DC=${l}`).join(",").toLowerCase();
  if (domain && !ou.replace(/\s*,\s*/g, ",").toLowerCase().endsWith(`,${dc}`)) return `End with the domain's parts: ${domain.split(".").map((l) => `DC=${l}`).join(",")}.`;
  return null;
}

export const NAME_TOKENS: { token: string; help: string; sample: string }[] = [
  { token: "{type}", help: "LAPTOP, DESKTOP, TABLET, SERVER, or VM, as the device's page shows it; {type:3} keeps the first 3 letters.", sample: "LAPTOP" },
  { token: "{serial}", help: "The device's serial number; {serial:6} keeps its last 6 characters.", sample: "PF3K7Q2M" },
  { token: "{client}", help: "The client's abbreviation, set on the client.", sample: "ACME" },
  { token: "{asset}", help: "The asset tag in the device's firmware.", sample: "A1042" },
  { token: "{random4}", help: "Four random letters and digits, chosen once.", sample: "K7XM" },
];

/** The pattern's problem, or null. */
export function namePatternProblem(p: string): string | null {
  if (!p) return "Enter a pattern, such as {client}-{serial:6}.";
  if (p.length > 64) return "A pattern is at most 64 characters.";
  const rest = p.replace(/\{([^}]*)\}/g, (_, t: string) => {
    const tok = t.toLowerCase();
    if (/^type(:[1-7])?$/.test(tok) || /^serial(:([1-9]|1[0-5]))?$/.test(tok) || ["client", "asset", "random4"].includes(tok)) return "";
    throw new Error(`Unknown token {${t}}. Use {type}, {type:N} (1 to 7), {serial}, {serial:N} (1 to 15), {client}, {asset}, or {random4}.`);
  });
  if (/[{}]/.test(rest)) return "Close each { with }.";
  if (/[^A-Za-z0-9-]/.test(rest)) return "Outside the tokens, use only letters, digits, and -.";
  return null;
}
export function safeNamePatternProblem(p: string): string | null {
  try { return namePatternProblem(p); } catch (e) { return (e as Error).message; }
}

export type NameSample = { type: string; serial: string; client: string; asset: string; random4: string };
/** Whether the pattern has {type}: names then differ in length from one kind of device to the next. */
export const usesType = (p: string) => /\{type(:[1-7])?\}/i.test(p);
/** The words of {type} (fillDeviceType in server/internal/rmm). */
export const TYPE_WORDS = ["laptop", "desktop", "tablet", "server", "vm"];

/** The name a sample device would get, as the server and the agent work it out (16.20). */
export function previewName(p: string, sample: NameSample): { name: string; problem: string | null } {
  if (safeNamePatternProblem(p)) return { name: "", problem: null };
  const clean = (s: string) => s.toUpperCase().replace(/[^A-Z0-9-]/g, "");
  let fullSerial = false;
  const fill = (serialText: string) => p.replace(/\{([^}]*)\}/g, (_, t: string) => {
    const [k, n] = t.toLowerCase().split(":");
    if (k === "serial") { if (!n) fullSerial = true; return n ? clean(sample.serial).slice(-Number(n)) : serialText; }
    if (k === "type") return clean(sample.type).slice(0, n ? Number(n) : undefined);
    if (k === "client") return clean(sample.client);
    if (k === "asset") return clean(sample.asset);
    return sample.random4;
  }).toUpperCase();
  let serial = clean(sample.serial);
  let name = fill(serial);
  while (name.length > 15 && fullSerial && serial.length > 0) { serial = serial.slice(1); name = fill(serial); }
  if (name.length > 15) return { name, problem: `${name} is longer than 15 characters.` };
  if (/^\d+$/.test(name)) return { name, problem: "A name cannot be only digits." };
  if (name.startsWith("-") || name.endsWith("-")) return { name, problem: "A name cannot start or end with -." };
  return { name, problem: null };
}

// ---------------------------------------------------------------- local groups (16.22)

export const LOCAL_GROUPS: { value: string; label: string; sid: string }[] = [
  { value: "administrators", label: "Administrators", sid: "S-1-5-32-544" },
  { value: "remote_desktop_users", label: "Remote Desktop Users", sid: "S-1-5-32-555" },
  { value: "users", label: "Users", sid: "S-1-5-32-545" },
  { value: "power_users", label: "Power Users", sid: "S-1-5-32-547" },
  { value: "backup_operators", label: "Backup Operators", sid: "S-1-5-32-551" },
  { value: "network_configuration_operators", label: "Network Configuration Operators", sid: "S-1-5-32-556" },
  { value: "performance_monitor_users", label: "Performance Monitor Users", sid: "S-1-5-32-558" },
  { value: "performance_log_users", label: "Performance Log Users", sid: "S-1-5-32-559" },
  { value: "distributed_com_users", label: "Distributed COM Users", sid: "S-1-5-32-562" },
  { value: "event_log_readers", label: "Event Log Readers", sid: "S-1-5-32-573" },
  { value: "hyper_v_administrators", label: "Hyper-V Administrators", sid: "S-1-5-32-578" },
  { value: "remote_management_users", label: "Remote Management Users", sid: "S-1-5-32-580" },
  { value: "guests", label: "Guests", sid: "S-1-5-32-546" },
];
export const groupLabel = (g: string) => LOCAL_GROUPS.find((x) => x.value === g || x.sid.toLowerCase() === g.toLowerCase())?.label ?? g;
/** The group as the conflict key names it: a built-in group's SID, another group's name, lowercase. */
export const groupKey = (g: string) => (LOCAL_GROUPS.find((x) => x.value === g)?.sid ?? g).toLowerCase();

export function groupNameProblem(g: string): string | null {
  if (!g) return "Choose a group, or enter the name of another local group.";
  if (/^S-1-5-32-\d+$/i.test(g)) return null;
  if (g.length > 256 || /["/\\[\]:;|=,+*?<>]/.test(g) || CTRL.test(g)) return "A group name is at most 256 characters, without \" / \\ [ ] : ; | = , + * ? < >.";
  return null;
}

export function memberProblem(m: string): string | null {
  if (m.length > 256) return "A member is at most 256 characters.";
  if (/^S-1-(5-21|12-1|5-32)(-\d+)+$/i.test(m) || /^S-1-5-(4|11)$/i.test(m)) return null;
  if (/^S-1-/i.test(m)) return "Use a local, domain, Entra ID, or built-in SID (S-1-5-21-..., S-1-12-1-..., S-1-5-32-...).";
  if (/^[^\\]+\\[^\\]+$/.test(m) && !CTRL.test(m)) return null;
  return "Use DOMAIN\\name, AzureAD\\user@example.com, .\\name for a local account, or a SID.";
}

// ---------------------------------------------------------------- printers (16.24)

export const PRINTER_PROTOCOLS: { value: "raw" | "lpr" | "ipp"; label: string; port: number }[] = [
  { value: "raw", label: "Raw (port 9100)", port: 9100 }, { value: "lpr", label: "LPR", port: 515 }, { value: "ipp", label: "IPP", port: 631 },
];
export const PRINTER_DRIVERS: Choice[] = [
  { value: "pcl6", label: "PCL6 class driver (most laser printers)" }, { value: "postscript", label: "PostScript class driver" },
];
export function printerNameProblem(n: string): string | null {
  if (!n || n.length > 100) return "A printer name is 1 to 100 characters.";
  if (/[\\,!]/.test(n) || CTRL.test(n)) return "A printer name cannot hold \\ , or !.";
  // Wildcard characters: Windows would match other printers by them.
  if (/[*?[\]]/.test(n)) return "Printer names can't contain * ? [ or ]";
  return null;
}

// ---------------------------------------------------------------- firewall rules (16.27)

export const FIREWALL_PROTOCOLS: Choice[] = [
  { value: "any", label: "Any" }, { value: "tcp", label: "TCP" }, { value: "udp", label: "UDP" }, { value: "icmpv4", label: "ICMPv4" }, { value: "icmpv6", label: "ICMPv6" },
  { value: "number", label: "Protocol number" },
];
export const ADDRESS_KEYWORDS: Choice[] = [
  { value: "local_subnet", label: "Local subnet" }, { value: "dns", label: "DNS servers" }, { value: "dhcp", label: "DHCP servers" },
  { value: "default_gateway", label: "Default gateway" }, { value: "intranet", label: "Intranet" }, { value: "internet", label: "Internet" },
];
export const FIREWALL_PROFILES: Choice[] = [{ value: "domain", label: "Domain" }, { value: "private", label: "Private" }, { value: "public", label: "Public" }];

export function portProblem(p: string): string | null {
  const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(p);
  if (!m) return "A port (443) or a range (9000-9010).";
  const a = Number(m[1]);
  const b = m[2] ? Number(m[2]) : a;
  if (a < 1 || b > 65535 || a > b) return "Ports are 1 to 65,535, the lower first.";
  return null;
}

const isIPv6 = (s: string) => /^[0-9a-fA-F:]+$/.test(s) && s.includes(":") && (s.match(/::/g) ?? []).length <= 1;
export function cidrProblem(s: string): string | null {
  const [addr, bits, extra] = s.split("/");
  if (extra !== undefined || !addr || bits === undefined) return "Use a range such as 10.20.0.0/16.";
  if (isIPv4(addr)) return /^\d+$/.test(bits) && Number(bits) <= 32 ? null : "An IPv4 prefix is 0 to 32.";
  if (isIPv6(addr)) return /^\d+$/.test(bits) && Number(bits) <= 128 ? null : "An IPv6 prefix is 0 to 128.";
  return "Use a range such as 10.20.0.0/16.";
}
export function remoteAddressProblem(s: string): string | null {
  if (ADDRESS_KEYWORDS.some((k) => k.value === s)) return null;
  if (s.includes("/")) return cidrProblem(s);
  if (s.includes("-")) {
    const [a, b] = s.split("-");
    return a && b && ((isIPv4(a) && isIPv4(b)) || (isIPv6(a) && isIPv6(b))) ? null : "A range is two addresses: 10.0.0.1-10.0.0.50.";
  }
  return isIPv4(s) || isIPv6(s) ? null : "An address, a range (10.0.0.0/24 or 10.0.0.1-10.0.0.50), or a keyword.";
}
export function programProblem(p: string): string | null {
  if (!p) return null;
  if (p.length > 260) return "At most 260 characters.";
  if (p.startsWith("\\\\")) return "UNC paths are not allowed.";
  if (p.split(/[\\/]/).includes("..")) return "The path cannot hold .. parts.";
  if (/^[A-Za-z]:\\/.test(p) || /^%(ProgramFiles|ProgramFiles\(x86\)|ProgramData|SystemRoot|SystemDrive)%\\/i.test(p)) return null;
  return "A full path (C:\\...) or one starting with %ProgramFiles%, %ProgramFiles(x86)%, %ProgramData%, %SystemRoot%, or %SystemDrive%.";
}

/** An address as a number, with whether it is IPv6; null for anything else. */
function addressNumber(s: string): { v6: boolean; n: bigint } | null {
  if (isIPv4(s)) return { v6: false, n: s.split(".").reduce((n, x) => n * 256n + BigInt(x), 0n) };
  if (!isIPv6(s)) return null;
  const [head, tail] = s.split("::").map((x) => x.split(":").filter(Boolean));
  const groups = [...head!, ...Array<string>(Math.max(0, tail ? 8 - head!.length - tail.length : 0)).fill("0"), ...(tail ?? [])];
  return { v6: true, n: groups.reduce((n, x) => n * 65536n + BigInt(`0x${x}`), 0n) };
}

/** Whether an entry of the remote addresses holds the address with which Windows asks its network for an address. */
function holds(entry: string, everybody: string): boolean {
  if (ADDRESS_KEYWORDS.some((k) => k.value === entry)) return ["dhcp", "local_subnet", "intranet"].includes(entry);
  const ip = addressNumber(everybody)!;
  const [net, bits] = entry.split("/");
  const [lo, hi] = entry.split("-");
  const a = addressNumber(bits === undefined ? lo! : net!);
  if (!a || a.v6 !== ip.v6) return false;
  if (bits !== undefined) return a.n >> BigInt((ip.v6 ? 128 : 32) - Number(bits)) === ip.n >> BigInt((ip.v6 ? 128 : 32) - Number(bits));
  const b = hi === undefined ? a : addressNumber(hi);
  return !!b && a.n <= ip.n && ip.n <= b.n;
}

type FirewallRule = {
  direction: string; action: string; protocol?: string | number; local_ports?: string[]; remote_ports?: string[]; remote_addresses?: string[];
  program?: string; enabled?: boolean;
};

/** An outbound block that could keep a device from getting its network address (16.27): the server refuses it (blocksDHCP). */
export function blocksDhcp(r: FirewallRule): boolean {
  if (r.direction !== "out" || r.action !== "block" || r.enabled === false || !["any", "udp", "17"].includes(String(r.protocol ?? "any"))) return false;
  if (r.program && !/\\svchost\.exe$/i.test(r.program)) return false;
  const hits = (ports: string[] | undefined, port: number) => !ports?.length || ports.some((p) => {
    const [a, b] = p.split("-").map(Number);
    return a! <= port && port <= (b ?? a!);
  });
  return ([[68, 67, "255.255.255.255"], [546, 547, "ff02::1:2"]] as const).some(([local, remote, everybody]) =>
    hits(r.local_ports, local) && hits(r.remote_ports, remote) && (!r.remote_addresses?.length || r.remote_addresses.some((a) => holds(a, everybody))));
}

// ---------------------------------------------------------------- VPN (16.28)

export type VpnTunnel = "ikev2" | "sstp" | "l2tp" | "automatic";
export const VPN_TUNNELS: { value: VpnTunnel; label: string; auth: Choice[] }[] = [
  { value: "ikev2", label: "IKEv2", auth: [{ value: "eap_mschapv2", label: "User name and password (EAP-MSCHAPv2)" }, { value: "machine_certificate", label: "Machine certificate" }] },
  { value: "sstp", label: "SSTP", auth: [{ value: "mschapv2", label: "User name and password (MS-CHAPv2)" }, { value: "eap_mschapv2", label: "User name and password (EAP-MSCHAPv2)" }] },
  { value: "l2tp", label: "L2TP/IPsec with a pre-shared key", auth: [{ value: "mschapv2", label: "User name and password (MS-CHAPv2)" }, { value: "eap_mschapv2", label: "User name and password (EAP-MSCHAPv2)" }] },
  { value: "automatic", label: "Automatic", auth: [{ value: "mschapv2", label: "User name and password (MS-CHAPv2)" }, { value: "eap_mschapv2", label: "User name and password (EAP-MSCHAPv2)" }] },
];
export function vpnNameProblem(n: string): string | null {
  if (!n || n.length > 100) return "A name is 1 to 100 characters.";
  return /[\\/:*?"<>|[\]]/.test(n) || CTRL.test(n) ? "A name cannot hold \\ / : * ? \" < > | [ or ]." : null;
}
export function vpnServerProblem(s: string): string | null {
  if (!s) return "Enter the VPN server's name or address.";
  if (s.length > 255) return "At most 255 characters.";
  return isIPv4(s) || isIPv6(s) || isHostName(s) ? null : "A host name (vpn.acme.example) or an IP address.";
}

// ---------------------------------------------------------------- OneDrive (16.29) and Office (16.31)

export const GUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
export const KNOWN_FOLDERS: Choice[] = [{ value: "desktop", label: "Desktop" }, { value: "documents", label: "Documents" }, { value: "pictures", label: "Pictures" }];

export const OFFICE_APPS: Choice[] = [
  { value: "word", label: "Word" }, { value: "excel", label: "Excel" }, { value: "powerpoint", label: "PowerPoint" }, { value: "access", label: "Access" }, { value: "visio", label: "Visio" },
];
export const VBA_WARNINGS: Choice[] = [
  { value: "disable_with_notification", label: "Off, with a notice" }, { value: "disable_except_signed", label: "Only signed macros" }, { value: "disable_all", label: "Off, without a notice" },
];
export const PROTECTED_VIEW: { key: "internet_files" | "attachments" | "unsafe_locations"; label: string }[] = [
  { key: "internet_files", label: "Files from the internet" }, { key: "attachments", label: "Email attachments" }, { key: "unsafe_locations", label: "Files in unsafe locations" },
];
export const UPDATE_CHANNELS: Choice[] = [
  { value: "monthly_enterprise", label: "Monthly Enterprise" }, { value: "current", label: "Current" }, { value: "current_preview", label: "Current (Preview)" },
  { value: "semi_annual", label: "Semi-Annual Enterprise" }, { value: "semi_annual_preview", label: "Semi-Annual Enterprise (Preview)" },
];
