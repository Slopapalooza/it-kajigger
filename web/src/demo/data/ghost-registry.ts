// The demo's registry for the Ghost Shell Registry panel: a believable tree for each pretend computer (its Windows
// version, services, network, line-of-business program, and the signed-in user's profile), read and changed by the
// agent's rules (agent protocol 11.2). HKLM\SAM and HKLM\SECURITY are never read, values named like a password or
// secret are masked, every change checks what it expects to replace and exports it first, and Undo puts it back.

import type { DemoDevice } from "./base";
import { hostFor, lobOf, sidOf, type Host, type Outcome } from "./ghost-host";

type Root = "HKLM" | "HKU" | "HKCR" | "HKCC";
type Val = { name: string; ty: number; data: Uint8Array };
type Node = { name: string; values: Val[]; children: Map<string, Node>; denied?: boolean; link?: string[]; stamp: number };

const TYPES = ["REG_NONE", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD", "REG_DWORD_BIG_ENDIAN", "REG_LINK", "REG_MULTI_SZ",
  "REG_RESOURCE_LIST", "REG_FULL_RESOURCE_DESCRIPTOR", "REG_RESOURCE_REQUIREMENTS_LIST", "REG_QWORD"];
const NONE = 0, SZ = 1, EXPAND = 2, BINARY = 3, DWORD = 4, DWORD_BE = 5, LINK = 6, MULTI = 7, QWORD = 11;
const SHOW_TEXT = 8 * 1024;
const SHOW_BYTES = 4 * 1024;
const FULL_TEXT = 256 * 1024;
const FULL_BYTES = 64 * 1024;
const MAX_EXPORT_KEYS = 2000;
const MAX_EXPORT_BYTES = 256 * 1024;
const SECRET_WORDS = ["password", "passwd", "pwd", "passphrase", "secret"];
const SECRET_REFUSAL = "HKLM\\SAM and HKLM\\SECURITY hold password hashes and stored secrets, so Ghost Shell never reads them";
const AGENT_SERVICES = ["ITKJENDPOINTAGENT", "KAJIGGERAGENT"];

const ok = (result: unknown): Outcome => ({ status: "ok", error: null, result });
const failed = (error: string): Outcome => ({ status: "failed", error, result: null });
const refused = (error: string): Outcome => ({ status: "refused", error, result: null });
const stale = (actual: unknown): Outcome => ({ status: "stale", error: "the state changed since it was shown; nothing was changed", result: { actual } });

// ---------------------------------------------------------------- values

function utf16(s: string): number[] {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    out.push(c & 0xff, c >> 8);
  }
  return out;
}
const encodeText = (s: string) => new Uint8Array([...utf16(s), 0, 0]);
const encodeLines = (lines: string[]) => new Uint8Array([...lines.flatMap((l) => [...utf16(l), 0, 0]), 0, 0]);
function textOf(b: Uint8Array) {
  let s = "";
  for (let i = 0; i + 1 < b.length; i += 2) {
    const c = b[i]! | (b[i + 1]! << 8);
    if (c === 0) break;
    s += String.fromCharCode(c);
  }
  return s;
}
function linesOf(b: Uint8Array) {
  let s = "";
  for (let i = 0; i + 1 < b.length; i += 2) s += String.fromCharCode(b[i]! | (b[i + 1]! << 8));
  const lines = s.split("\0");
  while (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines;
}
const dword = (n: number) => new Uint8Array([n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff]);
function qword(n: bigint) {
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) out[i] = Number((n >> BigInt(8 * i)) & 0xffn);
  return out;
}
const readU32 = (b: Uint8Array) => (b[0]! | (b[1]! << 8) | (b[2]! << 16) | (b[3]! << 24)) >>> 0;
const readU64 = (b: Uint8Array) => b.reduce((a, x, i) => a | (BigInt(x) << BigInt(8 * i)), 0n);
const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
function parseHex(s: string): Uint8Array | string {
  const d = s.replace(/[\s,]/g, "");
  if (d.length % 2) return "hex data needs two digits per byte";
  if (!/^[0-9a-fA-F]*$/.test(d)) return "hex data may only hold the digits 0-9 and a-f";
  return new Uint8Array((d.match(/../g) ?? []).map((p) => parseInt(p, 16)));
}
function parseType(s: string): number | null {
  const i = TYPES.findIndex((t) => t.toLowerCase() === s.toLowerCase());
  if (i >= 0) return i;
  const m = /^0x([0-9a-f]+)$/i.exec(s);
  return m ? parseInt(m[1]!, 16) : null;
}
const typeName = (ty: number) => TYPES[ty] ?? `0x${ty.toString(16).padStart(8, "0")}`;

export function isSecret(keyName: string, valueName: string, ty: number) {
  if (![NONE, SZ, EXPAND, BINARY, MULTI].includes(ty)) return false;
  const name = (valueName || keyName).toLowerCase();
  return SECRET_WORDS.some((w) => name.includes(w));
}

/** FNV-1a over the type and data, as two 32-bit halves: stands in for the agent's SHA-256 fingerprint. */
function fnv(bytes: Uint8Array, seed: number) {
  let a = 0x811c9dc5 ^ seed;
  let b = 0x01000193 ^ (seed * 31);
  for (const x of bytes) {
    a = Math.imul(a ^ x, 0x01000193) >>> 0;
    b = Math.imul(b ^ x ^ 0x5b, 0x0100019d) >>> 0;
  }
  return a.toString(16).padStart(8, "0") + b.toString(16).padStart(8, "0");
}
const sessionKey = crypto.getRandomValues(new Uint32Array(1))[0]! & 0x7fffffff;
function fingerprint(v: Val, masked: boolean) {
  const bytes = new Uint8Array([...dword(v.ty), ...v.data]);
  return masked ? `k1:${fnv(bytes, sessionKey)}` : `s1:${fnv(bytes, 0)}${fnv(bytes, 7)}`;
}

function shown(keyName: string, v: Val, text: number, bytes: number) {
  const masked = isSecret(keyName, v.name, v.ty);
  let format: string;
  let data: unknown;
  let truncated = false;
  if (v.ty === SZ || v.ty === EXPAND || v.ty === LINK) {
    const t = textOf(v.data);
    format = "string";
    truncated = t.length > text;
    data = t.slice(0, text);
  } else if (v.ty === MULTI) {
    format = "multi";
    let left = text;
    const lines: string[] = [];
    for (const l of linesOf(v.data)) {
      if (left <= 0) { truncated = true; break; }
      lines.push(l.slice(0, left));
      truncated ||= l.length > left;
      left -= l.length;
    }
    data = lines;
  } else if ((v.ty === DWORD || v.ty === DWORD_BE) && v.data.length === 4) {
    format = "dword";
    data = v.ty === DWORD ? readU32(v.data) : readU32(v.data.slice().reverse());
  } else if (v.ty === QWORD && v.data.length === 8) {
    format = "qword";
    data = readU64(v.data).toString();
  } else {
    format = "hex";
    truncated = v.data.length > bytes;
    data = hex(v.data.slice(0, bytes));
  }
  const out: Record<string, unknown> = { name: v.name, type: typeName(v.ty), size: v.data.length, format, data: masked ? null : data, fingerprint: fingerprint(v, masked) };
  if (truncated && !masked) out.truncated = true;
  if (masked) out.masked = true;
  return out;
}
const valueState = (keyName: string, v: Val | undefined) => (v ? { ...shown(keyName, v, SHOW_TEXT, SHOW_BYTES), exists: true } : { exists: false });

// ---------------------------------------------------------------- the tree

const node = (name: string, stamp: number): Node => ({ name, values: [], children: new Map(), stamp });
const child = (n: Node, name: string) => n.children.get(name.toLowerCase());

function ensure(top: Node, path: string[], stamp: number): Node {
  let n = top;
  for (const part of path) {
    let c = child(n, part);
    if (!c) {
      c = node(part, stamp);
      n.children.set(part.toLowerCase(), c);
    }
    n = c;
  }
  return n;
}

type Spec = [string, number, string | number | bigint | string[]];
function encodeSpec(ty: number, data: Spec[2]): Uint8Array {
  if (ty === SZ || ty === EXPAND) return encodeText(String(data));
  if (ty === MULTI) return encodeLines(data as string[]);
  if (ty === DWORD) return dword(Number(data));
  if (ty === QWORD) return qword(BigInt(data as bigint));
  const h = parseHex(String(data));
  return typeof h === "string" ? new Uint8Array() : h;
}

const machines = new Map<number, Node>();

/** The registry of a pretend computer, built once from what the other panels show about it. */
function registryOf(h: Host): Node {
  let top = machines.get(h.d.id);
  if (!top) {
    top = build(h);
    machines.set(h.d.id, top);
  }
  return top;
}

function build(h: Host): Node {
  const d: DemoDevice = h.d;
  const now = Date.now();
  const days = (n: number) => now - Math.round(n * 86400_000 * (0.6 + h.rand() * 0.8));
  const top = node("", now - 400 * 86400_000);
  const k = (path: string, values: Spec[] = [], age = 200) => {
    const n = ensure(top, path.split("\\"), days(age));
    for (const [name, ty, data] of values) n.values.push({ name, ty, data: encodeSpec(ty, data) });
    return n;
  };
  const server = d.role === "server";
  const code = h.code;
  const L = lobOf(code);
  const dc = `${code}-DC01`;
  const fs = `${code}-FS01`;
  const app = `${code}-APP01`.toLowerCase();
  const lobVersion = { SRA: "2025.3.1", HVD: "11.4.2", BWL: "7.2.0" }[code] ?? "1.0.0";
  const ext = { SRA: ".taxw", HVD: ".hvx", BWL: ".dbr" }[code] ?? ".lob";
  const progId = `${L.svc}.Document`;
  const appDir = `C:\\Program Files\\${L.appTitle}`;
  const user = h.user;
  // A shared front-desk or dispatch PC signs itself in, which leaves its password in Winlogon in plain text.
  const kiosk = user === "dispatch1" || user === "frontdesk";

  // HKLM\HARDWARE
  k("MACHINE\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", [
    ["ProcessorNameString", SZ, d.cpu_model], ["~MHz", DWORD, server ? 2400 : 2600 + Math.round(h.rand() * 900)], ["Identifier", SZ, "Intel64 Family 6"],
  ], 3);
  k("MACHINE\\HARDWARE\\DESCRIPTION\\System\\BIOS", [["SystemManufacturer", SZ, d.manufacturer], ["SystemProductName", SZ, d.model], ["BIOSReleaseDate", SZ, "03/14/2025"]], 3);
  // The secret hives exist, but the agent refuses them by name and by where a link leads.
  k("MACHINE\\SAM\\SAM\\Domains\\Account\\Users\\000001F4", [["V", BINARY, "0102030405"]], 300);
  k("MACHINE\\SECURITY\\Policy\\Secrets\\DefaultPassword\\CurrVal", [["", BINARY, "0a0b0c0d"]], 300);

  // HKLM\SOFTWARE
  const C = "MACHINE\\SOFTWARE\\Classes";
  k(`${C}\\.txt`, [["", SZ, "txtfile"], ["Content Type", SZ, "text/plain"], ["PerceivedType", SZ, "text"]], 380);
  k(`${C}\\txtfile`, [["", SZ, "Text Document"]], 380);
  k(`${C}\\txtfile\\shell\\open\\command`, [["", EXPAND, "%SystemRoot%\\system32\\NOTEPAD.EXE %1"]], 380);
  k(`${C}\\${ext}`, [["", SZ, progId], ["Content Type", SZ, `application/x-${L.svc.toLowerCase()}`]], 150);
  k(`${C}\\${progId}`, [["", SZ, `${L.appTitle} document`]], 150);
  k(`${C}\\${progId}\\shell\\open\\command`, [["", SZ, `"${appDir}\\${L.app}" "%1"`]], 150);
  const CV = "MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion";
  k(CV, [
    ["ProgramFilesDir", SZ, "C:\\Program Files"], ["CommonFilesDir", SZ, "C:\\Program Files\\Common Files"], ["ProgramW6432Dir", SZ, "C:\\Program Files"],
    ["DevicePath", EXPAND, "%SystemRoot%\\inf"], ["MediaPathUnexpanded", EXPAND, "%SystemRoot%\\Media"],
  ], 380);
  k(`${CV}\\Run`, [
    ["SecurityHealth", EXPAND, "%windir%\\system32\\SecurityHealthSystray.exe"],
    ["ITKJ Tray", SZ, "\"C:\\Program Files\\ITKJ\\itkj-tray.exe\""],
  ], 40);
  k(`${CV}\\Uninstall\\{6F1A3C2E-${(4000 + d.id).toString(16).toUpperCase().padStart(4, "0")}-4B7D-9E21-${L.svc.toUpperCase().slice(0, 4).padEnd(4, "0")}0000C0DE}`, [
    ["DisplayName", SZ, L.display.replace(/ Server$/, "")], ["DisplayVersion", SZ, lobVersion], ["Publisher", SZ, `${L.appTitle} Software`],
    ["InstallLocation", SZ, `${appDir}\\`], ["EstimatedSize", DWORD, 412_880], ["NoModify", DWORD, 1], ["NoRepair", DWORD, 0],
  ], 150);
  k(`${CV}\\Uninstall\\ITKJEndpointAgent`, [
    ["DisplayName", SZ, "ITKJ Endpoint Agent"], ["DisplayVersion", SZ, d.agent_version], ["Publisher", SZ, "IT-Kajigger"],
    ["InstallLocation", SZ, "C:\\Program Files\\ITKJ\\"], ["NoModify", DWORD, 1],
  ], 9);
  k(`${CV}\\WindowsUpdate\\Auto Update\\RebootRequired`, d.reboot_pending ? [["PostRebootReporting", DWORD, 1]] : [], 2);
  const NT = "MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
  k(NT, [
    ["ProductName", SZ, d.os_name], ["DisplayVersion", SZ, d.os_version], ["CurrentBuild", SZ, d.os_build.split(".")[0]!],
    ["UBR", DWORD, Number(d.os_build.split(".")[1] ?? 0)], ["EditionID", SZ, server ? "ServerStandard" : "Professional"],
    ["InstallationType", SZ, server ? "Server" : "Client"], ["RegisteredOwner", SZ, "IT"], ["RegisteredOrganization", SZ, d.client_name],
    ["InstallDate", DWORD, Math.floor((now - 412 * 86400_000) / 1000)], ["SystemRoot", SZ, "C:\\WINDOWS"],
  ], 30);
  k(`${NT}\\Winlogon`, [
    ["Shell", SZ, "explorer.exe"], ["Userinit", SZ, "C:\\Windows\\system32\\userinit.exe,"], ["AutoAdminLogon", SZ, kiosk ? "1" : "0"],
    ["DefaultUserName", SZ, user ?? "administrator"], ["DefaultDomainName", SZ, code], ["CachedLogonsCount", SZ, "10"],
    ["LegalNoticeCaption", SZ, `${d.client_name} computer`], ["LegalNoticeText", SZ, "Authorized use only. Activity on this computer may be monitored."],
    ...(kiosk ? [["DefaultPassword", SZ, `${user === "dispatch1" ? "Dispatch" : "FrontDesk"}2026!`] as Spec] : []),
  ], 60);
  k("MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU", [
    ["NoAutoUpdate", DWORD, 0], ["AUOptions", DWORD, 4], ["ScheduledInstallDay", DWORD, 0], ["ScheduledInstallTime", DWORD, 3],
  ], 45);
  k("MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows\\System", [["EnableSmartScreen", DWORD, 1], ["DisableLockScreenAppNotifications", DWORD, 1]], 45);
  const V = `MACHINE\\SOFTWARE\\${L.svc}`;
  k(V, [
    ["InstallDir", SZ, appDir], ["Version", SZ, lobVersion], ["Server", SZ, app], ["Port", DWORD, 8443],
    ["Features", MULTI, ["Documents", "Reports", "Scheduling", ...(code === "SRA" ? ["E-file"] : [])]],
    ["MaxUploadBytes", QWORD, 2_147_483_648n], ["LicenseBlob", BINARY, "4c4f42010000000a9f3e21c47d0b55e2"], ["LogLevel", DWORD, 2],
  ], 150);
  k(`${V}\\Database`, [
    ["ConnectionString", SZ, `Server=${app};Database=${L.svc};Integrated Security=true;Encrypt=true`],
    ["ServiceAccount", SZ, `${code}\\svc-${L.svc.toLowerCase()}`], ["DbPassword", SZ, "Wq7!dLr2#pVb"],
  ], 150);
  k(`${V}\\Modules\\Reports`, [["Folder", EXPAND, `%ProgramData%\\${L.svc}\\Reports`], ["KeepDays", DWORD, 90]], 120);
  k(`${V}\\Modules\\Scheduling`, [["Enabled", DWORD, 1], ["StartHour", DWORD, 7]], 120);
  // 32-bit programs see their own branch.
  const W = "MACHINE\\SOFTWARE\\WOW6432Node";
  k(`${W}\\Microsoft\\Windows\\CurrentVersion`, [
    ["ProgramFilesDir", SZ, "C:\\Program Files (x86)"], ["CommonFilesDir", SZ, "C:\\Program Files (x86)\\Common Files"],
  ], 380);
  k(`${W}\\Microsoft\\Windows\\CurrentVersion\\Run`, [], 380);
  k(`${W}\\${L.svc}\\Client`, [["Server", SZ, app], ["Port", DWORD, 8443], ["PluginDir", SZ, `C:\\Program Files (x86)\\${L.appTitle}\\Plugins`]], 150);
  k(`${W}\\Classes\\.txt`, [["", SZ, "txtfile"]], 380);

  // HKLM\SYSTEM: CurrentControlSet is a link to ControlSet001.
  k("MACHINE\\SYSTEM\\Select", [["Current", DWORD, 1], ["Default", DWORD, 1], ["LastKnownGood", DWORD, 1]], 30);
  k("MACHINE\\SYSTEM\\CurrentControlSet", [], 400).link = ["MACHINE", "SYSTEM", "ControlSet001"];
  const S = "MACHINE\\SYSTEM\\ControlSet001";
  k(`${S}\\Control\\ComputerName\\ComputerName`, [["ComputerName", SZ, d.hostname]], 400);
  k(`${S}\\Control\\Session Manager\\Environment`, [
    ["Path", EXPAND, "%SystemRoot%\\system32;%SystemRoot%;%SystemRoot%\\System32\\Wbem;%SYSTEMROOT%\\System32\\WindowsPowerShell\\v1.0\\;%SYSTEMROOT%\\System32\\OpenSSH\\"],
    ["TEMP", EXPAND, "%SystemRoot%\\TEMP"], ["TMP", EXPAND, "%SystemRoot%\\TEMP"], ["NUMBER_OF_PROCESSORS", SZ, String(d.cpu_cores)],
    ["OS", SZ, "Windows_NT"], ["PROCESSOR_ARCHITECTURE", SZ, "AMD64"], ["ComSpec", EXPAND, "%SystemRoot%\\system32\\cmd.exe"],
  ], 60);
  k(`${S}\\Control\\TimeZoneInformation`, [["TimeZoneKeyName", SZ, "Mountain Standard Time"], ["Bias", DWORD, 420], ["ActiveTimeBias", DWORD, 420]], 90);
  k(`${S}\\Control\\Terminal Server`, [["fDenyTSConnections", DWORD, server ? 0 : 1], ["TSUserEnabled", DWORD, 0]], 90);
  for (const p of h.printers) {
    k(`${S}\\Control\\Print\\Printers\\${p.name}`, [
      ["Name", SZ, p.name], ["Port", SZ, p.port], ["Printer Driver", SZ, p.driver], ["Location", SZ, p.location ?? ""], ["Share Name", SZ, p.share_name ?? ""],
    ], 70);
  }
  k(`${S}\\Services\\Spooler`, [
    ["Start", DWORD, 2], ["Type", DWORD, 0x110], ["ErrorControl", DWORD, 1], ["ImagePath", EXPAND, "%SystemRoot%\\System32\\spoolsv.exe"],
    ["DisplayName", SZ, "@%systemroot%\\system32\\spoolsv.exe,-1"], ["ObjectName", SZ, "LocalSystem"], ["DependOnService", MULTI, ["RPCSS", "http"]],
  ], 300);
  k(`${S}\\Services\\W32Time`, [["Start", DWORD, server ? 2 : 3], ["ImagePath", EXPAND, "%SystemRoot%\\system32\\svchost.exe -k LocalService"], ["ObjectName", SZ, "NT AUTHORITY\\LocalService"]], 300);
  k(`${S}\\Services\\W32Time\\Parameters`, [["Type", SZ, d.hostname === dc ? "NTP" : "NT5DS"], ["NtpServer", SZ, d.hostname === dc ? "time.nist.gov,0x9" : `${dc}.${d.domain},0x8`]], 300);
  k(`${S}\\Services\\ITKJEndpointAgent`, [
    ["Start", DWORD, 2], ["Type", DWORD, 0x10], ["ErrorControl", DWORD, 1], ["ImagePath", SZ, "\"C:\\Program Files\\ITKJ\\itkj-agent.exe\" --service"],
    ["DisplayName", SZ, "ITKJ Endpoint Agent"], ["ObjectName", SZ, "LocalSystem"], ["Description", SZ, "Keeps this computer managed by your IT provider."],
  ], 9);
  k(`${S}\\Services\\ITKJEndpointAgent\\Parameters`, [["DataDir", SZ, "C:\\ProgramData\\ITKJ"]], 9);
  k(`${S}\\Services\\${L.svc}`, [
    ["Start", DWORD, server ? 2 : 3], ["Type", DWORD, 0x10], ["ImagePath", SZ, `"${appDir}\\${L.exe}"`], ["DisplayName", SZ, L.display],
    ["Description", SZ, L.desc], ["ObjectName", SZ, server ? `${code}\\svc-${L.svc.toLowerCase()}` : "LocalSystem"],
  ], 150);
  k(`${S}\\Services\\Tcpip\\Parameters`, [
    ["Hostname", SZ, d.hostname], ["NV Hostname", SZ, d.hostname], ["Domain", SZ, d.domain], ["SearchList", SZ, d.domain], ["EnableICMPRedirect", DWORD, 1],
  ], 300);
  k(`${S}\\Services\\Tcpip\\Parameters\\Interfaces\\{3d1f9a52-6c0e-4f7b-9a31-${String(d.id).padStart(12, "0")}}`, server
    ? [["EnableDHCP", DWORD, 0], ["IPAddress", MULTI, [h.lan]], ["SubnetMask", MULTI, ["255.255.255.0"]], ["DefaultGateway", MULTI, [h.gateway]], ["NameServer", SZ, h.dc]]
    : [["EnableDHCP", DWORD, 1], ["DhcpIPAddress", SZ, h.lan], ["DhcpSubnetMask", SZ, "255.255.255.0"], ["DhcpDefaultGateway", MULTI, [h.gateway]], ["DhcpServer", SZ, h.dc], ["LeaseObtainedTime", DWORD, Math.floor(now / 1000) - 7200]], 1);
  // Device properties are guarded by Windows even from SYSTEM.
  k(`${S}\\Enum\\ROOT\\SYSTEM\\0000`, [["DeviceDesc", SZ, "@machine.inf,%root_device%;Plug and Play Software Device Enumerator"]], 400);
  k(`${S}\\Enum\\ROOT\\SYSTEM\\0000\\Properties`, [], 400).denied = true;
  k(`${S}\\Hardware Profiles\\0001\\Software\\Fonts`, [["LogPixels", DWORD, 96]], 400);
  k(`${S}\\Hardware Profiles\\0001\\System\\CurrentControlSet\\Control\\VIDEO`, [], 400);

  // HKU: the built-in accounts, the signed-in user's profile and classes, and on a server the administrator's
  // profile, loaded but signed out.
  for (const sid of [".DEFAULT", "S-1-5-18"]) {
    k(`USER\\${sid}\\Control Panel\\Desktop`, [["ScreenSaveActive", SZ, "1"], ["WallPaper", SZ, ""]], 380);
    k(`USER\\${sid}\\Control Panel\\International`, [["LocaleName", SZ, "en-US"], ["sShortDate", SZ, "M/d/yyyy"]], 380);
    k(`USER\\${sid}\\Keyboard Layout\\Preload`, [["1", SZ, "00000409"]], 380);
  }
  k("USER\\S-1-5-19\\Software\\Microsoft", [], 380);
  k("USER\\S-1-5-20\\Software\\Microsoft", [], 380);
  const profile = user ?? (server ? "administrator" : null);
  if (profile) {
    const sid = sidOf(code, profile);
    const U = `USER\\${sid}`;
    k(`${U}\\Environment`, [["TEMP", EXPAND, "%USERPROFILE%\\AppData\\Local\\Temp"], ["TMP", EXPAND, "%USERPROFILE%\\AppData\\Local\\Temp"]], 200);
    k(`${U}\\Control Panel\\Desktop`, [["WallPaper", SZ, `C:\\Users\\${profile}\\Pictures\\${code.toLowerCase()}-wallpaper.jpg`], ["ScreenSaveTimeOut", SZ, "600"], ["ScreenSaverIsSecure", SZ, "1"]], 40);
    k(`${U}\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders`, [
      ["Desktop", SZ, `C:\\Users\\${profile}\\Desktop`], ["Personal", SZ, `\\\\${fs}\\home\\${profile}\\Documents`], ["AppData", SZ, `C:\\Users\\${profile}\\AppData\\Roaming`],
    ], 200);
    k(`${U}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run`, server ? [] : [[`${L.appTitle} Notifier`, SZ, `"${appDir}\\${L.app}" /tray`]], 100);
    k(`${U}\\Software\\${L.svc}`, [
      ["LastServer", SZ, app], ["WindowState", DWORD, 2], ["RecentFiles", MULTI, [`\\\\${fs}\\shared\\${L.svc}\\${code}-2026-114${ext}`, `\\\\${fs}\\shared\\${L.svc}\\${code}-2026-098${ext}`]],
    ], 5);
    k(`${U}\\Network\\H`, [["RemotePath", SZ, `\\\\${fs}\\home\\${profile}`], ["UserName", SZ, ""], ["ProviderName", SZ, "Microsoft Windows Network"], ["ConnectionType", DWORD, 1]], 200);
    k(`${U}\\Network\\S`, [["RemotePath", SZ, `\\\\${fs}\\shared`], ["UserName", SZ, ""], ["ProviderName", SZ, "Microsoft Windows Network"], ["ConnectionType", DWORD, 1]], 200);
    for (const p of h.own?.printers ?? []) {
      k(`${U}\\Printers\\Connections\\,,${p.server.replace(/^\\\\/, "")},${p.name}`, [["Server", SZ, p.server], ["Provider", SZ, "win32spl.dll"]], 60);
    }
    if (user) {
      k(`${U}\\Volatile Environment`, [
        ["USERNAME", SZ, profile], ["USERDOMAIN", SZ, code], ["LOGONSERVER", SZ, `\\\\${dc}`], ["HOMEDRIVE", SZ, "H:"], ["HOMESHARE", SZ, `\\\\${fs}\\home\\${profile}`],
      ], 0.2);
    }
    k(`USER\\${sid}_Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\Bags`, [], 200);
  }
  return top;
}

// ---------------------------------------------------------------- opening keys

type Opened = { node: Node; real: string[] };

function cleanPath(path: string): string[] | string {
  const parts = path.replace(/\//g, "\\").split("\\").filter(Boolean);
  if (parts.some((p) => p.length > 255)) return "a key name is at most 255 characters";
  return parts;
}

/** Where a root and view start, as the agent's real paths name them. */
function base(root: Root, view: "64" | "32"): string[] {
  switch (root) {
    case "HKLM": return ["MACHINE"];
    case "HKU": return ["USER"];
    case "HKCR": return view === "32" ? ["MACHINE", "SOFTWARE", "WOW6432Node", "Classes"] : ["MACHINE", "SOFTWARE", "Classes"];
    default: return ["MACHINE", "SYSTEM", "ControlSet001", "Hardware Profiles", "0001"];
  }
}

function redirect(root: Root, view: "64" | "32", parts: string[]) {
  if (root === "HKLM" && view === "32" && parts[0]?.toLowerCase() === "software" && parts[1]?.toLowerCase() !== "wow6432node" && parts[1]?.toLowerCase() !== "classes") {
    return [parts[0]!, "WOW6432Node", ...parts.slice(1)];
  }
  return parts;
}

function walk(top: Node, path: string[], follow = true): Opened | "missing" | "denied" {
  let n = top;
  let real: string[] = [];
  for (let i = 0; i < path.length; i++) {
    const c = child(n, path[i]!);
    if (!c) return "missing";
    if (c.denied) return "denied";
    if (c.link && (follow || i < path.length - 1)) {
      const target = walk(top, c.link, true);
      if (typeof target === "string") return target;
      n = target.node;
      real = target.real;
    } else {
      n = c;
      real = [...real, c.name];
    }
  }
  return { node: n, real };
}

function open(top: Node, root: Root, view: "64" | "32", parts: string[]) {
  return walk(top, [...base(root, view), ...redirect(root, view, parts)]);
}

const blockedByName = (root: Root, parts: string[]) => root === "HKLM" && ["sam", "security"].includes(parts[0]?.toLowerCase() ?? "");
const blockedReal = (real: string[]) => real[0] === "MACHINE" && ["SAM", "SECURITY"].includes(real[1]?.toUpperCase() ?? "");
/** At or below the agent's own service key; with `above`, also the keys above it (deleting them would delete it). */
function touchesAgent(real: string[], above: boolean) {
  const c = real.map((p) => p.toUpperCase());
  if (c.length < 5 && !above) return false;
  const rules: ((p: string) => boolean)[] = [
    (p) => p === "MACHINE", (p) => p === "SYSTEM", (p) => p.startsWith("CONTROLSET") || p === "CURRENTCONTROLSET", (p) => p === "SERVICES",
    (p) => AGENT_SERVICES.includes(p),
  ];
  return c.slice(0, 5).every((p, i) => rules[i]!(p));
}
const regPath = (real: string[]) => [real[0] === "USER" ? "HKEY_USERS" : "HKEY_LOCAL_MACHINE", ...real.slice(1)].join("\\");
const canonical = (real: string[]) => ({ root: real[0] === "USER" ? "HKU" : "HKLM", path: real.slice(1).join("\\"), view: "64" });
const sortValues = (vs: Val[]) => [...vs].sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
const sortKeys = (n: Node) => [...n.children.values()].sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
const keyState = (n: Node) => ({ subkeys: n.children.size, values: n.values.length, stamp: String(n.stamp), modified: new Date(n.stamp).toISOString() });

type Target = { root: Root; parts: string[]; view: "64" | "32" };
function target(p: Record<string, any>): Target | string {
  const root = String(p.root ?? "").toUpperCase();
  const map: Record<string, Root> = { HKLM: "HKLM", HKEY_LOCAL_MACHINE: "HKLM", HKU: "HKU", HKEY_USERS: "HKU", HKCR: "HKCR", HKEY_CLASSES_ROOT: "HKCR", HKCC: "HKCC", HKEY_CURRENT_CONFIG: "HKCC" };
  if (!map[root]) return "root must be HKLM, HKU, HKCR, or HKCC";
  const view = p.view == null || p.view === "" || p.view === "64" ? "64" : p.view === "32" ? "32" : null;
  if (!view) return `view must be 64 or 32, not "${p.view}"`;
  const parts = cleanPath(String(p.path ?? ""));
  if (typeof parts === "string") return parts;
  return { root: map[root]!, parts, view };
}

function openChecked(top: Node, t: Target): Opened | Outcome {
  if (blockedByName(t.root, t.parts)) return refused(SECRET_REFUSAL);
  const o = open(top, t.root, t.view, t.parts);
  if (o === "missing") return failed("the key does not exist");
  if (o === "denied") return failed("Windows refused to open the key: access denied");
  if (blockedReal(o.real)) return refused(SECRET_REFUSAL);
  return o;
}
const isOutcome = (x: unknown): x is Outcome => typeof x === "object" && x !== null && "status" in x;

// ---------------------------------------------------------------- reads

const users: Record<string, string> = { "S-1-5-18": "NT AUTHORITY\\SYSTEM", "S-1-5-19": "NT AUTHORITY\\LOCAL SERVICE", "S-1-5-20": "NT AUTHORITY\\NETWORK SERVICE" };

function list(h: Host, p: Record<string, any>): Outcome {
  const t = target(p);
  if (typeof t === "string") return failed(t);
  const path = t.parts.join("\\");
  if (blockedByName(t.root, t.parts)) return refused(SECRET_REFUSAL);
  const o = open(registryOf(h), t.root, t.view, t.parts);
  if (o === "missing") return ok({ root: t.root, path, exists: false });
  if (o === "denied") return ok({ root: t.root, path, denied: true });
  if (blockedReal(o.real)) return refused(SECRET_REFUSAL);
  const own = h.user ? sidOf(h.code, h.user) : h.d.role === "server" ? sidOf(h.code, "administrator") : null;
  const names = sortKeys(o.node);
  const limit = Math.min(Math.max(Number(p.limit) || 1000, 1), 5000);
  const offset = Math.max(Number(p.offset) || 0, 0);
  const hku = t.root === "HKU" && !path;
  const subkeys = names.slice(offset, offset + limit).map((c) => {
    const s: Record<string, unknown> = { name: c.name };
    if (t.root === "HKLM" && !path && blockedByName("HKLM", [c.name])) return { ...s, blocked: true };
    if (c.link) s.link = true;
    else if (c.denied) s.denied = true;
    else s.subkeys = c.children.size;
    if (hku && c.name.startsWith("S-1-")) {
      const sid = c.name.replace(/_Classes$/, "");
      const name = users[sid] ?? (sid === own ? `${h.code}\\${h.user ?? "administrator"}` : null);
      if (name) s.user = name;
      if (c.name.endsWith("_Classes")) s.classes = true;
      if (h.user && sid === own) s.signed_in = true;
    }
    return s;
  });
  const keyName = t.parts[t.parts.length - 1] ?? "";
  return ok({
    root: t.root, path, view: t.view, real: regPath(o.real), key: keyState(o.node), subkeys, subkeys_total: names.length, more: offset + limit < names.length,
    values: sortValues(o.node.values).map((v) => shown(keyName, v, SHOW_TEXT, SHOW_BYTES)), values_more: false,
  });
}

function readValue(h: Host, p: Record<string, any>): Outcome {
  const t = target(p);
  if (typeof t === "string") return failed(t);
  const o = openChecked(registryOf(h), t);
  if (isOutcome(o)) return o;
  const v = o.node.values.find((x) => x.name.toLowerCase() === String(p.name ?? "").toLowerCase());
  if (!v) return ok({ exists: false });
  return ok({ ...shown(t.parts[t.parts.length - 1] ?? "", v, FULL_TEXT, FULL_BYTES), exists: true });
}

/** Searches running per device, so a cancel finds them and no device runs more than two. */
const searches = new Map<string, { device: number; ws: number; canceled: boolean }>();
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

function numberText(v: Val) {
  if (v.ty === DWORD && v.data.length === 4) { const n = readU32(v.data); return `${n} 0x${n.toString(16).padStart(8, "0")}`; }
  if (v.ty === QWORD && v.data.length === 8) { const n = readU64(v.data); return `${n} 0x${n.toString(16).padStart(16, "0")}`; }
  return null;
}

async function search(h: Host, ws: number, p: Record<string, any>): Promise<Outcome> {
  const t = target(p);
  if (typeof t === "string") return failed(t);
  const query = String(p.query ?? "").trim().toLowerCase();
  if (!query || query.length > 256) return failed("the search text must be 1 to 256 characters");
  const what = { keys: p.keys !== false, values: p.values !== false, data: p.data !== false };
  if (!what.keys && !what.values && !what.data) return failed("search key names, value names, or data");
  const id = String(p.search_id ?? "");
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(id)) return failed("invalid search id");
  if ([...searches.values()].filter((s) => s.device === h.d.id).length >= 2) return refused("two registry searches are already running on this device; wait for one to finish");
  const o = openChecked(registryOf(h), t);
  if (isOutcome(o)) return o;
  const maxResults = Math.min(Math.max(Number(p.max_results) || 200, 1), 1000);
  const run = { device: h.d.id, ws, canceled: false };
  searches.set(id, run);
  try {
    const matches: Record<string, unknown>[] = [];
    let scanned = 0;
    let denied = 0;
    const startPath = t.parts.join("\\");
    const look = (n: Node, path: string) => {
      scanned++;
      if (!what.values && !what.data) return;
      const keyName = path.split("\\").pop() ?? "";
      for (const v of n.values) {
        const byName = what.values && v.name.toLowerCase().includes(query);
        const text = what.data && !byName && !isSecret(keyName, v.name, v.ty)
          ? v.ty === SZ || v.ty === EXPAND ? textOf(v.data) : v.ty === MULTI ? linesOf(v.data).join("\n") : numberText(v)
          : null;
        if (byName || text?.toLowerCase().includes(query)) {
          matches.push({ path, kind: byName ? "value" : "data", value: v.name, type: typeName(v.ty), ...(text ? { data: text.slice(0, 200) } : {}) });
        }
      }
    };
    const visit = (n: Node, path: string): boolean => {
      for (const c of sortKeys(n)) {
        if (matches.length >= maxResults) return false;
        if (t.root === "HKLM" && !path && blockedByName("HKLM", [c.name])) continue;
        const cp = path ? `${path}\\${c.name}` : c.name;
        if (what.keys && c.name.toLowerCase().includes(query)) matches.push({ path: cp, kind: "key" });
        if (c.denied) { denied++; continue; }
        // Links are not followed: what they point to is searched where it really is.
        if (c.link) { scanned++; continue; }
        look(c, cp);
        if (!visit(c, cp)) return false;
      }
      return true;
    };
    look(o.node, startPath);
    const complete = visit(o.node, startPath);
    // The pretend device takes a moment, a little longer the more it looked at, and can be canceled meanwhile.
    const ms = 800 + Math.min(scanned * 45, 4500);
    const started = Date.now();
    while (Date.now() - started < ms && !run.canceled) await wait(100);
    const share = run.canceled ? Math.min((Date.now() - started) / ms, 1) : 1;
    const found = run.canceled ? matches.slice(0, Math.floor(matches.length * share)) : matches.slice(0, maxResults);
    return ok({
      matches: found, keys_scanned: Math.max(1, Math.round(scanned * share)), denied: run.canceled ? Math.round(denied * share) : denied,
      stopped: run.canceled ? "canceled" : !complete || matches.length >= maxResults ? "limit" : null, seconds: (Date.now() - started) / 1000,
    });
  } finally {
    searches.delete(id);
  }
}

function cancelSearch(ws: number, p: Record<string, any>): Outcome {
  const s = searches.get(String(p.search_id ?? ""));
  if (s && s.ws === ws) s.canceled = true;
  return ok({ canceled: !!s && s.ws === ws });
}

/** Registry reads; a search answers once it is done or canceled. */
export async function registryRead(d: DemoDevice, ws: number, op: string, p: Record<string, any>): Promise<Outcome> {
  const h = hostFor(d);
  switch (op) {
    case "registry.list": return list(h, p);
    case "registry.value": return readValue(h, p);
    case "registry.search": return search(h, ws, p);
    case "registry.search_cancel": return cancelSearch(ws, p);
    default: return failed(`The agent does not know the operation ${op}.`);
  }
}

// ---------------------------------------------------------------- .reg files

const regQuote = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
class RegFile {
  out = "Windows Registry Editor Version 5.00\r\n";
  comment(text: string) { for (const l of text.split("\n")) this.out += `; ${l}\r\n`; }
  key(real: string[]) { this.out += `\r\n[${regPath(real)}]\r\n`; }
  name(n: string) { return n === "" ? "@" : regQuote(n); }
  removeValue(n: string) { this.out += `${this.name(n)}=-\r\n`; }
  value(v: Val) {
    const lhs = `${this.name(v.name)}=`;
    if (v.ty === SZ) {
      const t = textOf(v.data);
      if (hex(encodeText(t)) === hex(v.data) && !/[\r\n]/.test(t)) { this.out += `${lhs}${regQuote(t)}\r\n`; return; }
    }
    if (v.ty === DWORD && v.data.length === 4) { this.out += `${lhs}dword:${readU32(v.data).toString(16).padStart(8, "0")}\r\n`; return; }
    let line = `${lhs}${v.ty === BINARY ? "hex:" : `hex(${v.ty.toString(16)}):`}`;
    const bytes = Array.from(v.data, (b) => b.toString(16).padStart(2, "0"));
    bytes.forEach((b, i) => {
      line += b;
      if (i + 1 < bytes.length) {
        line += ",";
        if (line.length >= 76) { this.out += `${line}\\\r\n`; line = "  "; }
      }
    });
    this.out += `${line}\r\n`;
  }
}

// ---------------------------------------------------------------- changes

const exportedValue = (v: Val) => ({ name: v.name, type: typeName(v.ty), hex: hex(v.data) });
function undo(operation: string, real: string[], extra: Record<string, unknown>, expect: Record<string, unknown>) {
  return { operation, params: { ...canonical(real), ...extra }, expect };
}

function encode(ty: number, data: unknown, hexData: unknown): Uint8Array | string {
  if (typeof hexData === "string") return parseHex(hexData);
  const number = (max: bigint): bigint | string => {
    const s = typeof data === "number" ? String(data) : typeof data === "string" ? data.trim() : "";
    try {
      const n = /^0x/i.test(s) ? BigInt(s) : /^\d+$/.test(s) ? BigInt(s) : null;
      if (n !== null && n >= 0n && n <= max) return n;
    } catch { /* not a number */ }
    return `${typeName(ty)} takes a number from 0 to ${max}, in decimal or as 0x hex`;
  };
  if (ty === SZ || ty === EXPAND) {
    if (typeof data !== "string") return "this type takes text";
    return encodeText(data);
  }
  if (ty === MULTI) {
    if (!Array.isArray(data) || data.some((l) => typeof l !== "string")) return "REG_MULTI_SZ takes a list of lines";
    if (data.some((l) => l === "" || l.includes("\0"))) return "a multi-string value cannot hold empty lines or NUL characters";
    return encodeLines(data as string[]);
  }
  if (ty === DWORD || ty === DWORD_BE) {
    const n = number(0xffffffffn);
    if (typeof n === "string") return n;
    const b = dword(Number(n));
    return ty === DWORD ? b : b.reverse();
  }
  if (ty === QWORD) {
    const n = number(2n ** 64n - 1n);
    return typeof n === "string" ? n : qword(n);
  }
  return typeof data === "string" ? parseHex(data) : "this type takes hex data";
}

type Expect = { exists: boolean; type?: string; fingerprint?: string };
function valueExpect(e: Record<string, any> | null): Expect | Outcome {
  if (typeof e?.exists !== "boolean") return refused("a registry change must say what it expects to replace (expect.exists)");
  if (e.exists && typeof e.fingerprint !== "string") return refused("a change to an existing value must carry the fingerprint of the value it replaces");
  return { exists: e.exists, type: e.type, fingerprint: e.fingerprint };
}
function matches(keyName: string, v: Val | undefined, e: Expect) {
  if (!v) return !e.exists;
  return e.exists && (!e.type || parseType(e.type) === v.ty) && e.fingerprint === fingerprint(v, isSecret(keyName, v.name, v.ty));
}

/** The key a value change works on: its node, real location, and name. */
function forChange(h: Host, p: Record<string, any>): { n: Node; real: string[]; keyName: string } | Outcome {
  const t = target(p);
  if (typeof t === "string") return failed(t);
  const top = registryOf(h);
  if (blockedByName(t.root, t.parts)) return refused(SECRET_REFUSAL);
  const o = open(top, t.root, t.view, t.parts);
  if (o === "missing") return stale({ exists: false, key_exists: false });
  if (o === "denied") return failed("Windows refused to open the key: access denied");
  if (blockedReal(o.real)) return refused(SECRET_REFUSAL);
  if (touchesAgent(o.real, false)) return refused("the agent's own service registration cannot be changed from Ghost Shell");
  return { n: o.node, real: o.real, keyName: t.parts[t.parts.length - 1] ?? "" };
}
const findValue = (n: Node, name: string) => n.values.find((v) => v.name.toLowerCase() === name.toLowerCase());

function setValue(h: Host, p: Record<string, any>, expect: Record<string, any> | null): Outcome {
  const ty = parseType(String(p.type ?? ""));
  if (ty === null) return failed("type must be a registry value type, such as REG_SZ or REG_DWORD");
  const data = encode(ty, p.data, p.hex);
  if (typeof data === "string") return failed(data);
  const e = valueExpect(expect);
  if (isOutcome(e)) return e;
  const k = forChange(h, p);
  if (isOutcome(k)) return k;
  const name = String(p.name ?? "");
  if (isSecret(k.keyName, name, ty)) return refused("values named like a password or secret hold secrets in plain text; Ghost Shell does not write them");
  const current = findValue(k.n, name);
  if (current && isSecret(k.keyName, current.name, current.ty)) return refused("this value holds a secret; Ghost Shell can delete it but does not overwrite it");
  if (!matches(k.keyName, current, e)) return stale(valueState(k.keyName, current));
  const reg = new RegFile();
  reg.comment(`Puts back what Ghost Shell replaced in ${regPath(k.real)}.`);
  reg.key(k.real);
  if (current) reg.value(current); else reg.removeValue(name);
  const written: Val = { name: current?.name ?? name, ty, data };
  k.n.values = [...k.n.values.filter((v) => v !== current), written];
  k.n.stamp = Date.now();
  const after = { exists: true, type: typeName(ty), fingerprint: fingerprint(written, false) };
  return ok({
    key: regPath(k.real), before: valueState(k.keyName, current), after: valueState(k.keyName, written), reg: reg.out,
    undo: current ? undo("registry.set_value", k.real, exportedValue(current), after) : undo("registry.delete_value", k.real, { name }, after),
  });
}

function deleteValue(h: Host, p: Record<string, any>, expect: Record<string, any> | null): Outcome {
  const e = valueExpect(expect);
  if (isOutcome(e)) return e;
  const k = forChange(h, p);
  if (isOutcome(k)) return k;
  const c = findValue(k.n, String(p.name ?? ""));
  if (!c || !matches(k.keyName, c, e)) return stale(valueState(k.keyName, c));
  const masked = isSecret(k.keyName, c.name, c.ty);
  const reg = new RegFile();
  reg.comment(`Puts back the value Ghost Shell deleted in ${regPath(k.real)}.`);
  reg.key(k.real);
  if (masked) reg.comment("The value held a secret, so its data was never exported and cannot be put back."); else reg.value(c);
  k.n.values = k.n.values.filter((v) => v !== c);
  k.n.stamp = Date.now();
  return ok({
    key: regPath(k.real), before: valueState(k.keyName, c), after: { exists: false }, reg: reg.out,
    undo: masked ? null : undo("registry.set_value", k.real, exportedValue(c), { exists: false }),
  });
}

function renameValue(h: Host, p: Record<string, any>, expect: Record<string, any> | null): Outcome {
  const name = String(p.name ?? "");
  const newName = String(p.new_name ?? "");
  if (!name || !newName) return failed("the default value cannot be renamed, and a value cannot be renamed to it");
  if (newName === name) return failed("the new name is the same as the old one");
  const e = valueExpect(expect);
  if (isOutcome(e)) return e;
  const k = forChange(h, p);
  if (isOutcome(k)) return k;
  const c = findValue(k.n, name);
  if (!c || !matches(k.keyName, c, e)) return stale(valueState(k.keyName, c));
  if (isSecret(k.keyName, c.name, c.ty) || isSecret(k.keyName, newName, c.ty)) return refused("values that hold secrets are not renamed from Ghost Shell");
  if (newName.toLowerCase() !== name.toLowerCase() && findValue(k.n, newName)) return failed(`a value named "${newName}" already exists; nothing was changed`);
  const reg = new RegFile();
  reg.comment(`Puts back the value Ghost Shell renamed in ${regPath(k.real)}.`);
  reg.key(k.real);
  reg.removeValue(newName);
  reg.value(c);
  const renamed: Val = { ...c, name: newName };
  k.n.values = [...k.n.values.filter((v) => v !== c), renamed];
  k.n.stamp = Date.now();
  return ok({
    key: regPath(k.real), before: valueState(k.keyName, c), after: valueState(k.keyName, renamed), reg: reg.out,
    undo: undo("registry.rename_value", k.real, { name: newName, new_name: c.name }, { exists: true, type: typeName(c.ty), fingerprint: fingerprint(renamed, false) }),
  });
}

function createKey(h: Host, p: Record<string, any>, expect: Record<string, any> | null): Outcome {
  const name = String(p.name ?? "");
  if (!name || name.length > 255) return failed("a key name is 1 to 255 characters");
  if (name.includes("\\")) return failed("a new key's name cannot hold a backslash");
  if (expect?.exists !== false) return refused("creating a key must say that it expects none to exist (expect.exists: false)");
  const t = target(p);
  if (typeof t === "string") return failed(t);
  if (blockedByName(t.root, [...t.parts, name])) return refused(SECRET_REFUSAL);
  const parent = openChecked(registryOf(h), t);
  if (isOutcome(parent)) return parent;
  const real = [...parent.real, name];
  if (real.length < 3) return refused("a key cannot be created at the top of a root");
  if (touchesAgent(real, false)) return refused("the agent's own service registration cannot be changed from Ghost Shell");
  if (child(parent.node, name)) return stale({ exists: true });
  const n = node(name, Date.now());
  parent.node.children.set(name.toLowerCase(), n);
  parent.node.stamp = Date.now();
  const reg = new RegFile();
  reg.comment(`Removes the key Ghost Shell created: ${regPath(real)}.`);
  reg.out += `\r\n[-${regPath(real)}]\r\n`;
  return ok({ key: regPath(real), before: { exists: false }, after: { exists: true, subkeys: 0, values: 0 }, reg: reg.out,
    undo: undo("registry.delete_key", real, {}, { subkeys: 0, values: 0 }) });
}

type Exported = { path: string; values: { name: string; type: string; hex: string }[] };
function exportTree(n: Node, real: string[], rel: string, out: { keys: Exported[]; reg: RegFile; bytes: number; masked: number }): Outcome | null {
  if (out.keys.length >= MAX_EXPORT_KEYS) return failed("what this change would replace is too large to export for undo, so nothing was changed");
  if (n.denied) return failed("part of this key cannot be read, so it cannot be exported for undo; nothing was deleted");
  const keyName = real[real.length - 1] ?? "";
  out.reg.key(real);
  const kept: Exported["values"] = [];
  for (const v of sortValues(n.values)) {
    if (isSecret(keyName, v.name, v.ty)) {
      out.masked++;
      out.reg.comment(`${regQuote(v.name)} held a secret and was not exported.`);
      continue;
    }
    out.bytes += v.data.length;
    if (out.bytes > MAX_EXPORT_BYTES) return failed("what this change would replace is too large to export for undo, so nothing was changed");
    out.reg.value(v);
    kept.push(exportedValue(v));
  }
  out.keys.push({ path: rel, values: kept });
  for (const c of sortKeys(n)) {
    if (c.denied) return failed(`the subkey ${c.name} cannot be read, so the key cannot be exported for undo; nothing was deleted`);
    if (c.link) return refused(`the subkey ${c.name} is a link to another key; Ghost Shell does not delete trees with links in them`);
    const err = exportTree(c, [...real, c.name], rel ? `${rel}\\${c.name}` : c.name, out);
    if (err) return err;
  }
  return null;
}

function deleteKey(h: Host, p: Record<string, any>, expect: Record<string, any> | null): Outcome {
  const t = target(p);
  if (typeof t === "string") return failed(t);
  if (!t.parts.length) return refused("a root cannot be deleted");
  if (typeof expect?.subkeys !== "number" || typeof expect?.values !== "number") {
    return refused("deleting a key must say how many subkeys and values it expects (expect.subkeys, expect.values)");
  }
  if (blockedByName(t.root, t.parts)) return refused(SECRET_REFUSAL);
  const { parent, name } = openParent(registryOf(h), t);
  if (parent === "missing") return stale({ exists: false });
  if (parent === "denied") return failed("Windows refused to open the key: access denied");
  const n = child(parent.node, name);
  if (!n) return stale({ exists: false });
  if (n.denied) return failed("Windows refused to open the key: access denied");
  const real = [...parent.real, n.name];
  if (blockedReal(real)) return refused(SECRET_REFUSAL);
  if (real.length < 3) return refused("a hive's top key cannot be deleted");
  if (n.link) return refused("this key is a link to another key; Ghost Shell does not delete links");
  if (touchesAgent(real, true)) return refused("this key holds the agent's own service registration, which Ghost Shell does not change");
  if (n.children.size !== expect.subkeys || n.values.length !== expect.values || (expect.stamp != null && String(expect.stamp) !== String(n.stamp))) {
    return stale({ ...keyState(n), exists: true });
  }
  const out = { keys: [] as Exported[], reg: new RegFile(), bytes: 0, masked: 0 };
  out.reg.comment(`Puts back the key Ghost Shell deleted: ${regPath(real)}.`);
  const err = exportTree(n, real, "", out);
  if (err) return err;
  parent.node.children.delete(name.toLowerCase());
  parent.node.stamp = Date.now();
  const result: Record<string, unknown> = {
    key: regPath(real), before: { exists: true, subkeys: n.children.size, values: n.values.length, keys: out.keys.length }, after: { exists: false },
    reg: out.reg.out, undo: undo("registry.restore_key", real, { keys: out.keys }, { exists: false }),
  };
  if (out.masked) result.masked_not_exported = out.masked;
  return ok(result);
}

/** The parent of a key as opened for a change, and the key's name: links along the way are followed, the key itself is not. */
function openParent(top: Node, t: Target) {
  const full = redirect(t.root, t.view, t.parts);
  return { parent: walk(top, [...base(t.root, t.view), ...full.slice(0, -1)]), name: full[full.length - 1]! };
}

function restoreKey(h: Host, p: Record<string, any>, expect: Record<string, any> | null): Outcome {
  if (expect?.exists !== false) return refused("restoring a key must say that it expects none to exist (expect.exists: false)");
  const t = target(p);
  if (typeof t === "string") return failed(t);
  if (!t.parts.length) return refused("a root cannot be restored");
  const keys = (Array.isArray(p.keys) ? p.keys : []) as Exported[];
  if (!keys.length || keys.length > MAX_EXPORT_KEYS || keys[0]!.path !== "") return failed("keys must list the key itself first, then at most 2,000 keys below it");
  const tree: { rel: string[]; values: Val[] }[] = [];
  for (const k of keys) {
    const rel = cleanPath(String(k.path ?? ""));
    if (typeof rel === "string") return failed(rel);
    const keyName = rel.length ? rel[rel.length - 1]! : t.parts[t.parts.length - 1]!;
    const values: Val[] = [];
    for (const v of k.values ?? []) {
      const ty = parseType(String(v.type));
      if (ty === null) return failed(`unknown value type "${v.type}"`);
      if (isSecret(keyName, v.name, ty)) return refused("values that hold secrets are not written from Ghost Shell");
      const data = parseHex(String(v.hex ?? ""));
      if (typeof data === "string") return failed(data);
      values.push({ name: v.name, ty, data });
    }
    tree.push({ rel, values });
  }
  if (blockedByName(t.root, t.parts)) return refused(SECRET_REFUSAL);
  const { parent, name } = openParent(registryOf(h), t);
  if (parent === "missing") return failed("the key above it does not exist any more, so it cannot be put back");
  if (parent === "denied") return failed("Windows refused to open the key: access denied");
  const real = [...parent.real, name];
  if (real.length < 3) return refused("a hive's top key cannot be restored");
  if (touchesAgent(real, true)) return refused("this key holds the agent's own service registration, which Ghost Shell does not change");
  if (child(parent.node, name)) return stale({ exists: true });
  const now = Date.now();
  const root = node(name, now);
  parent.node.children.set(name.toLowerCase(), root);
  for (const k of tree) {
    const n = ensure(root, k.rel, now);
    n.values = k.values;
  }
  const reg = new RegFile();
  reg.comment(`Removes the key Ghost Shell put back: ${regPath(real)}.`);
  reg.out += `\r\n[-${regPath(real)}]\r\n`;
  return ok({
    key: regPath(real), before: { exists: false }, after: { exists: true, subkeys: root.children.size, values: root.values.length, keys: tree.length }, reg: reg.out,
    undo: undo("registry.delete_key", real, {}, { subkeys: root.children.size, values: root.values.length }),
  });
}

export const REGISTRY_CHANGES = ["registry.create_key", "registry.set_value", "registry.rename_value", "registry.delete_value", "registry.delete_key", "registry.restore_key"];

export function registryChange(d: DemoDevice, op: string, p: Record<string, any>, expect: Record<string, any> | null): Outcome {
  const h = hostFor(d);
  switch (op) {
    case "registry.set_value": return setValue(h, p, expect);
    case "registry.delete_value": return deleteValue(h, p, expect);
    case "registry.rename_value": return renameValue(h, p, expect);
    case "registry.create_key": return createKey(h, p, expect);
    case "registry.delete_key": return deleteKey(h, p, expect);
    case "registry.restore_key": return restoreKey(h, p, expect);
    default: return failed(`The agent does not know the operation ${op}.`);
  }
}

// ---------------------------------------------------------------- what the server says and refuses

/** The server refuses these before anything is recorded (see ghost_registry.go). */
export function registryRefusal(op: string, p: Record<string, any>, fromBrowser: boolean): string | null {
  if (op === "registry.restore_key" && fromBrowser) return "a deleted key is put back with Undo, from the change that deleted it";
  const leaf = (path: string) => String(path ?? "").split("\\").filter(Boolean).pop() ?? "";
  if (op === "registry.set_value") {
    const ty = parseType(String(p.type ?? ""));
    if (ty !== null && isSecret(leaf(p.path), String(p.name ?? ""), ty)) return "values named like a password or secret hold secrets in plain text; Ghost Shell does not write them";
  }
  return null;
}

const keyLabel = (p: Record<string, any>) => `${String(p.root ?? "").toUpperCase()}${p.path ? `\\${String(p.path).replace(/^\\+|\\+$/g, "")}` : ""}${p.view === "32" ? " (32-bit view)" : ""}`;
const valueLabel = (n: string) => (n ? `"${n}"` : "(Default)");
const clip = (s: string, n = 60) => `"${s.length > n ? `${s.slice(0, n)}…` : s}"`;
const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? "" : "s"}`;

function writeText(p: Record<string, any>): string {
  const ty = parseType(String(p.type ?? "")) ?? -1;
  if (typeof p.hex === "string") {
    const b = parseHex(p.hex);
    if (typeof b === "string") return "hex data";
    if ((ty === SZ || ty === EXPAND) && b.length % 2 === 0) return clip(textOf(b));
    if (ty === DWORD && b.length === 4) { const n = readU32(b); return `${n} (0x${n.toString(16)})`; }
    if (ty === QWORD && b.length === 8) { const n = readU64(b); return `${n} (0x${n.toString(16)})`; }
    if (ty === MULTI) return linesOf(b).slice(0, 2).map((l) => clip(l, 40)).join(", ") || "no lines";
    return plural(b.length, "byte");
  }
  if (Array.isArray(p.data)) return p.data.slice(0, 2).map((l: string) => clip(l, 40)).join(", ") + (p.data.length > 2 ? `, and ${p.data.length - 2} more` : "");
  if (ty === DWORD || ty === QWORD) {
    try { const n = BigInt(String(p.data)); return `${n} (0x${n.toString(16)})`; } catch { return String(p.data); }
  }
  return clip(String(p.data ?? ""));
}

/** The change's line in the record, as the server writes it. */
export function describeRegistry(op: string, p: Record<string, any>, expect: Record<string, any> | null): string {
  const key = keyLabel(p);
  const name = String(p.name ?? "");
  switch (op) {
    case "registry.set_value": return `${expect?.exists === false ? "Create" : "Set"} value ${valueLabel(name)} (${p.type}) in ${key} to ${writeText(p)}`;
    case "registry.delete_value": return `Delete value ${valueLabel(name)} in ${key}`;
    case "registry.rename_value": return `Rename value ${valueLabel(name)} to ${valueLabel(String(p.new_name ?? ""))} in ${key}`;
    case "registry.create_key": return `Create key ${keyLabel({ ...p, view: "64" })}\\${name}${p.view === "32" ? " (32-bit view)" : ""}`;
    case "registry.delete_key": return `Delete key ${key}${typeof expect?.subkeys === "number" ? ` with its ${plural(expect.subkeys, "subkey")} and ${plural(Number(expect.values), "value")}` : ""}`;
    case "registry.restore_key": return `Restore key ${key} (${plural(Array.isArray(p.keys) ? p.keys.length : 0, "key")})`;
    default: return op;
  }
}
