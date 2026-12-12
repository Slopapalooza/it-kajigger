// Ghost Shell in the demo: a pretend Windows computer behind each device, built the first time a workspace reads it
// and kept in memory until reload. The panels and the terminal share it, so stopping the Print Spooler in Services
// shows in Printers, in Processes, and in `Get-Service`. Everything is generated from the device fixture with a
// seeded random generator, so a device looks the same after every reload.

import { type DemoDevice } from "./base";

// ---------------------------------------------------------------- shapes (as the agent reports them)

export type Service = {
  name: string; display_name: string; status: string; start_type: "auto" | "manual" | "disabled"; account: string | null; pid: number | null;
  description: string | null;
};
export type Proc = {
  pid: number; parent_pid: number | null; name: string; user: string | null; cpu_percent: number; mem_bytes: number; started_at: string | null;
  command_line: string;
};
export type Printer = {
  name: string; status: string[]; jobs: number; driver: string; port: string; shared: boolean; share_name: string | null; location: string | null;
  comment: string | null; default_for: string[];
};
/** A printer the signed-in user connected for themselves (\\server\printer), as the agent lists it with the computer's. */
export type UserPrinter = Omit<Printer, "status" | "jobs" | "driver" | "port"> & {
  status: string[] | null; jobs: number | null; driver: string | null; port: string | null;
  server: string | null; user: string; user_sid: string; source: "tray" | "registry";
};
/** How a signed-in user's own printers were read: by their tray helper, or from their profile when it did not answer. */
export type UserSource = { user: string; sid: string; source: "tray" | "registry"; reason: string | null; error: string | null };
export type Job = {
  id: number; document: string; owner: string; pages: number; pages_printed: number; size: number; submitted: string | null; status: string[];
  status_text: string | null; position: number;
};
export type EventRow = {
  record_id: number; channel: string; time: string | null; level: number; level_name: string; provider: string; event_id: number; task: string;
  keywords: string; computer: string; user: string | null; message: string;
};
export type Channel = { name: string; kind: "admin" | "operational"; enabled: boolean; classic: boolean };

/** What a change answered: the shape of a call result's status, error, and result. */
export type Outcome = { status: "ok" | "stale" | "refused" | "failed"; error: string | null; result: unknown };

// ---------------------------------------------------------------- the model

type Svc = Service & { exe: string; args: string; user: string; cpu: number; mem: number; critical?: boolean };
type P = Proc & { base_cpu: number; service?: string; critical?: boolean };
type J = Job & { started?: number };
type Pr = Omit<Printer, "status" | "jobs">;
/** The signed-in user's own printer connections, which live in their profile rather than the computer's. */
type Own = {
  /** DOMAIN\user and their SID. */
  user: string; sid: string;
  printers: { name: string; server: string; driver: string; port: string; location: string | null }[];
  default: string | null;
  /** Whether their tray helper runs; when it does not, the agent reads their connections from the registry. */
  tray: boolean;
};

export type Host = {
  d: DemoDevice;
  code: string;
  /** The signed-in user's short name ("tross"), or null on a server nobody is signed in to. */
  user: string | null;
  lan: string;
  gateway: string;
  dc: string;
  fqdn: string;
  services: Svc[];
  procs: P[];
  printers: Pr[];
  /** The signed-in user's own printers, or null when nobody is signed in. */
  own: Own | null;
  jobs: Map<string, J[]>;
  events: Map<string, EventRow[]>;
  /** Spool files still on disk for each job id (C:\Windows\System32\spool\PRINTERS). */
  spoolFiles: Set<number>;
  rand: () => number;
};

const hosts = new Map<number, Host>();

/** A small seeded generator (mulberry32), so each device's pretend computer is the same on every load. */
export function seeded(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const MB = 1024 ** 2;
const GB = 1024 ** 3;
const SYSTEM = "NT AUTHORITY\\SYSTEM";
const LOCAL = "NT AUTHORITY\\LOCAL SERVICE";
const NETWORK = "NT AUTHORITY\\NETWORK SERVICE";
const svchost = (group: string, name: string) => `C:\\WINDOWS\\system32\\svchost.exe -k ${group} -p -s ${name}`;

/** The client's line-of-business program, so each client's machines run something of their own. */
const lob: Record<string, { svc: string; display: string; exe: string; desc: string; app: string; appTitle: string }> = {
  SRA: { svc: "TaxWorkflow", display: "Tax Workflow Server", exe: "TaxWorkflowServer.exe", desc: "Hosts the tax workflow database and the client document index.", app: "TaxWorkflow.exe", appTitle: "Tax Workflow" },
  HVD: { svc: "ImagingSync", display: "Imaging Sync", exe: "ImagingSync.exe", desc: "Moves new X-ray studies from the operatory sensors to the imaging archive.", app: "ImagingViewer.exe", appTitle: "Imaging Viewer" },
  BWL: { svc: "DispatchBoard", display: "Dispatch Board Server", exe: "DispatchBoardServer.exe", desc: "Serves the live dispatch board to the warehouse and the drivers' tablets.", app: "DispatchBoard.exe", appTitle: "Dispatch Board" },
};
export const lobOf = (code: string) => lob[code]!;

/** Printers on the client's network: name, location, the last octet of its address, and its driver. */
const clientPrinters: Record<string, [string, string, number, string][]> = {
  SRA: [["Reception Copier", "Reception, 12th floor", 250, "Microsoft IPP Class Driver"], ["Tax Room Laser", "Tax room, 12th floor", 251, "Microsoft IPP Class Driver"]],
  HVD: [["Front Desk Laser", "Front desk", 250, "Microsoft IPP Class Driver"], ["Operatory Label Printer", "Operatory hallway", 251, "Microsoft IPP Class Driver"]],
  BWL: [["Dispatch Laser", "Dispatch office", 250, "Microsoft IPP Class Driver"], ["Bay 2 Label Printer", "Warehouse bay 2", 251, "Generic / Text Only"]],
};

/** Each client's domain SID, for the signed-in users' SIDs. */
const domainSid: Record<string, string> = {
  SRA: "S-1-5-21-1913746002-2876403771-3364120543", HVD: "S-1-5-21-2240911637-1048736250-2718439906", BWL: "S-1-5-21-3091827364-1573920486-904216773",
};
export const sidOf = (code: string, user: string) =>
  `${domainSid[code] ?? "S-1-5-21-1004336348-1177238915-682003330"}-${1100 + ([...user].reduce((a, c) => a * 31 + c.charCodeAt(0), 7) % 900)}`;

/** A laptop whose user closed the tray helper: the agent lists their printers from the registry, without status or queues. */
const noTray = new Set(["SRA-LT-201"]);

export function hostFor(d: DemoDevice): Host {
  let h = hosts.get(d.id);
  if (!h) {
    h = build(d);
    hosts.set(d.id, h);
  }
  return h;
}

function build(d: DemoDevice): Host {
  const code = d.hostname.split("-")[0]!;
  const rand = seeded(d.id * 7919 + 17);
  const lan = d.local_ips[0]!;
  const net = lan.split(".").slice(0, 3).join(".");
  const base = lan.split(".").slice(0, 2).join(".");
  const user = d.role === "server" ? null : (d.last_user?.split("\\")[1] ?? null);
  const h: Host = {
    d, code, user, lan, gateway: `${net}.1`, dc: `${base}.20.10`, fqdn: `${d.hostname}.${d.domain}`,
    services: [], procs: [], printers: [], own: null, jobs: new Map(), events: new Map(), spoolFiles: new Set(), rand,
  };
  buildServices(h);
  buildProcesses(h);
  buildPrinters(h);
  return h;
}

// ---------------------------------------------------------------- services and processes

const role = (d: DemoDevice) => d.hostname.split("-").slice(1).join("-");
const isLaptop = (d: DemoDevice) => role(d).startsWith("LT");

function buildServices(h: Host) {
  const d = h.d;
  const server = d.role === "server";
  const r = role(d);
  const L = lobOf(h.code);
  type Def = [name: string, display: string, start: Svc["start_type"], account: string, desc: string, exe?: string, running?: boolean, critical?: boolean];
  const defs: Def[] = [
    ["AudioSrv", "Windows Audio", server ? "manual" : "auto", LOCAL, "Manages audio for Windows-based programs.", undefined, !server],
    ["BFE", "Base Filtering Engine", "auto", LOCAL, "Manages firewall and Internet Protocol security (IPsec) policies."],
    ["BITS", "Background Intelligent Transfer Service", "manual", SYSTEM, "Transfers files in the background using idle network bandwidth.", undefined, true],
    ["CryptSvc", "Cryptographic Services", "auto", NETWORK, "Provides the catalog database, protected root, and automatic root certificate update services."],
    ["Dhcp", "DHCP Client", "auto", LOCAL, "Registers and updates IP addresses and DNS records for this computer."],
    ["Dnscache", "DNS Client", "auto", NETWORK, "Caches Domain Name System (DNS) names and registers the full computer name for this computer."],
    ["EventLog", "Windows Event Log", "auto", LOCAL, "Manages events and event logs.", undefined, true, true],
    ["gpsvc", "Group Policy Client", "auto", SYSTEM, "Applies settings configured by administrators for the computer and users through Group Policy."],
    ["LanmanServer", "Server", "auto", SYSTEM, "Supports file, print, and named-pipe sharing over the network for this computer."],
    ["LanmanWorkstation", "Workstation", "auto", NETWORK, "Creates and maintains client network connections to remote servers using the SMB protocol."],
    ["mpssvc", "Windows Defender Firewall", "auto", LOCAL, "Helps protect your computer by preventing unauthorized users from gaining access through the network."],
    ["Netlogon", "Netlogon", "auto", SYSTEM, "Maintains a secure channel between this computer and the domain controller."],
    ["RpcSs", "Remote Procedure Call (RPC)", "auto", NETWORK, "The RPCSS service is the Service Control Manager for COM and DCOM servers.", undefined, true, true],
    ["Schedule", "Task Scheduler", "auto", SYSTEM, "Enables a user to configure and schedule automated tasks on this computer."],
    ["Spooler", "Print Spooler", "auto", SYSTEM, "Spools print jobs and handles interaction with printers.", "C:\\WINDOWS\\System32\\spoolsv.exe"],
    ["SysMain", "SysMain", server ? "manual" : "auto", SYSTEM, "Maintains and improves system performance over time.", undefined, !server],
    ["TermService", "Remote Desktop Services", "manual", NETWORK, "Allows users to connect interactively to a remote computer.", undefined, server],
    ["TrustedInstaller", "Windows Modules Installer", "manual", SYSTEM, "Enables installation, modification, and removal of Windows updates and optional components.", "C:\\WINDOWS\\servicing\\TrustedInstaller.exe", false],
    ["UsoSvc", "Update Orchestrator Service", "auto", SYSTEM, "Manages Windows Updates."],
    ["VSS", "Volume Shadow Copy", "manual", SYSTEM, "Manages and implements Volume Shadow Copies used for backup and other purposes.", "C:\\WINDOWS\\system32\\vssvc.exe", false],
    ["W32Time", "Windows Time", server ? "auto" : "manual", LOCAL, "Maintains date and time synchronization on all clients and servers in the network.", undefined, true],
    ["WinDefend", "Microsoft Defender Antivirus Service", "auto", SYSTEM, "Helps protect users from malware and other potentially unwanted software.", "\"C:\\ProgramData\\Microsoft\\Windows Defender\\platform\\4.18.25110.5-0\\MsMpEng.exe\""],
    ["Winmgmt", "Windows Management Instrumentation", "auto", SYSTEM, "Provides a common interface and object model to access management information about the operating system."],
    ["WinRM", "Windows Remote Management (WS-Management)", server ? "auto" : "manual", NETWORK, "Implements the WS-Management protocol for remote management.", undefined, server],
    ["wuauserv", "Windows Update", "manual", SYSTEM, "Enables the detection, download, and installation of updates for Windows and other programs.", undefined, true],
    ["RemoteRegistry", "Remote Registry", "disabled", LOCAL, "Enables remote users to modify registry settings on this computer.", undefined, false],
    ["ITKJEndpointAgent", "ITKJ Endpoint Agent", "auto", SYSTEM, "Monitors and manages this computer for Brightline IT.", "\"C:\\Program Files\\ITKJ\\Endpoint Agent\\itkj-agent.exe\" service", true, true],
    ["ITKJ-Remote", "ITKJ-Remote Service", "auto", SYSTEM, "Remote support for this computer, started only when a technician connects.", "\"C:\\Program Files\\ITKJ-Remote\\ITKJ-Remote.exe\" --service"],
  ];
  if (!server) {
    defs.push(
      ["Themes", "Themes", "auto", SYSTEM, "Provides user experience theme management."],
      ["WSearch", "Windows Search", "auto", SYSTEM, "Provides content indexing, property caching, and search results for files, e-mail, and other content.", "C:\\WINDOWS\\system32\\SearchIndexer.exe /Embedding"],
      ["Fax", "Fax", "manual", NETWORK, "Enables you to send and receive faxes.", "C:\\WINDOWS\\system32\\fxssvc.exe", false],
      ["TabletInputService", "Touch Keyboard and Handwriting Panel Service", "manual", SYSTEM, "Enables Touch Keyboard and Handwriting Panel pen and ink functionality.", undefined, true],
    );
    if (isLaptop(d)) defs.push(["WlanSvc", "WLAN AutoConfig", "auto", SYSTEM, "Provides the logic required to configure, discover, connect to, and disconnect from a wireless local area network."]);
  }
  if (r === "DC01") {
    defs.push(
      ["NTDS", "Active Directory Domain Services", "auto", SYSTEM, "AD DS Domain Controller service.", "C:\\WINDOWS\\System32\\lsass.exe", true, true],
      ["DNS", "DNS Server", "auto", SYSTEM, "Enables DNS clients to resolve DNS names by answering DNS queries and dynamic DNS update requests.", "C:\\WINDOWS\\system32\\dns.exe"],
      ["DHCPServer", "DHCP Server", "auto", NETWORK, "Performs TCP/IP configuration for DHCP clients.", undefined, true],
      ["DFSR", "DFS Replication", "auto", SYSTEM, "Synchronizes folders on multiple servers across local or wide area network connections.", "C:\\WINDOWS\\system32\\DFSRs.exe"],
      ["Kdc", "Kerberos Key Distribution Center", "auto", SYSTEM, "On domain controllers, enables users to log on to the network using the Kerberos authentication protocol.", "C:\\WINDOWS\\System32\\lsass.exe", true, true],
      ["ADWS", "Active Directory Web Services", "auto", SYSTEM, "Provides a Web Service interface to instances of the directory service.", "C:\\WINDOWS\\ADWS\\Microsoft.ActiveDirectory.WebServices.exe"],
    );
  }
  if (r === "FS01") {
    defs.push(
      ["Dfs", "DFS Namespace", "auto", SYSTEM, "Enables you to group shared folders located on different servers into one or more logically structured namespaces.", "C:\\WINDOWS\\system32\\dfssvc.exe"],
      ["DFSR", "DFS Replication", "auto", SYSTEM, "Synchronizes folders on multiple servers across local or wide area network connections.", "C:\\WINDOWS\\system32\\DFSRs.exe"],
    );
  }
  if (r === "APP01") defs.push([L.svc, L.display, "auto", `${h.code}\\svc-${L.svc.toLowerCase()}`, L.desc, `"C:\\Program Files\\${L.appTitle}\\${L.exe}" -service`]);

  const boot = Date.parse(d.last_boot_at);
  for (const [name, display, start, account, desc, exe, running = start === "auto", critical] of defs) {
    const path = exe ?? svchost(account === LOCAL ? "LocalService" : account === NETWORK ? "NetworkService" : "netsvcs", name);
    const exeName = /([^\\"]+\.exe)/i.exec(path)?.[1] ?? "svchost.exe";
    const s: Svc = {
      name, display_name: display, status: running ? "running" : "stopped", start_type: start, account: account.startsWith("NT AUTHORITY\\SYSTEM") ? "LocalSystem" : account,
      pid: null, description: desc, exe: exeName, args: path, user: account, cpu: 0.1, mem: 12 * MB, critical,
    };
    if (name === "WinDefend") Object.assign(s, { cpu: 0.6, mem: 240 * MB });
    if (name === "ITKJEndpointAgent") Object.assign(s, { cpu: 0.3, mem: 38 * MB });
    if (name === "NTDS" || name === "Kdc") s.exe = "lsass.exe";
    if (name === L.svc) Object.assign(s, { cpu: h.d.trait === "busy" ? 71 : 2.5, mem: h.d.trait === "busy" ? 9.2 * GB : 1.4 * GB });
    h.services.push(s);
    if (running && s.exe !== "lsass.exe") startProcessFor(h, s, boot + (8 + h.rand() * 40) * 1000);
  }
}

function newPid(h: Host): number {
  for (;;) {
    const pid = 4 * Math.floor(100 + h.rand() * 4900);
    if (!h.procs.some((p) => p.pid === pid)) return pid;
  }
}

function startProcessFor(h: Host, s: Svc, at: number) {
  const pid = newPid(h);
  const servicesPid = h.procs.find((p) => p.name === "services.exe")?.pid ?? 772;
  h.procs.push({
    pid, parent_pid: servicesPid, name: s.exe, user: s.user, cpu_percent: s.cpu, base_cpu: s.cpu, mem_bytes: Math.round(s.mem * (0.8 + h.rand() * 0.4)),
    started_at: new Date(at).toISOString(), command_line: s.args, service: s.name, critical: s.critical,
  });
  s.pid = pid;
  return pid;
}

function buildProcesses(h: Host) {
  const d = h.d;
  const boot = Date.parse(d.last_boot_at);
  const at = (sec: number) => new Date(boot + sec * 1000).toISOString();
  const services = h.services;
  // The kernel and session processes come first; the service processes were added by buildServices and get
  // services.exe as their parent below.
  const core: P[] = [
    { pid: 4, parent_pid: null, name: "System", user: SYSTEM, cpu_percent: 0.4, base_cpu: 0.4, mem_bytes: 3 * MB, started_at: at(0), command_line: "", critical: true },
    { pid: 140, parent_pid: 4, name: "Registry", user: SYSTEM, cpu_percent: 0, base_cpu: 0, mem_bytes: 62 * MB, started_at: at(0), command_line: "", critical: true },
    { pid: 488, parent_pid: 4, name: "smss.exe", user: SYSTEM, cpu_percent: 0, base_cpu: 0, mem_bytes: 1 * MB, started_at: at(1), command_line: "\\SystemRoot\\System32\\smss.exe", critical: true },
    { pid: 612, parent_pid: 596, name: "csrss.exe", user: SYSTEM, cpu_percent: 0.1, base_cpu: 0.1, mem_bytes: 5 * MB, started_at: at(3), command_line: "%SystemRoot%\\system32\\csrss.exe ObjectDirectory=\\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows ServerDll=basesrv,1 ServerDll=winsrv:UserServerDllInitialization,3 ServerDll=sxssrv,4 ProfileControl=Off MaxRequestThreads=16", critical: true },
    { pid: 700, parent_pid: 596, name: "wininit.exe", user: SYSTEM, cpu_percent: 0, base_cpu: 0, mem_bytes: 6 * MB, started_at: at(3), command_line: "wininit.exe", critical: true },
    { pid: 772, parent_pid: 700, name: "services.exe", user: SYSTEM, cpu_percent: 0.1, base_cpu: 0.1, mem_bytes: 9 * MB, started_at: at(4), command_line: "C:\\WINDOWS\\system32\\services.exe", critical: true },
    { pid: 788, parent_pid: 700, name: "lsass.exe", user: SYSTEM, cpu_percent: d.role === "server" && role(d) === "DC01" ? 1.8 : 0.1, base_cpu: role(d) === "DC01" ? 1.8 : 0.1, mem_bytes: (role(d) === "DC01" ? 180 : 22) * MB, started_at: at(4), command_line: "C:\\WINDOWS\\system32\\lsass.exe", critical: true },
    { pid: 684, parent_pid: 672, name: "csrss.exe", user: SYSTEM, cpu_percent: 0.2, base_cpu: 0.2, mem_bytes: 7 * MB, started_at: at(5), command_line: "%SystemRoot%\\system32\\csrss.exe ObjectDirectory=\\Windows SharedSection=1024,20480,768 Windows=On SubSystemType=Windows", critical: true },
    { pid: 760, parent_pid: 672, name: "winlogon.exe", user: SYSTEM, cpu_percent: 0, base_cpu: 0, mem_bytes: 11 * MB, started_at: at(5), command_line: "winlogon.exe", critical: true },
    { pid: 1012, parent_pid: 760, name: "dwm.exe", user: "Window Manager\\DWM-1", cpu_percent: 0.8, base_cpu: 0.8, mem_bytes: 96 * MB, started_at: at(6), command_line: "\"dwm.exe\"" },
  ];
  for (const s of services) if (s.exe === "lsass.exe" && s.status === "running") s.pid = 788;
  h.procs.unshift(...core);
  const uh = (sec: number) => new Date(Date.now() - sec * 1000).toISOString();
  if (h.user) {
    const who = `${h.code}\\${h.user}`;
    const logon = Math.max(boot + 120_000, Date.now() - (2.5 + h.rand() * 4) * 3600_000);
    const since = (Date.now() - logon) / 1000;
    const L = lobOf(h.code);
    const userProcs: [string, number, number, string][] = [
      ["explorer.exe", 0.6, 160, "C:\\WINDOWS\\Explorer.EXE"],
      ["sihost.exe", 0.1, 28, "sihost.exe"],
      ["taskhostw.exe", 0, 14, "taskhostw.exe {222A245B-E637-4AE9-A93F-A59CA119A75E}"],
      ["ctfmon.exe", 0, 18, "\"ctfmon.exe\""],
      ["RuntimeBroker.exe", 0.1, 24, "C:\\Windows\\System32\\RuntimeBroker.exe -Embedding"],
      ["itkj-tray.exe", 0, 21, "\"C:\\Program Files\\ITKJ\\Endpoint Agent\\itkj-tray.exe\""],
      ["msedge.exe", 1.4, 310, "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --no-startup-window"],
      ["msedge.exe", 0.6, 180, "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --type=renderer --lang=en-US"],
      ["msedge.exe", 0.2, 96, "\"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe\" --type=gpu-process"],
      ["OUTLOOK.EXE", 0.9, 420, "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE\""],
      [L.app, 1.1, 260, `"C:\\Program Files\\${L.appTitle}\\${L.app}"`],
    ];
    if (h.code === "SRA") userProcs.push(["EXCEL.EXE", 0.4, 210, "\"C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE\" \"C:\\Users\\" + h.user + "\\Documents\\Q4 estimates.xlsx\""]);
    let explorer = 0;
    for (const [name, cpu, mem, cmd] of userProcs.filter(([n]) => n !== "itkj-tray.exe" || !noTray.has(h.d.hostname))) {
      const pid = newPid(h);
      if (name === "explorer.exe") explorer = pid;
      h.procs.push({
        pid, parent_pid: name === "explorer.exe" ? 760 : name.startsWith("msedge") || name === "OUTLOOK.EXE" || name === L.app || name === "EXCEL.EXE" || name === "itkj-tray.exe" ? explorer || 760 : 760,
        name, user: who, cpu_percent: cpu, base_cpu: cpu, mem_bytes: Math.round(mem * MB * (0.85 + h.rand() * 0.3)), started_at: uh(since - h.rand() * Math.min(since, 3600)), command_line: cmd,
      });
    }
  }
}

/** Processes as the panel reads them: CPU moves a little between reads, the way it does on a real machine. */
export function readProcesses(h: Host): Proc[] {
  return h.procs.map((p) => {
    const jitter = p.base_cpu > 20 ? (h.rand() - 0.5) * 14 : p.base_cpu * (h.rand() - 0.4) * 0.9;
    const { base_cpu: _b, service: _s, critical: _c, ...rest } = p;
    return { ...rest, cpu_percent: Math.max(0, Math.round((p.base_cpu + jitter) * 10) / 10) };
  });
}

export function readServices(h: Host): Service[] {
  return h.services.map(({ exe: _e, args: _a, user: _u, cpu: _c, mem: _m, critical: _k, ...s }) => s).sort((a, b) => a.display_name.localeCompare(b.display_name));
}

export function findService(h: Host, name: string) {
  const n = name.toLowerCase();
  return h.services.find((s) => s.name.toLowerCase() === n || s.display_name.toLowerCase() === n);
}

function stopProcess(h: Host, pid: number | null) {
  if (pid == null || pid === 788) return;
  h.procs = h.procs.filter((p) => p.pid !== pid);
}

/** Start, stop, or restart a service. The terminal and the Services panel both come through here. */
export function controlService(h: Host, s: Svc, action: "start" | "stop" | "restart"): Outcome {
  if (action === "stop" || action === "restart") {
    if (s.name === "ITKJEndpointAgent") return { status: "refused", error: "The agent's own service is not stopped from Ghost Shell: the workspace runs through it.", result: null };
    if (s.critical) return { status: "failed", error: "The requested control is not valid for this service. (1052)", result: null };
  }
  if (action === "start" && s.start_type === "disabled") {
    return { status: "failed", error: "The service cannot be started, either because it is disabled or because it has no enabled devices associated with it. (1058)", result: null };
  }
  if (action === "stop" || action === "restart") {
    if (s.status === "running") stopProcess(h, s.pid);
    s.status = "stopped";
    s.pid = null;
  }
  if (action === "start" || action === "restart") {
    s.status = "running";
    startProcessFor(h, s, Date.now());
    if (s.name === "Spooler") spoolerStarted(h);
  }
  return { status: "ok", error: null, result: { status: s.status, start_type: s.start_type, pid: s.pid } };
}

export function setStartup(s: Svc, startup: Svc["start_type"]): Outcome {
  s.start_type = startup;
  return { status: "ok", error: null, result: { status: s.status, start_type: s.start_type, pid: s.pid } };
}

const CRITICAL_PROCS = new Set(["system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "itkj-agent.exe"]);

export function killProcess(h: Host, pid: number): Outcome {
  const p = h.procs.find((x) => x.pid === pid);
  if (!p) return { status: "stale", error: `Process ${pid} has already ended.`, result: { actual: {} } };
  if (p.critical || CRITICAL_PROCS.has(p.name.toLowerCase())) {
    return { status: "refused", error: `${p.name} is ${p.name === "itkj-agent.exe" ? "the agent itself" : "one of Windows' critical processes"}, so it is not ended.`, result: null };
  }
  stopProcess(h, pid);
  // A service whose process ends stops with it.
  for (const s of h.services) if (s.pid === pid) Object.assign(s, { status: "stopped", pid: null });
  // Windows starts the shell again on its own.
  if (p.name.toLowerCase() === "explorer.exe") {
    h.procs.push({ ...p, pid: newPid(h), started_at: new Date().toISOString() });
  }
  return { status: "ok", error: null, result: { pid } };
}

// ---------------------------------------------------------------- printers

function buildPrinters(h: Host) {
  const d = h.d;
  const r = role(d);
  const net = h.lan.split(".").slice(0, 2).join(".");
  const pdf: Pr = { name: "Microsoft Print to PDF", driver: "Microsoft Print To PDF", port: "PORTPROMPT:", shared: false, share_name: null, location: null, comment: null, default_for: [] };
  h.printers.push(pdf);
  if (d.role === "workstation" || r === "FS01") {
    (clientPrinters[h.code] ?? []).forEach(([name, location, octet, driver], i) => {
      const ip = `${net}.40.${octet}`;
      // A workstation has the first printer installed for the computer. Its user connected to the others through the
      // file server themselves, so those are in their profile, and one of them is their default.
      if (d.role === "workstation" && i > 0) {
        if (!h.user) return;
        const server = `\\\\${h.code}-FS01`;
        const conn = { name: `${server}\\${name.replace(/\s+/g, "")}`, server, driver, port: ip, location };
        h.own ??= { user: `${h.code}\\${h.user}`, sid: sidOf(h.code, h.user), printers: [], default: conn.name, tray: !noTray.has(d.hostname) };
        h.own.printers.push(conn);
        return;
      }
      h.printers.push({
        name, driver, port: r === "FS01" ? ip : `IPP_${ip}`, shared: r === "FS01", share_name: r === "FS01" ? name.replace(/\s+/g, "") : null, location,
        comment: r === "FS01" ? "Shared from the file server" : null, default_for: [],
      });
    });
  }
  for (const p of h.printers) h.jobs.set(p.name, []);
  for (const p of h.own?.printers ?? []) h.jobs.set(p.name, []);

  // The front desk PC at Summit Ridge has a job stuck in the reception copier's queue, with two more waiting
  // behind it: the classic call that Ghost Shell fixes without interrupting anyone.
  if (d.hostname === "SRA-WS-102") {
    const owner = `${h.code}\\${h.user}`;
    const ago = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
    h.jobs.set("Reception Copier", [
      { id: 37, document: "Engagement letter - Hayes Family Trust.pdf", owner, pages: 6, pages_printed: 0, size: 1_884_160, submitted: ago(23), status: ["error", "printing"], status_text: "Error - Printing", position: 1 },
      { id: 38, document: "Q4 estimated tax worksheet.xlsx", owner, pages: 2, pages_printed: 0, size: 412_672, submitted: ago(17), status: [], status_text: "Waiting", position: 2 },
      { id: 39, document: "Invoice 2026-118 - Bennett.pdf", owner: `${h.code}\\lbennett`, pages: 1, pages_printed: 0, size: 188_416, submitted: ago(9), status: [], status_text: "Waiting", position: 3 },
    ]);
    for (const id of [37, 38, 39]) h.spoolFiles.add(id);
    // The tax room laser is shared from the file server, and the queue there is the server's: tross sees a
    // colleague's job as well, and may only change their own.
    h.jobs.set("\\\\SRA-FS01\\TaxRoomLaser", [
      { id: 214, document: "Client organizer - Alvarez Family.pdf", owner: `${h.code}\\lbennett`, pages: 14, pages_printed: 0, size: 2_310_144, submitted: ago(41), status: ["paused"], status_text: "Paused", position: 1 },
      { id: 216, document: "Extension request - Okafor.pdf", owner, pages: 4, pages_printed: 0, size: 601_088, submitted: ago(6), status: ["paused"], status_text: "Paused", position: 2 },
    ]);
  }
  if (d.hostname === "HVD-WS-103" || d.hostname === "BWL-WS-101") {
    const name = h.code === "HVD" ? "Front Desk Laser" : "Dispatch Laser";
    const ago = (m: number) => new Date(Date.now() - m * 60_000).toISOString();
    h.jobs.set(name, [
      { id: 12, document: h.code === "HVD" ? "Treatment plan - patient 4471.pdf" : "Bill of lading BWL-88213.pdf", owner: `${h.code}\\${h.user}`, pages: 3, pages_printed: 0, size: 356_352, submitted: ago(1), status: ["paused"], status_text: "Paused", position: 1 },
    ]);
    h.spoolFiles.add(12);
  }
}

export const spoolerOf = (h: Host) => h.services.find((s) => s.name === "Spooler")!;

/** Moves the queues along: a printing job finishes a page every second or so, then the next waiting job starts. */
function tick(h: Host, printer: string) {
  const list = h.jobs.get(printer) ?? [];
  if (spoolerOf(h).status !== "running") return list;
  const now = Date.now();
  for (const j of list) {
    if (j.started != null && j.status.includes("printing") && !j.status.includes("error")) {
      j.pages_printed = Math.min(j.pages, 1 + Math.floor((now - j.started) / 1200));
      if (now - j.started > j.pages * 1200 + 1500) j.status = ["done"];
    }
  }
  const left = list.filter((j) => !j.status.includes("done"));
  for (const j of list) if (j.status.includes("done")) h.spoolFiles.delete(j.id);
  if (!left.some((j) => j.status.includes("printing"))) {
    const next = left.find((j) => !j.status.includes("paused"));
    if (next) Object.assign(next, { status: ["printing"], status_text: "Printing", started: now, pages_printed: 0 });
  }
  left.forEach((j, i) => (j.position = i + 1));
  h.jobs.set(printer, left);
  return left;
}

function spoolerStarted(h: Host) {
  // A restarted spooler retries the job that was stuck, from its first page.
  for (const [printer, list] of h.jobs) {
    // A user's connection queues on its print server, which this computer's spooler does not hold.
    if (printer.startsWith("\\\\")) continue;
    for (const j of list) {
      if (j.status.includes("error")) Object.assign(j, { status: [], status_text: "Waiting", pages_printed: 0, started: undefined });
      else if (j.status.includes("printing")) Object.assign(j, { status: [], status_text: "Waiting", pages_printed: 0, started: undefined });
    }
    // Jobs whose spool files were deleted while the spooler was stopped are gone.
    h.jobs.set(printer, list.filter((j) => h.spoolFiles.has(j.id)));
  }
}

export function readPrinters(h: Host): { printers: Printer[]; spooler: { status: string; pid: number | null; start_type: string } } {
  const sp = spoolerOf(h);
  const printers = h.printers.map((p) => {
    const list = sp.status === "running" ? tick(h, p.name) : (h.jobs.get(p.name) ?? []);
    const status = sp.status !== "running" ? ["offline"] : list.some((j) => j.status.includes("error")) ? ["error"] : list.some((j) => j.status.includes("printing")) ? ["printing"] : ["ready"];
    return { ...p, status, jobs: list.length };
  });
  return { printers, spooler: { status: sp.status, pid: sp.pid, start_type: sp.start_type } };
}

/** The Printers panel: the computer's printers, then the signed-in user's own, read by their tray helper or, when it
 *  does not answer, from their profile in the registry. `Get-Printer` in the shell runs as SYSTEM and lists only the
 *  computer's (readPrinters). */
export function readPanelPrinters(h: Host): { printers: (Printer | UserPrinter)[]; spooler: ReturnType<typeof readPrinters>["spooler"]; users: UserSource[] } {
  const { printers, spooler } = readPrinters(h);
  const own = h.own;
  if (!own) return { printers, spooler, users: [] };
  // The tray reads its connections through this computer's spooler, so with the spooler stopped it fails too.
  const running = spooler.status === "running";
  const how: UserSource = !own.tray
    ? { user: own.user, sid: own.sid, source: "registry", reason: "no_tray", error: null }
    : running
      ? { user: own.user, sid: own.sid, source: "tray", reason: null, error: null }
      : { user: own.user, sid: own.sid, source: "registry", reason: "tray_failed", error: "The RPC server is unavailable. (os error 1722)" };
  const mine: UserPrinter[] = own.printers.map((p) => {
    const base = { name: p.name, shared: false, share_name: null, comment: null, default_for: own.default === p.name ? [own.user] : [], server: p.server, user: own.user, user_sid: own.sid };
    if (how.source === "registry") return { ...base, status: null, jobs: null, driver: null, port: null, location: null, source: "registry" };
    const list = tick(h, p.name);
    const status = list.some((j) => j.status.includes("printing")) ? ["printing"] : ["ready"];
    return { ...base, status, jobs: list.length, driver: p.driver, port: p.port, location: p.location, source: "tray" };
  });
  return { printers: [...printers, ...mine], spooler, users: [how] };
}

/** Why a user's printer cannot be reached through their tray, as the agent says it; null when it can. */
function trayUnreachable(h: Host, sid: string, printer: string): string | null {
  const own = h.own;
  if (!own || own.sid !== sid || !own.tray) {
    return "this printer belongs to a user, and the tray helper that reads their printers is not running in their session (they may have signed out, or it was closed)";
  }
  if (spoolerOf(h).status !== "running") return "The RPC server is unavailable. (os error 1722)";
  if (!own.printers.some((p) => p.name.toLowerCase() === printer.toLowerCase())) return `${printer} is not one of this user's printer connections`;
  return null;
}

/** A user's queue, read by their tray helper with their sign-in to the print server. */
export function readUserJobs(h: Host, printer: string, sid: string): Outcome {
  const why = trayUnreachable(h, sid, printer);
  if (why) return { status: "failed", error: why, result: null };
  return { status: "ok", error: null, result: { jobs: tick(h, printer).map(({ started: _s, ...j }) => j) } };
}

/** A job change on a user's printer, made by their tray helper: the print server lets them change only their own jobs. */
export function userJobControl(h: Host, printer: string, sid: string, id: number, action: string): Outcome {
  const why = trayUnreachable(h, sid, printer);
  if (why) return { status: "failed", error: why, result: null };
  const j = tick(h, printer).find((x) => x.id === id);
  if (j && j.owner.toLowerCase() !== h.own!.user.toLowerCase()) {
    return { status: "failed", error: `Access is denied. (os error 5). The user may only ${action} their own jobs on this printer unless the print server lets them manage its documents`, result: null };
  }
  return jobControl(h, printer, id, action);
}

export function readJobs(h: Host, printer: string): Outcome {
  if (!h.printers.some((p) => p.name === printer)) return { status: "failed", error: `There is no printer named "${printer}" on this computer.`, result: null };
  if (spoolerOf(h).status !== "running") return { status: "failed", error: "The print spooler is not running, so the queue cannot be read. Start it with Restart spooler or from Services.", result: null };
  return { status: "ok", error: null, result: { jobs: tick(h, printer).map(({ started: _s, ...j }) => j) } };
}

export function jobControl(h: Host, printer: string, id: number, action: string): Outcome {
  if (spoolerOf(h).status !== "running") return { status: "failed", error: "The print spooler is not running.", result: null };
  const list = tick(h, printer);
  const j = list.find((x) => x.id === id);
  if (!j) return { status: "stale", error: `Job ${id} is no longer in the queue.`, result: { actual: {} } };
  if (action === "cancel") {
    h.jobs.set(printer, list.filter((x) => x.id !== id));
    h.spoolFiles.delete(id);
    tick(h, printer);
  } else if (action === "pause") {
    Object.assign(j, { status: ["paused"], status_text: "Paused", started: undefined, pages_printed: 0 });
    tick(h, printer);
  } else if (action === "resume") {
    Object.assign(j, { status: [], status_text: "Waiting" });
    tick(h, printer);
  } else if (action === "restart") {
    Object.assign(j, { status: [], status_text: "Waiting", pages_printed: 0, started: undefined });
    for (const x of list) if (x !== j && x.status.includes("printing")) Object.assign(x, { status: [], status_text: "Waiting", started: undefined });
    list.splice(list.indexOf(j), 1);
    list.unshift(j);
    tick(h, printer);
  }
  return { status: "ok", error: null, result: { job_id: id, action } };
}

export function restartSpooler(h: Host): Outcome {
  return controlService(h, spoolerOf(h), spoolerOf(h).status === "running" ? "restart" : "start");
}

/** Deletes spool files, as `Remove-Item C:\Windows\System32\spool\PRINTERS\*` does. Only works with the spooler stopped. */
export function deleteSpoolFiles(h: Host): { ok: boolean; count: number } {
  if (spoolerOf(h).status === "running" && h.spoolFiles.size) return { ok: false, count: 0 };
  const count = h.spoolFiles.size * 2;
  h.spoolFiles.clear();
  return { ok: true, count };
}

export function printerJobs(h: Host, printer: string): Job[] {
  return (spoolerOf(h).status === "running" ? tick(h, printer) : (h.jobs.get(printer) ?? [])).map(({ started: _s, ...j }) => j);
}

// ---------------------------------------------------------------- event logs

const classic: Channel[] = [
  { name: "Application", kind: "admin", enabled: true, classic: true },
  { name: "Security", kind: "admin", enabled: true, classic: true },
  { name: "Setup", kind: "operational", enabled: true, classic: true },
  { name: "System", kind: "admin", enabled: true, classic: true },
  { name: "ForwardedEvents", kind: "operational", enabled: true, classic: true },
];
const operational: [string, boolean][] = [
  ["Microsoft-Windows-AppLocker/EXE and DLL", true],
  ["Microsoft-Windows-Bits-Client/Operational", true],
  ["Microsoft-Windows-BitLocker/BitLocker Management", true],
  ["Microsoft-Windows-Diagnostics-Performance/Operational", true],
  ["Microsoft-Windows-DNS-Client/Operational", false],
  ["Microsoft-Windows-GroupPolicy/Operational", true],
  ["Microsoft-Windows-Kernel-PnP/Configuration", true],
  ["Microsoft-Windows-NTLM/Operational", true],
  ["Microsoft-Windows-PowerShell/Operational", true],
  ["Microsoft-Windows-PrintService/Admin", true],
  ["Microsoft-Windows-PrintService/Operational", false],
  ["Microsoft-Windows-SMBClient/Connectivity", true],
  ["Microsoft-Windows-TaskScheduler/Operational", true],
  ["Microsoft-Windows-TerminalServices-LocalSessionManager/Operational", true],
  ["Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational", true],
  ["Microsoft-Windows-Time-Service/Operational", true],
  ["Microsoft-Windows-Windows Defender/Operational", true],
  ["Microsoft-Windows-Windows Firewall With Advanced Security/Firewall", true],
  ["Microsoft-Windows-WindowsUpdateClient/Operational", true],
  ["Microsoft-Windows-WMI-Activity/Operational", true],
  ["Windows PowerShell", true],
];

export function channelsOf(h: Host): Channel[] {
  const extra: [string, boolean][] = [];
  if (role(h.d) === "DC01") extra.push(["Active Directory Web Services", true], ["DFS Replication", true], ["Directory Service", true], ["DNS Server", true]);
  if (role(h.d) === "FS01") extra.push(["DFS Replication", true]);
  if (isLaptop(h.d)) extra.push(["Microsoft-Windows-WLAN-AutoConfig/Operational", true]);
  return [
    ...classic,
    ...[...operational, ...extra].sort((a, b) => a[0].localeCompare(b[0])).map(([name, enabled]) => ({ name, kind: name.includes("/Admin") ? "admin" as const : "operational" as const, enabled, classic: false })),
  ];
}

const LEVEL = ["", "Critical", "Error", "Warning", "Information", "Verbose"];

type Tpl = {
  provider: string; id: number; level: number; task?: string; keywords?: string; user?: "system" | "user" | null;
  /** Average hours between two of these. */
  every: number;
  when?: (h: Host) => boolean;
  msg: (h: Host, r: () => number, t: Date) => string;
};

const pick = <T,>(r: () => number, list: T[]) => list[Math.floor(r() * list.length)]!;
const kb = (r: () => number) => `KB50${Math.floor(60000 + r() * 9999)}`;
const guid = (r: () => number) => [8, 4, 4, 4, 12].map((n) => Array.from({ length: n }, () => Math.floor(r() * 16).toString(16)).join("")).join("-");
const ws = (h: Host) => h.d.role === "workstation";
const lt = (h: Host) => isLaptop(h.d);

const templates: Record<string, Tpl[]> = {
  System: [
    { provider: "Service Control Manager", id: 7036, level: 4, keywords: "Classic", every: 2.5, msg: (_h, r) => `The ${pick(r, ["Windows Modules Installer", "Background Intelligent Transfer Service", "Windows Update", "Volume Shadow Copy", "WinHTTP Web Proxy Auto-Discovery Service", "Microsoft Software Shadow Copy Provider"])} service entered the ${pick(r, ["running", "stopped"])} state.` },
    { provider: "Service Control Manager", id: 7040, level: 4, keywords: "Classic", every: 70, msg: () => "The start type of the Background Intelligent Transfer Service service was changed from demand start to auto start." },
    { provider: "EventLog", id: 6013, level: 4, keywords: "Classic", every: 24, msg: (h, _r, t) => `The system uptime is ${Math.max(60, Math.round((t.getTime() - Date.parse(h.d.last_boot_at)) / 1000))} seconds.` },
    { provider: "Microsoft-Windows-Time-Service", id: 37, level: 4, task: "None", every: 30, msg: (h) => role(h.d) === "DC01" ? "The time provider NtpClient is currently receiving valid time data from time.windows.com,0x8 (ntp.m|0x8|0.0.0.0:123->168.61.215.74:123)." : `The time provider NtpClient is currently receiving valid time data from ${h.code}-DC01.${h.d.domain} (ntp.d|0.0.0.0:123->${h.dc}:123).` },
    { provider: "Microsoft-Windows-DNS-Client", id: 1014, level: 3, task: "(1014)", every: 30, when: ws, msg: (h) => `Name resolution for the name wpad.${h.d.domain} timed out after none of the configured DNS servers responded.` },
    { provider: "Microsoft-Windows-GroupPolicy", id: 1500, level: 4, task: "None", every: 9, msg: () => "The Group Policy settings for the computer were processed successfully. There were no changes detected since the last successful processing of Group Policy." },
    { provider: "Microsoft-Windows-GroupPolicy", id: 1129, level: 2, task: "None", every: 90, when: lt, msg: () => "The processing of Group Policy failed because of lack of network connectivity to a domain controller. This may be a transient condition. A success message would be generated once the machine gets connected to the domain controller and Group Policy has successfully processed." },
    { provider: "Microsoft-Windows-WindowsUpdateClient", id: 19, level: 4, task: "Windows Update Agent", every: 40, msg: (_h, r) => `Installation Successful: Windows successfully installed the following update: Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.44${Math.floor(r() * 9)}.${Math.floor(100 + r() * 800)}.0) - Current Channel (Broad)` },
    { provider: "Microsoft-Windows-Kernel-Power", id: 42, level: 4, task: "(64)", every: 30, when: lt, msg: () => "The system is entering sleep.\n\nSleep Reason: Application API" },
    { provider: "Microsoft-Windows-Power-Troubleshooter", id: 1, level: 4, task: "None", every: 30, when: lt, msg: (_h, _r, t) => `The system has returned from a low power state.\n\nSleep Time: ${new Date(t.getTime() - 9 * 3600_000).toISOString()}\nWake Time: ${t.toISOString()}\n\nWake Source: Device -USB Composite Device` },
    { provider: "disk", id: 153, level: 3, task: "None", every: 260, when: (h) => !h.d.is_virtual, msg: (_h, r) => `The IO operation at logical block address 0x${Math.floor(r() * 0xfffffff).toString(16)} for Disk 0 (PDO name: \\Device\\00000034) was retried.` },
    { provider: "Service Control Manager", id: 7031, level: 2, keywords: "Classic", every: 320, when: ws, msg: () => "The Windows Search service terminated unexpectedly. It has done this 1 time(s). The following corrective action will be taken in 30000 milliseconds: Restart the service." },
    { provider: "NETLOGON", id: 5719, level: 2, keywords: "Classic", every: 160, when: lt, msg: (h) => `This computer was not able to set up a secure session with a domain controller in domain ${h.code} due to the following:\nThere are currently no logon servers available to service the logon request.\nThis may lead to authentication problems.` },
    { provider: "srv", id: 2013, level: 3, keywords: "Classic", every: 6, when: (h) => h.d.trait === "lowdisk", msg: () => "The C: disk is at or near capacity.  You may need to delete some files." },
    { provider: "Microsoft-Windows-WindowsUpdateClient", id: 20, level: 2, task: "Windows Update Agent", every: 30, when: (h) => h.d.trait === "patchfail", msg: (h) => `Installation Failure: Windows failed to install the following update with error 0x800f0922: 2026-12 Cumulative Update for ${h.d.os_name.replace(" Pro", "")} Version ${h.d.os_version} for x64-based Systems (KB5071530).` },
    { provider: "Microsoft-Windows-Resource-Exhaustion-Detector", id: 2004, level: 3, task: "Resource Exhaustion Diagnosis Events", every: 4, when: (h) => h.d.trait === "busy", msg: (h, r) => `Windows successfully diagnosed a low virtual memory condition. The following programs consumed the most virtual memory: ${lobOf(h.code).exe} (${h.services.find((s) => s.name === lobOf(h.code).svc)?.pid ?? 4812}) consumed ${Math.floor(9.1e9 + r() * 6e8)} bytes, w3wp.exe (3312) consumed 412663808 bytes, and MsMpEng.exe (3020) consumed 318177280 bytes.` },
    { provider: "Microsoft-Windows-DistributedCOM", id: 10016, level: 3, task: "None", keywords: "Classic", every: 7, msg: (_h, r) => `The application-specific permission settings do not grant Local Activation permission for the COM Server application with CLSID \n{${guid(r).toUpperCase()}}\n and APPID \n{${guid(r).toUpperCase()}}\n to the user NT AUTHORITY\\SYSTEM SID (S-1-5-18) from address LocalHost (Using LRPC) running in the application container Unavailable SID (Unavailable). This security permission can be modified using the Component Services administrative tool.` },
    { provider: "Microsoft-Windows-DHCP-Server", id: 1063, level: 3, keywords: "Classic", every: 72, when: (h) => role(h.d) === "DC01", msg: (h) => `There are no IP addresses available for lease in the scope or superscope "${h.code} Guest Wi-Fi".` },
  ],
  Application: [
    { provider: "Microsoft-Windows-Security-SPP", id: 16384, level: 4, keywords: "Classic", every: 9, msg: (_h, _r, t) => `Successfully scheduled Software Protection service for re-start at ${new Date(t.getTime() + 86400_000).toISOString()}. Reason: RulesEngine.` },
    { provider: "Microsoft-Windows-RestartManager", id: 10000, level: 4, task: "None", every: 18, msg: (_h, r, t) => `Starting session ${Math.floor(r() * 3)} - ${t.toISOString()}.` },
    { provider: "VSS", id: 8224, level: 4, keywords: "Classic", every: 14, msg: () => "The VSS service is shutting down due to idle timeout." },
    { provider: "ESENT", id: 326, level: 4, task: "General", keywords: "Classic", every: 26, msg: (_h, r) => `svchost (${Math.floor(1000 + r() * 8000)},D,50) SRUJet: The database engine attached a database (1, C:\\WINDOWS\\system32\\SRU\\SRUDB.dat). (Time=0 seconds)` },
    { provider: "SecurityCenter", id: 15, level: 4, keywords: "Classic", every: 36, msg: (h) => `Updated Microsoft Defender Antivirus status successfully to ${h.d.av_realtime ? "SECURITY_PRODUCT_STATE_ON" : "SECURITY_PRODUCT_STATE_SNOOZED"}.` },
    { provider: "Windows Error Reporting", id: 1001, level: 4, keywords: "Classic", every: 60, msg: (_h, r) => `Fault bucket ${Math.floor(1e15 + r() * 9e15)}, type 5\nEvent Name: ${pick(r, ["APPCRASH", "AppHangB1", "BEX64"])}\nResponse: Not available\nCab Id: 0` },
    { provider: "Application Error", id: 1000, level: 2, task: "(100)", keywords: "Classic", every: 110, when: ws, msg: (h) => `Faulting application name: ${lobOf(h.code).app}, version: 7.4.2.0, time stamp: 0x6744e1c2\nFaulting module name: ntdll.dll, version: 10.0.26100.4061, time stamp: 0x2a1b5c7d\nException code: 0xc0000374\nFault offset: 0x0000000000104909\nFaulting application path: C:\\Program Files\\${lobOf(h.code).appTitle}\\${lobOf(h.code).app}` },
    { provider: "Microsoft-Windows-User Profiles Service", id: 1530, level: 3, task: "None", every: 48, when: ws, msg: () => "Windows detected your registry file is still in use by other applications or services. The file will be unloaded now. The applications or services that hold your registry file may not function properly afterwards." },
    { provider: "Application Hang", id: 1002, level: 2, task: "(101)", keywords: "Classic", every: 14, when: (h) => h.d.trait === "busy", msg: (h) => `The program ${lobOf(h.code).app} version 7.4.2.0 stopped interacting with Windows and was closed. To see if more information about the problem is available, check the problem history in the Security and Maintenance control panel.` },
    { provider: "ImagingSync", id: 310, level: 3, keywords: "Classic", every: 2.5, when: (h) => h.d.trait === "busy" && role(h.d) === "APP01", msg: (_h, r) => `Study batch ${Math.floor(20000 + r() * 900)} took ${Math.floor(240 + r() * 300)} seconds to move to the archive (threshold 60 seconds). 1,284 studies are waiting.` },
  ],
  Security: [
    { provider: "Microsoft-Windows-Security-Auditing", id: 4624, level: 4, task: "Logon", keywords: "Audit Success", every: 0.9, msg: (h, r) => logonMsg(h, r) },
    { provider: "Microsoft-Windows-Security-Auditing", id: 4672, level: 4, task: "Special Logon", keywords: "Audit Success", every: 1.4, msg: () => "Special privileges assigned to new logon.\n\nSubject:\n\tSecurity ID:\t\tSYSTEM\n\tAccount Name:\t\tSYSTEM\n\tAccount Domain:\t\tNT AUTHORITY\n\tLogon ID:\t\t0x3E7\n\nPrivileges:\t\tSeAssignPrimaryTokenPrivilege\n\t\t\tSeTcbPrivilege\n\t\t\tSeSecurityPrivilege\n\t\t\tSeTakeOwnershipPrivilege\n\t\t\tSeLoadDriverPrivilege\n\t\t\tSeBackupPrivilege\n\t\t\tSeRestorePrivilege\n\t\t\tSeDebugPrivilege\n\t\t\tSeAuditPrivilege\n\t\t\tSeSystemEnvironmentPrivilege\n\t\t\tSeImpersonatePrivilege\n\t\t\tSeDelegateSessionUserImpersonatePrivilege" },
    { provider: "Microsoft-Windows-Security-Auditing", id: 4634, level: 4, task: "Logoff", keywords: "Audit Success", every: 1.6, msg: (h) => `An account was logged off.\n\nSubject:\n\tSecurity ID:\t\t${h.code}\\${h.user ?? "administrator"}\n\tAccount Name:\t\t${h.user ?? "administrator"}\n\tAccount Domain:\t\t${h.code}\n\nLogon Type:\t\t\t3` },
    { provider: "Microsoft-Windows-Security-Auditing", id: 4798, level: 4, task: "User Account Management", keywords: "Audit Success", every: 10, msg: (h) => `A user's local group membership was enumerated.\n\nUser:\n\tAccount Name:\t\tAdministrator\n\tAccount Domain:\t\t${h.d.hostname}\n\nProcess Information:\n\tProcess Name:\t\tC:\\Windows\\System32\\svchost.exe` },
    { provider: "Microsoft-Windows-Security-Auditing", id: 4625, level: 4, task: "Logon", keywords: "Audit Failure", every: 40, msg: (h, r) => `An account failed to log on.\n\nAccount For Which Logon Failed:\n\tAccount Name:\t\t${pick(r, [h.user ?? "administrator", "admin", "scanner"])}\n\tAccount Domain:\t\t${h.code}\n\nFailure Information:\n\tFailure Reason:\t\tUnknown user name or bad password.\n\tStatus:\t\t\t0xC000006D\n\tSub Status:\t\t0xC000006A\n\nNetwork Information:\n\tWorkstation Name:\t${h.d.hostname}\n\tSource Network Address:\t${h.lan}` },
    { provider: "Microsoft-Windows-Security-Auditing", id: 4740, level: 4, task: "User Account Management", keywords: "Audit Success", every: 120, when: (h) => role(h.d) === "DC01", msg: (h) => `A user account was locked out.\n\nAccount That Was Locked Out:\n\tSecurity ID:\t\t${h.code}\\kokafor\n\tAccount Name:\t\tkokafor\n\nAdditional Information:\n\tCaller Computer Name:\t${h.code}-LT-201` },
  ],
  Setup: [
    { provider: "Microsoft-Windows-Servicing", id: 2, level: 4, task: "(1)", every: 160, msg: (_h, r) => `Package ${kb(r)} was successfully changed to the Installed state.` },
    { provider: "Microsoft-Windows-Servicing", id: 4, level: 4, task: "(1)", every: 300, msg: (_h, r) => `A reboot is necessary before package ${kb(r)} can be changed to the Installed state.` },
  ],
  "Microsoft-Windows-Windows Defender/Operational": [
    { provider: "Microsoft-Windows-Windows Defender", id: 1000, level: 4, task: "None", every: 24, msg: (_h, r) => `Microsoft Defender Antivirus scan has started.\n\tScan ID: {${guid(r).toUpperCase()}}\n\tScan Type: Antimalware\n\tScan Parameters: ${pick(r, ["Quick Scan", "Quick Scan", "Full Scan"])}` },
    { provider: "Microsoft-Windows-Windows Defender", id: 1001, level: 4, task: "None", every: 24, msg: () => "Microsoft Defender Antivirus scan has finished.\n\tScan Type: Antimalware\n\tScan Parameters: Quick Scan\n\tScan Time: 0:04:12" },
    { provider: "Microsoft-Windows-Windows Defender", id: 2000, level: 4, task: "None", every: 8, msg: (_h, r) => `Microsoft Defender Antivirus security intelligence version updated.\n\tCurrent security intelligence Version: 1.44${Math.floor(r() * 9)}.${Math.floor(100 + r() * 800)}.0\n\tUpdate Source: Microsoft Update Server` },
    { provider: "Microsoft-Windows-Windows Defender", id: 5001, level: 3, task: "None", every: 20, when: (h) => !h.d.av_realtime, msg: () => "Microsoft Defender Antivirus Real-time Protection scanning for malware and other potentially unwanted software was disabled." },
  ],
  "Microsoft-Windows-TaskScheduler/Operational": [
    { provider: "Microsoft-Windows-TaskScheduler", id: 102, level: 4, task: "Task completed", every: 2, msg: (_h, r) => `Task Scheduler successfully finished "{${guid(r)}}" instance of the "${pick(r, ["\\Microsoft\\Windows\\UpdateOrchestrator\\Schedule Scan", "\\Microsoft\\Windows\\Defrag\\ScheduledDefrag", "\\Microsoft\\Windows\\Windows Defender\\Windows Defender Scheduled Scan", "\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start"])}" task for user "NT AUTHORITY\\System".` },
    { provider: "Microsoft-Windows-TaskScheduler", id: 101, level: 2, task: "Task Start Failed", every: 140, msg: () => "Task Scheduler failed to start \"\\Microsoft\\Windows\\Maps\\MapsUpdateTask\" task for user \"NT AUTHORITY\\LOCAL SERVICE\". Additional Data: Error Value: 2147943726." },
  ],
  "Microsoft-Windows-GroupPolicy/Operational": [
    { provider: "Microsoft-Windows-GroupPolicy", id: 8004, level: 4, task: "None", every: 6, msg: () => "Completed periodic policy processing for computer in 2 seconds." },
    { provider: "Microsoft-Windows-GroupPolicy", id: 5016, level: 4, task: "None", every: 6, msg: (_h, r) => `Completed Registry Extension Processing in ${Math.floor(20 + r() * 300)} milliseconds.` },
  ],
  "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": [
    { provider: "Microsoft-Windows-TerminalServices-LocalSessionManager", id: 21, level: 4, task: "None", every: 20, when: ws, msg: (h) => `Remote Desktop Services: Session logon succeeded:\n\nUser: ${h.code}\\${h.user}\nSession ID: 1\nSource Network Address: LOCAL` },
    { provider: "Microsoft-Windows-TerminalServices-LocalSessionManager", id: 24, level: 4, task: "None", every: 20, when: ws, msg: (h) => `Remote Desktop Services: Session has been disconnected:\n\nUser: ${h.code}\\${h.user}\nSession ID: 1\nSource Network Address: LOCAL` },
  ],
  "Microsoft-Windows-WindowsUpdateClient/Operational": [
    { provider: "Microsoft-Windows-WindowsUpdateClient", id: 26, level: 4, task: "Windows Update Agent", every: 7, msg: (_h, r) => `Windows Update successfully found ${Math.floor(r() * 3)} updates.` },
    { provider: "Microsoft-Windows-WindowsUpdateClient", id: 41, level: 4, task: "Windows Update Agent", every: 40, msg: (_h, r) => `An update was downloaded. Update title: 2026-12 Cumulative Update Preview for .NET Framework (${kb(r)}).` },
  ],
  "Microsoft-Windows-PrintService/Admin": [
    { provider: "Microsoft-Windows-PrintService", id: 808, level: 2, task: "Initializing a print provider", every: 400, when: ws, msg: () => "The print spooler failed to load a plug-in module C:\\WINDOWS\\system32\\spool\\DRIVERS\\x64\\3\\PrintConfig.dll, error code 0x45A. See the event user data for context information." },
  ],
};

function logonMsg(h: Host, r: () => number) {
  const type = pick(r, [5, 5, 3, 2]);
  const acct = type === 5 ? "SYSTEM" : type === 2 && h.user ? h.user : `${h.d.hostname}$`;
  return `An account was successfully logged on.\n\nSubject:\n\tSecurity ID:\t\tSYSTEM\n\tAccount Name:\t\t${h.d.hostname}$\n\tAccount Domain:\t\t${h.code}\n\tLogon ID:\t\t0x3E7\n\nLogon Information:\n\tLogon Type:\t\t${type}\n\tRestricted Admin Mode:\t-\n\tVirtual Account:\t\tNo\n\tElevated Token:\t\tYes\n\nNew Logon:\n\tSecurity ID:\t\t${type === 5 ? "SYSTEM" : `${h.code}\\${acct}`}\n\tAccount Name:\t\t${acct}\n\tAccount Domain:\t\t${type === 5 ? "NT AUTHORITY" : h.code}\n\tLogon ID:\t\t0x${Math.floor(r() * 0xfffffff).toString(16).toUpperCase()}\n\nProcess Information:\n\tProcess ID:\t\t0x${(772).toString(16)}\n\tProcess Name:\t\tC:\\Windows\\System32\\services.exe`;
}

/** One-off events tied to what is going on with the device (its trait, its last restart, the stuck print job). */
function storyEvents(h: Host, channel: string): { t: number; tpl: Omit<Tpl, "every"> }[] {
  const out: { t: number; tpl: Omit<Tpl, "every"> }[] = [];
  const now = Date.now();
  const boot = Date.parse(h.d.last_boot_at);
  if (channel === "System") {
    out.push(
      { t: boot - 40_000, tpl: { provider: "User32", id: 1074, level: 4, keywords: "Classic", msg: () => `The process C:\\WINDOWS\\servicing\\TrustedInstaller.exe (${h.d.hostname}) has initiated the restart of computer ${h.d.hostname} on behalf of user NT AUTHORITY\\SYSTEM for the following reason: Operating System: Upgrade (Planned)\n Reason Code: 0x80020003\n Shutdown Type: restart\n Comment: ` } },
      { t: boot + 2_000, tpl: { provider: "Microsoft-Windows-Kernel-General", id: 12, level: 4, task: "None", msg: () => `The operating system started at system time ${new Date(boot).toISOString()}.` } },
      { t: boot + 9_000, tpl: { provider: "EventLog", id: 6005, level: 4, keywords: "Classic", msg: () => "The Event log service was started." } },
      { t: boot + 9_500, tpl: { provider: "EventLog", id: 6009, level: 4, keywords: "Classic", msg: () => `Microsoft (R) Windows (R) 10.00. ${h.d.os_build.split(".")[0]}  Multiprocessor Free.` } },
    );
    if (h.d.trait === "reboot") {
      out.push({ t: now - 20 * 3600_000, tpl: { provider: "Microsoft-Windows-WindowsUpdateClient", id: 19, level: 4, task: "Windows Update Agent", msg: () => `Installation Successful: Windows successfully installed the following update: 2026-12 Cumulative Update for ${h.d.os_name.replace(" Pro", "")} Version ${h.d.os_version} for x64-based Systems (KB5071530)` } });
      out.push({ t: now - 3 * 3600_000, tpl: { provider: "Microsoft-Windows-WindowsUpdateClient", id: 44, level: 3, task: "Windows Update Agent", msg: () => "Windows Update is waiting for a restart to finish installing updates. The restart is set for outside active hours (8:00 AM to 6:00 PM)." } });
    }
  }
  if (channel === "Microsoft-Windows-Windows Defender/Operational" && h.d.trait === "threat") {
    out.push({ t: now - 41 * 60_000, tpl: { provider: "Microsoft-Windows-Windows Defender", id: 1116, level: 3, task: "None", msg: () => `Microsoft Defender Antivirus has detected malware or other potentially unwanted software.\n\tName: Trojan:Win32/Wacatac.H!ml\n\tSeverity: Severe\n\tCategory: Trojan\n\tPath: file:_C:\\Users\\${h.user}\\Downloads\\Statement_Nov_2026.pdf.exe\n\tDetection Origin: Internet\n\tDetection Type: FastPath\n\tUser: ${h.code}\\${h.user}\n\tProcess Name: C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe` } });
    out.push({ t: now - 40 * 60_000, tpl: { provider: "Microsoft-Windows-Windows Defender", id: 1118, level: 2, task: "None", msg: () => `Microsoft Defender Antivirus has encountered a non-critical error when taking action on malware or other potentially unwanted software.\n\tName: Trojan:Win32/Wacatac.H!ml\n\tAction: Quarantine\n\tError Code: 0x80070020\n\tError description: The process cannot access the file because it is being used by another process.` } });
  }
  if (channel === "Microsoft-Windows-PrintService/Admin" && h.d.hostname === "SRA-WS-102") {
    for (const [mins, doc] of [[23, "Engagement letter - Hayes Family Trust.pdf"], [22, "Engagement letter - Hayes Family Trust.pdf"], [21, "Engagement letter - Hayes Family Trust.pdf"]] as const) {
      out.push({ t: now - mins * 60_000, tpl: { provider: "Microsoft-Windows-PrintService", id: 372, level: 2, task: "Printing a document", msg: () => `The document ${doc}, owned by ${h.user}, failed to print on printer Reception Copier. Try to print the document again, or restart the print spooler.\nData type: NT EMF 1.008. Size of the spool file in bytes: 1884160. Number of bytes printed: 0. Total number of pages in the document: 6. Number of pages printed: 0. Client computer: \\\\${h.d.hostname}. Win32 error code returned by the print processor: 0x80070079 (The semaphore timeout period has expired).` } });
    }
  }
  return out;
}

export function eventsOf(h: Host, channel: string): EventRow[] {
  let rows = h.events.get(channel);
  if (rows) return rows;
  const r = seeded(h.d.id * 104729 + [...channel].reduce((a, c) => (a * 31 + c.charCodeAt(0)) >>> 0, 7));
  const span = 30 * 86400_000;
  const now = Date.now();
  const raw: { t: number; tpl: Omit<Tpl, "every"> }[] = [];
  for (const tpl of templates[channel] ?? []) {
    if (tpl.when && !tpl.when(h)) continue;
    const n = Math.min(400, Math.round((720 / tpl.every) * (0.7 + r() * 0.6)));
    // The rarer kinds stay rare; the trait ones crowd into the last few days, when the trouble started.
    const window = tpl.when && tpl.every < 50 && !lt(h) && channel !== "Security" ? 4 * 86400_000 : span;
    for (let i = 0; i < n; i++) raw.push({ t: now - 60_000 - r() * window, tpl });
  }
  raw.push(...storyEvents(h, channel).filter((e) => e.t < now));
  raw.sort((a, b) => a.t - b.t);
  let record = 40_000 + Math.floor(r() * 90_000);
  rows = raw.map(({ t, tpl }) => {
    const time = new Date(t);
    const user = tpl.user === "user" && h.user ? `${h.code}\\${h.user}` : null;
    return {
      record_id: record++, channel, time: time.toISOString(), level: tpl.level, level_name: LEVEL[tpl.level]!, provider: tpl.provider, event_id: tpl.id,
      task: tpl.task ?? "None", keywords: tpl.keywords ?? "", computer: h.fqdn, user,
      message: tpl.msg(h, r, time),
    };
  }).reverse();
  h.events.set(channel, rows);
  return rows;
}

export function queryEvents(h: Host, p: Record<string, any>): { events: EventRow[]; more: boolean } {
  let channel = String(p.channel ?? "System");
  let levels: number[] = Array.isArray(p.levels) ? p.levels.map(Number) : [];
  let since: number | null = typeof p.since_hours === "number" ? p.since_hours : null;
  if (typeof p.query_xml === "string") {
    channel = /Path="([^"]+)"/.exec(p.query_xml)?.[1] ?? "System";
    levels = [...p.query_xml.matchAll(/Level=(\d)/g)].map((m) => Number(m[1]));
    since = null;
  }
  const ids: number[] = Array.isArray(p.ids) ? p.ids : [];
  const providers: string[] = Array.isArray(p.providers) ? p.providers.map((x: string) => x.toLowerCase()) : [];
  const text = typeof p.text === "string" ? p.text.toLowerCase() : "";
  const before = typeof p.before_record === "number" ? p.before_record : null;
  const limit = Math.min(Number(p.limit) || 100, 500);
  const cutoff = since != null ? Date.now() - since * 3600_000 : 0;
  // Information covers the classic "LogAlways" level 0 as well, as Event Viewer does.
  const hits = eventsOf(h, channel).filter((e) =>
    (!levels.length || levels.includes(e.level)) && (!cutoff || Date.parse(e.time!) >= cutoff) && (!ids.length || ids.includes(e.event_id)) &&
    (!providers.length || providers.some((x) => e.provider.toLowerCase().includes(x))) && (!text || e.message.toLowerCase().includes(text)) &&
    (before == null || e.record_id < before));
  return { events: hits.slice(0, limit), more: hits.length > limit };
}

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

export function eventXml(e: EventRow): string {
  const kw = e.keywords === "Audit Success" ? "0x8020000000000000" : e.keywords === "Audit Failure" ? "0x8010000000000000" : e.keywords === "Classic" ? "0x80000000000000" : "0x8000000000000000";
  return [
    `<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">`,
    `  <System>`,
    `    <Provider Name="${esc(e.provider)}" />`,
    `    <EventID>${e.event_id}</EventID>`,
    `    <Version>0</Version>`,
    `    <Level>${e.level}</Level>`,
    `    <Task>0</Task>`,
    `    <Opcode>0</Opcode>`,
    `    <Keywords>${kw}</Keywords>`,
    `    <TimeCreated SystemTime="${e.time}" />`,
    `    <EventRecordID>${e.record_id}</EventRecordID>`,
    `    <Correlation />`,
    `    <Execution ProcessID="${e.provider.startsWith("Service Control") ? 772 : 4}" ThreadID="${(e.record_id % 9000) + 100}" />`,
    `    <Channel>${esc(e.channel)}</Channel>`,
    `    <Computer>${esc(e.computer)}</Computer>`,
    `    <Security${e.channel === "Security" ? "" : ` UserID="S-1-5-18"`} />`,
    `  </System>`,
    `  <EventData>`,
    ...e.message.split("\n").filter((l) => l.trim()).slice(0, 12).map((l, i) => `    <Data Name="param${i + 1}">${esc(l.trim())}</Data>`),
    `  </EventData>`,
    `</Event>`,
  ].join("\n");
}

export function findEvent(h: Host, channel: string, record: number) {
  return eventsOf(h, channel).find((e) => e.record_id === record) ?? null;
}

