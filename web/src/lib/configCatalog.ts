// The settings of the stage 2 configuration types (agent protocol 16.6 to 16.17): labels, choices, limits, and the
// places and names the server refuses, shared by the editor, the device rows (key labels), and the demo.

export type Choice = { value: string; label: string };
const shownHidden: Choice[] = [{ value: "true", label: "Shown" }, { value: "false", label: "Hidden" }];
/** A setting that is a yes/no question: its label says what Yes does ("Turn off SMB1"), so it never reads "Turn off X: On". */
export const YES_NO: Choice[] = [{ value: "true", label: "Yes" }, { value: "false", label: "No" }];

// ---------------------------------------------------------------- File Explorer (16.13)

export type ExplorerGroup = "Files" | "Home" | "Opening" | "Navigation pane" | "Desktop icons" | "Menus";
export type ExplorerDef = { key: string; group: ExplorerGroup; label: string; help: string; choices: Choice[]; win11?: boolean; restart?: boolean };

export const EXPLORER: ExplorerDef[] = [
  { key: "file_extensions", group: "Files", label: "File name extensions", help: "Shows .docx, .exe, and so on after file names.", choices: shownHidden },
  { key: "hidden_files", group: "Files", label: "Hidden files and folders", help: "Files marked hidden, such as AppData.", choices: shownHidden },
  { key: "protected_os_files", group: "Files", label: "Protected system files", help: "Windows' own hidden system files. Usually left hidden.", choices: shownHidden },
  { key: "full_path_in_title", group: "Files", label: "Full path in the title bar", help: "The folder's whole path instead of its name.", choices: shownHidden },
  { key: "compact_view", group: "Files", label: "Use compact view", help: "Less space between items. Windows 10 is compact already.", choices: YES_NO, win11: true },
  { key: "item_check_boxes", group: "Files", label: "Item check boxes", help: "A check box on each item, for selecting without the keyboard.", choices: shownHidden },
  { key: "show_recent", group: "Home", label: "Recent files", help: "Recently opened files in Home (Quick Access on Windows 10).", choices: shownHidden },
  { key: "show_frequent", group: "Home", label: "Frequent folders", help: "Often used folders in Home (Quick Access on Windows 10).", choices: shownHidden },
  {
    key: "launch_to", group: "Opening", label: "File Explorer opens to", help: "The page a new File Explorer window starts on. Downloads needs a recent Windows 11.",
    choices: [{ value: "this_pc", label: "This PC" }, { value: "home", label: "Home (Quick Access)" }, { value: "downloads", label: "Downloads" }],
  },
  { key: "expand_to_open_folder", group: "Navigation pane", label: "Expand to the open folder", help: "The navigation pane follows the folder you are in.", choices: YES_NO },
  { key: "nav_home", group: "Navigation pane", label: "Home", help: "Windows 11 only.", choices: shownHidden, win11: true, restart: true },
  { key: "nav_gallery", group: "Navigation pane", label: "Gallery", help: "Windows 11 only, on builds that have Gallery.", choices: shownHidden, win11: true, restart: true },
  { key: "nav_onedrive", group: "Navigation pane", label: "OneDrive", help: "Personal OneDrive and OneDrive for work entries.", choices: shownHidden, restart: true },
  { key: "nav_network", group: "Navigation pane", label: "Network", help: "Network locations.", choices: shownHidden, restart: true },
  { key: "nav_libraries", group: "Navigation pane", label: "Libraries", help: "Documents, Music, Pictures, and Videos libraries.", choices: shownHidden, restart: true },
  { key: "desktop_this_pc", group: "Desktop icons", label: "This PC", help: "The This PC icon on the desktop.", choices: shownHidden },
  { key: "desktop_recycle_bin", group: "Desktop icons", label: "Recycle Bin", help: "The Recycle Bin icon on the desktop.", choices: shownHidden },
  { key: "desktop_user_files", group: "Desktop icons", label: "User's files", help: "The folder named after the user, on the desktop.", choices: shownHidden },
  { key: "desktop_network", group: "Desktop icons", label: "Network", help: "The Network icon on the desktop.", choices: shownHidden },
  {
    key: "classic_context_menu", group: "Menus", label: "Right-click menu", help: "The full menu at once instead of Windows 11's short one with Show more options.",
    choices: [{ value: "true", label: "Full menu" }, { value: "false", label: "Windows 11 menu" }], win11: true, restart: true,
  },
];
export const EXPLORER_GROUPS: ExplorerGroup[] = ["Files", "Home", "Opening", "Navigation pane", "Desktop icons", "Menus"];

// ---------------------------------------------------------------- security hardening (16.14)

export type HardeningDef = { key: string; label: string; help: string; restart?: string; risk?: string; onlyOn?: boolean };
export const HARDENING: HardeningDef[] = [
  { key: "smb1_off", label: "Turn off SMB1", help: "Removes the old file sharing protocol that worms spread through.", restart: "When Windows asks", risk: "Breaks scan-to-folder on old copiers that only speak SMB1." },
  { key: "smb_signing_required", label: "Require SMB signing", help: "File sharing traffic must be signed, so it cannot be tampered with on the way.", restart: "Server side at the next restart", risk: "Old NAS devices and printers that cannot sign stop working with this device." },
  { key: "llmnr_off", label: "Turn off LLMNR", help: "Stops name lookups by broadcast, which attackers on the network answer to steal passwords." },
  { key: "netbios_off", label: "Turn off NetBIOS over TCP/IP", help: "The same for the older NetBIOS lookups, on every network adapter. Takes effect when an adapter reconnects." },
  { key: "wdigest_off", label: "Keep WDigest passwords out of memory", help: "Windows does not keep sign-in passwords readable in memory. Only Yes is offered: No would make them readable.", onlyOn: true },
  {
    key: "lsa_protection", label: "Turn on LSA protection", help: "Runs the sign-in process protected, so tools cannot read passwords from it. Needs Windows 11 22H2 or later.", restart: "Yes",
    risk: "Older password filters, smart card or single sign-on add-ons, and security products that are not signed for it are refused at the next start, and sign-ins that rely on them stop working. Turn it on for a few devices first and check Code Integrity events 3033 and 3063.",
  },
  { key: "autorun_off", label: "Turn off AutoRun and AutoPlay", help: "USB drives and discs do not start anything by themselves." },
  { key: "wsh_off", label: "Turn off Windows Script Host", help: "Stops .vbs and .js files from running, a common way malware arrives by email.", risk: "Also stops .vbs and .js sign-in scripts and some installers." },
  { key: "ps_script_block_logging", label: "Log PowerShell script blocks", help: "Records the PowerShell code that runs in the event log, for investigations.", risk: "Script contents, the agent's script jobs included, become readable to administrators of the device, with any password in them." },
  { key: "ps_module_logging", label: "Log PowerShell module commands", help: "Records the commands PowerShell modules run in the event log.", risk: "As with script blocks: script contents become readable to the device's administrators." },
  { key: "remote_assistance_off", label: "Turn off Remote Assistance", help: "Windows' own Remote Assistance invitations. IT-Kajigger's remote control is not affected." },
];

// ---------------------------------------------------------------- background activity (16.41)

/** What a switch touches is fixed in the server and the agent; `services` and `policies` (HKLM path|name) are for its conflict keys. */
export type BackgroundDef = { key: string; label: string; help: string; risk?: string; tasks?: boolean; services?: string[]; policies?: string[] };
const APP_COMPAT = "software\\policies\\microsoft\\windows\\appcompat";
export const BACKGROUND: BackgroundDef[] = [
  {
    key: "compatibility_appraiser_off", label: "Turn off compatibility and inventory scans",
    help: "The Inventory and Compatibility Appraisal service and the Compatibility Appraiser (CompatTelRunner.exe), which go through every program and file to judge a Windows upgrade.",
    risk: "Windows Update may offer feature updates late or not at all, because it no longer knows whether the device is ready.",
    tasks: true, services: ["inventorysvc"], policies: [`${APP_COMPAT}|aitenable`, `${APP_COMPAT}|disableinventory`],
  },
  {
    key: "error_reporting_off", label: "Turn off Windows Error Reporting",
    help: "Windows no longer collects crash reports and sends them to Microsoft (WerFault.exe, WerSvc).",
    risk: "Crash dumps and reports that help find out why a program crashes are no longer made.",
    tasks: true, services: ["wersvc"], policies: ["software\\policies\\microsoft\\windows\\windows error reporting|disabled"],
  },
  {
    key: "telemetry_service_off", label: "Turn off the diagnostic data service",
    help: "Connected User Experiences and Telemetry (DiagTrack), which gathers usage data and sends it to Microsoft.",
    risk: "Intune's Endpoint analytics and Windows Update for Business reports get no data from the device. Onboarding to Defender for Endpoint asks for this service.",
    services: ["diagtrack"],
  },
  {
    key: "customer_experience_off", label: "Turn off usage and device surveys",
    help: "The scheduled tasks of the Customer Experience Improvement Program, the device census (DeviceCensus.exe), disk diagnostic data, and feedback.",
    risk: "Windows Update for Business reports need the device census.",
    tasks: true, policies: ["software\\policies\\microsoft\\sqmclient\\windows|ceipenable"],
  },
  {
    key: "compatibility_assistant_off", label: "Turn off the Program Compatibility Assistant",
    help: "The service that watches every program that starts for known problems (PcaSvc).",
    risk: "Windows no longer offers compatibility settings when an old program or installer fails.",
    tasks: true, services: ["pcasvc"], policies: [`${APP_COMPAT}|disablepca`],
  },
  {
    key: "sysmain_off", label: "Turn off SysMain (Superfetch)",
    help: "Loads programs into memory before they are opened. A known cause of full disk load on hard disks and on devices with little memory.",
    risk: "Programs may open more slowly the first time, above all from a hard disk.",
    services: ["sysmain"],
  },
  {
    key: "search_indexing_off", label: "Turn off search indexing",
    help: "The Windows Search service, which reads files and mail to keep its index up to date.",
    risk: "Search in classic Outlook stops working or gets much slower, and so does searching for files. Best for servers and devices without Outlook.",
    services: ["wsearch"],
  },
  {
    key: "update_sharing_off", label: "Stop sharing updates with other PCs",
    help: "Windows downloads updates and Store apps from Microsoft or your cache server only, and sends none to other devices. Updates keep working.",
    risk: "An office with many devices downloads each update once per device.",
    policies: ["software\\policies\\microsoft\\windows\\deliveryoptimization|dodownloadmode"],
  },
  {
    key: "offline_maps_off", label: "Turn off offline maps", help: "The Downloaded Maps Manager and its map updates.",
    risk: "Apps cannot use maps without an internet connection.",
    tasks: true, services: ["mapsbroker"], policies: ["software\\policies\\microsoft\\windows\\maps|autodownloadandupdatemapdata"],
  },
  {
    key: "media_sharing_off", label: "Turn off media sharing", help: "Windows Media Player's network sharing service, which reads the media library for TVs and other players.",
    services: ["wmpnetworksvc"],
  },
  {
    key: "xbox_off", label: "Turn off Xbox services and game recording", help: "Sign-in, saved games, networking, and accessories for Xbox, and recording by the Game Bar.",
    risk: "Games from the Microsoft Store and Xbox controllers may not work, and the Game Bar no longer records the screen.",
    tasks: true, services: ["xblgamesave", "xblauthmanager", "xboxgipsvc", "xboxnetapisvc"], policies: ["software\\policies\\microsoft\\windows\\gamedvr|allowgamedvr"],
  },
  {
    key: "widgets_off", label: "Turn off widgets", help: "Widgets in Windows 11, and news and interests in Windows 10, with the browser processes behind them.",
    policies: ["software\\policies\\microsoft\\dsh|allownewsandinterests", "software\\policies\\microsoft\\windows\\windows feeds|enablefeeds"],
  },
];
/** As the server and the agent (16.41): services share their keys with features_services, policies with registry. */
export const backgroundKeys = (b: BackgroundDef): string[] => [
  ...(b.tasks ? [`background:${b.key}`] : []), ...(b.services ?? []).map((s) => `service:${s}`), ...(b.policies ?? []).map((p) => `registry:hklm:${p}`),
];

// ---------------------------------------------------------------- restrictions and privacy (16.15)

export type RestrictionDef = { key: string; label: string; help: string; choices: Choice[]; note?: string };
export const RESTRICTIONS: RestrictionDef[] = [
  {
    key: "removable_storage", label: "USB drives and other removable storage", help: "Removable disks, CD and DVD drives, and phones and cameras.",
    choices: [{ value: "allowed", label: "Allowed" }, { value: "read_only", label: "Read only" }, { value: "blocked", label: "Blocked" }],
    note: "Takes effect for devices plugged in afterward; one already connected needs plugging in again.",
  },
  { key: "camera", label: "Camera", help: "Every camera, built in or plugged in.", choices: [{ value: "allowed", label: "Allowed" }, { value: "blocked", label: "Blocked" }] },
  {
    key: "microsoft_accounts", label: "Microsoft accounts", help: "Personal Microsoft accounts on the device.",
    choices: [{ value: "allowed", label: "Allowed" }, { value: "no_add", label: "Users cannot add them" }, { value: "blocked", label: "Cannot add or sign in with them" }],
    note: "Blocked is refused on a device while a local account is connected to a Microsoft account: those users would be locked out. Convert them to local accounts first.",
  },
  {
    key: "consumer_features", label: "Turn off consumer features and tips", help: "Suggested apps installed by Windows, and tips.", choices: [{ value: "off", label: "Yes" }],
    note: "Windows honors this only on Enterprise and Education. On other editions nothing is written and the device shows it as not applicable.",
  },
  {
    key: "diagnostic_data", label: "Diagnostic data sent to Microsoft", help: "How much Windows reports about itself.",
    choices: [{ value: "security", label: "Security only" }, { value: "required", label: "Required" }, { value: "optional", label: "Optional" }],
    note: "Security only is honored only on Enterprise, Education, and Server; elsewhere Windows treats it as Required.",
  },
  { key: "advertising_id", label: "Turn off the advertising ID", help: "The ID apps use to show personalized ads.", choices: [{ value: "off", label: "Yes" }] },
  { key: "activity_history", label: "Turn off activity history", help: "Windows' record of the apps and files used.", choices: [{ value: "off", label: "Yes" }] },
  {
    key: "location", label: "Location services", help: "Whether Windows and apps can use the device's location.", choices: [{ value: "allowed", label: "Allowed" }, { value: "off", label: "Blocked" }],
    note: "Blocked also stops automatic time zone and finding a lost device.",
  },
];

// ---------------------------------------------------------------- password and lockout policy (16.16)

export type PasswordDef = { key: string; label: string; help: string; min: number; max: number; unit?: string; zero?: string };
export const PASSWORD_FIELDS: PasswordDef[] = [
  { key: "min_length", label: "Minimum length", help: "Characters a password needs at least.", min: 0, max: 14, unit: "characters", zero: "0: no minimum" },
  { key: "max_age_days", label: "Passwords expire after", help: "Days until a password must be changed.", min: 0, max: 999, unit: "days", zero: "0: never expire" },
  { key: "min_age_days", label: "Minimum age", help: "Days before a new password can be changed again.", min: 0, max: 998, unit: "days" },
  { key: "history", label: "Remember earlier passwords", help: "How many earlier passwords cannot be used again.", min: 0, max: 24, unit: "passwords" },
  { key: "lockout_threshold", label: "Lock out after", help: "Wrong passwords before the account locks.", min: 0, max: 999, unit: "attempts", zero: "0: never lock" },
  {
    key: "lockout_duration_minutes", label: "Locked for", help: "Minutes an account stays locked.", min: 0, max: 99999, unit: "minutes",
    zero: "At least 1 when Lock out after is above 0: 0 would lock accounts, the built-in Administrator included, until someone unlocks them.",
  },
  { key: "lockout_reset_minutes", label: "Count resets after", help: "Minutes after which the wrong-password count starts again.", min: 1, max: 99999, unit: "minutes" },
];

// ---------------------------------------------------------------- power (16.9)

export const POWER_PLANS: Choice[] = [{ value: "balanced", label: "Balanced" }, { value: "high_performance", label: "High performance" }, { value: "power_saver", label: "Power saver" }];
export const POWER_ACTIONS: Choice[] = [{ value: "nothing", label: "Do nothing" }, { value: "sleep", label: "Sleep" }, { value: "hibernate", label: "Hibernate" }, { value: "shut_down", label: "Shut down" }];
export const POWER_FIELDS: { key: string; label: string; kind: "minutes" | "action" }[] = [
  { key: "display_minutes", label: "Turn off the display after", kind: "minutes" },
  { key: "sleep_minutes", label: "Sleep after", kind: "minutes" },
  { key: "hibernate_minutes", label: "Hibernate after", kind: "minutes" },
  { key: "lid", label: "Closing the lid", kind: "action" },
  { key: "power_button", label: "Pressing the power button", kind: "action" },
];

// ---------------------------------------------------------------- features and services (16.17)

export const SERVICE_STARTUP: Choice[] = [
  { value: "automatic", label: "Automatic" }, { value: "automatic_delayed", label: "Automatic (delayed)" }, { value: "manual", label: "Manual" }, { value: "disabled", label: "Disabled" },
];
/** Services the server refuses, lowercase (besides names starting with ITKJ). */
export const NEVER_SERVICES = new Set([
  "rpcss", "rpceptmapper", "dcomlaunch", "plugplay", "power", "brokerinfrastructure", "systemeventsbroker", "coremessagingregistrar", "lsm", "samss",
  "profsvc", "eventlog", "winmgmt", "schedule", "gpsvc", "dhcp", "dnscache", "nsi", "nlasvc", "netprofm", "winhttpautoproxysvc", "wlansvc", "wwansvc",
  "bfe", "mpssvc", "cryptsvc", "keyiso", "wuauserv", "usosvc", "bits", "trustedinstaller", "msiserver", "windefend", "wdnissvc", "sense",
  "securityhealthservice", "wscsvc", "w32time", "tzautoupdate", "appinfo", "wcmsvc", "usermanager",
]);
const NEVER_FEATURES = new Set(["microsoftwindowspowershell", "microsoftwindowspowershellroot", "powershellroot", "powershell"]);

export function serviceProblem(name: string): string | null {
  if (!name || name.length > 256) return "A service name is 1 to 256 characters.";
  if (/[\\/]/.test(name)) return "Use the service's key name, without \\ or /.";
  const n = name.toLowerCase();
  if (n.startsWith("itkj")) return "IT-Kajigger's own services are not managed here.";
  if (NEVER_SERVICES.has(n)) {
    if (n === "w32time" || n === "tzautoupdate") return "The Time and time zone section manages this service.";
    if (["windefend", "wdnissvc", "sense", "securityhealthservice", "wscsvc"].includes(n)) return "The antivirus section manages this service.";
    return "Windows or the agent needs this service, so it is not managed here.";
  }
  return null;
}

export function featureProblem(name: string): string | null {
  if (!/^[A-Za-z0-9._-]{1,128}$/.test(name)) return "A feature name is 1 to 128 letters, digits, -, _, and .";
  const n = name.toLowerCase();
  if (n.startsWith("windows-defender")) return "The antivirus section manages Defender.";
  if (NEVER_FEATURES.has(n)) return "The agent's scripts need PowerShell, so it is not managed here.";
  return null;
}

// ---------------------------------------------------------------- registry values (16.7)

export const REGISTRY_TYPES: Choice[] = [
  { value: "sz", label: "Text (REG_SZ)" }, { value: "expand_sz", label: "Expandable text (REG_EXPAND_SZ)" }, { value: "dword", label: "Number (REG_DWORD)" },
  { value: "qword", label: "Large number (REG_QWORD)" }, { value: "multi_sz", label: "List of texts (REG_MULTI_SZ)" }, { value: "binary", label: "Binary (REG_BINARY, hex)" },
];

/** Key prefixes (machine) the server refuses, lowercase, `WOW6432Node` removed. */
const NEVER_MACHINE_KEYS = [
  "system\\currentcontrolset\\control\\lsa",
  "software\\microsoft\\windows nt\\currentversion\\image file execution options",
  "software\\microsoft\\windows nt\\currentversion\\silentprocessexit",
  "software\\microsoft\\windows nt\\currentversion\\winlogon\\notify",
  "software\\microsoft\\windows nt\\currentversion\\winlogon\\gpextensions",
  "system\\currentcontrolset\\control\\session manager\\appcertdlls",
  "software\\policies\\microsoft\\windows defender",
  "software\\microsoft\\windows defender",
  "system\\currentcontrolset\\services\\sharedaccess\\parameters\\firewallpolicy",
  "software\\policies\\microsoft\\windowsfirewall",
  "software\\classes\\clsid\\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}",
  "software\\classes\\clsid\\{e88e057a-1439-488b-be14-c3708acfcdef}",
];
/** Stage 3 places (16.18) no registry part writes, each with why. */
const STAGE3_MACHINE_KEYS: [string, string][] = [
  ["software\\microsoft\\systemcertificates", "certificates"],
  ["software\\policies\\microsoft\\systemcertificates", "certificates"],
  ["software\\microsoft\\enterprisecertificates", "certificates"],
  ["system\\currentcontrolset\\control\\computername", "name"],
  ["system\\currentcontrolset\\control\\print\\connections", "printers"],
  ["software\\microsoft\\policies\\laps", "laps"],
  ["software\\microsoft\\windows\\currentversion\\policies\\laps", "laps"],
  ["software\\microsoft\\windows\\currentversion\\laps", "laps"],
  ["software\\policies\\microsoft services\\admpwd", "laps"],
];
const STAGE3_WHY: Record<string, string> = {
  certificates: "This is a certificate store: add certificates with the Certificates section, which checks them first.",
  name: "The device's name and domain belong to the Device name and Domain join sections.",
  printers: "Printer connections belong to the Printers section.",
  laps: "This turns Windows' own local administrator password management on or off; the Local admin password section steps aside for it.",
};
const NEVER_MACHINE_VALUES: [string, string[]][] = [
  ["software\\microsoft\\windows nt\\currentversion\\winlogon", ["userinit", "shell", "appsetup", "taskman", "vmapplet"]],
  ["software\\microsoft\\windows nt\\currentversion\\windows", ["appinit_dlls", "loadappinit_dlls"]],
];

/** What is wrong with a registry place, or null. The server also refuses the places other types own. */
export function registryPlaceProblem(hive: "machine" | "user", path: string, name: string): string | null {
  if (!path) return "Enter the key path.";
  if (path.startsWith("\\") || path.endsWith("\\")) return "No \\ at the start or end of the path.";
  if (path.length > 512) return "A path is at most 512 characters.";
  const segs = path.split("\\");
  if (segs.length > 32) return "A path has at most 32 parts.";
  for (const s of segs) {
    if (!s) return "The path has an empty part (\\\\).";
    if (s.length > 255) return "Each part of the path is at most 255 characters.";
    if (s === "." || s === "..") return "The path cannot hold . or .. parts.";
    if (/[\u0000-\u001f\u007f|]/.test(s)) return "The path cannot hold control characters or |.";
  }
  if (/^hk(lm|cu|u|ey_)/i.test(segs[0]!)) return "Leave out the hive (HKLM, HKCU): choose it above.";
  if (name.length > 255) return "A value name is at most 255 characters.";
  if (name.includes("\u0000")) return "The value name cannot hold a NUL character.";
  if (segs.some((s) => s.toLowerCase().startsWith("itkj")) || name.toLowerCase().startsWith("itkj")) return "IT-Kajigger's own registration cannot be changed here.";
  const lower = segs.filter((s) => s.toLowerCase() !== "wow6432node").join("\\").toLowerCase();
  if (hive === "machine") {
    const first = segs[0]!.toLowerCase();
    if (first !== "software" && !lower.startsWith("system\\currentcontrolset\\")) return "A machine path starts with SOFTWARE\\ or SYSTEM\\CurrentControlSet\\.";
    const stage3 = STAGE3_MACHINE_KEYS.find(([k]) => lower === k || lower.startsWith(`${k}\\`));
    if (stage3) return STAGE3_WHY[stage3[1]]!;
    if (lower === "system\\currentcontrolset\\services\\tcpip\\parameters" && ["hostname", "nv hostname", "domain", "nv domain"].includes(name.toLowerCase())) return STAGE3_WHY.name!;
    if (lower === "system\\currentcontrolset\\control\\terminal server\\winstations\\rdp-tcp" && name.toLowerCase() === "portnumber") {
      return "The Remote Desktop port is never changed here.";
    }
    if (NEVER_MACHINE_KEYS.some((k) => lower === k || lower.startsWith(`${k}\\`))) return "This key belongs to Windows sign-in, the antivirus, the firewall, or IT-Kajigger and cannot be changed here.";
    if (lower.includes("\\authentication\\credential providers\\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}") || lower.includes("\\authentication\\credential providers\\{e88e057a-1439-488b-be14-c3708acfcdef}")) {
      return "This key belongs to IT-Kajigger's admin access module.";
    }
    if (lower === "system\\currentcontrolset\\control\\securityproviders" && name.toLowerCase() === "securityproviders") {
      return "Like Lsa, the providers this value names are loaded into LSASS, so it cannot be changed here.";
    }
    for (const [key, names] of NEVER_MACHINE_VALUES) if (lower === key && names.includes(name.toLowerCase())) return "This value loads code at sign-in or into every program and cannot be changed here.";
    // Services: the ones never managed are off limits, and how any service starts belongs to Features and services.
    const svc = /^system\\currentcontrolset\\services\\([^\\]+)(\\.*)?$/.exec(lower);
    if (svc) {
      if (NEVER_SERVICES.has(svc[1]!)) return `The agent or another section depends on the service ${segs[3]}, so its key cannot be changed here.`;
      if (!svc[2] && ["start", "delayedautostart"].includes(name.toLowerCase())) return `Use Features and services for ${name}: it sets how services start.`;
    }
  } else if (lower === "software\\classes" || lower.startsWith("software\\classes\\")) {
    return "A user's Software\\Classes cannot be changed here.";
  } else if (lower === "network" || lower.startsWith("network\\")) {
    return "Mapped drives belong to the Mapped drives section.";
  }
  return null;
}

export function registryDataProblem(type: string, data: string, list: string[]): string | null {
  if (type === "sz" || type === "expand_sz") {
    if (data.length > 16384) return "Text is at most 16,384 characters.";
    if (data.includes("\u0000")) return "Text cannot hold a NUL character.";
    return null;
  }
  if (type === "dword") return /^\d+$/.test(data.trim()) && Number(data) <= 4294967295 ? null : "Enter a whole number from 0 to 4,294,967,295.";
  if (type === "qword") return /^\d{1,20}$/.test(data.trim()) && BigInt(data.trim()) <= 18446744073709551615n ? null : "Enter a whole number from 0 to 18,446,744,073,709,551,615.";
  if (type === "multi_sz") {
    if (list.length > 1000) return "A list holds at most 1,000 texts.";
    if (list.some((s) => !s || s.length > 16384 || s.includes("\u0000"))) return "Each text is 1 to 16,384 characters, without NUL.";
    return null;
  }
  if (type === "binary") {
    const h = data.replace(/\s+/g, "");
    if (!/^([0-9a-fA-F]{2})*$/.test(h)) return "Enter hex digits in pairs, such as 01 0a ff.";
    return h.length > 4096 ? "Binary data is at most 2,048 bytes." : null;
  }
  return "Choose a type.";
}

// ---------------------------------------------------------------- time (16.6) and accounts (16.12)

export function ntpServerProblem(s: string): string | null {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return s.split(".").every((x) => Number(x) <= 255) ? null : "Not a valid IPv4 address.";
  if (s.includes(":")) return /^[0-9a-fA-F:.]+$/.test(s) ? null : "Not a valid IPv6 address.";
  if (s.length > 253) return "A host name is at most 253 characters.";
  const ok = s.split(".").every((l) => /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(l));
  return ok ? null : "Enter a host name (ntp.example.com) or an IP address.";
}

export function accountNameProblem(n: string): string | null {
  if (!n || n.length > 20) return "A name is 1 to 20 characters.";
  if (/["/\\[\]:;|=,+*?<>@\u0000-\u001f]/.test(n)) return "A name cannot hold \" / \\ [ ] : ; | = , + * ? < > @.";
  if (/^[. ]+$/.test(n)) return "A name cannot be only dots and spaces.";
  if (["administrator", "guest"].includes(n.toLowerCase())) return "Choose a name other than Administrator or Guest.";
  return null;
}
