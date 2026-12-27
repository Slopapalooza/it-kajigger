// Automation (scripts and scheduled tasks), reports, and company settings. Policies live in rmm.ts with the device folders.

import { COMPANY, clients, devices, userName } from "./base";
import { tickets } from "./psa";
import { daysAgo, DemoError, find, get, hoursAgo, list, on, unavailable, type Ctx } from "../server";

// ---------------------------------------------------------------- scripts

const script = (id: number, name: string, category: string, description: string, content: string, extra: Record<string, unknown> = {}) => ({
  id, name, description, category, language: "powershell", os: "windows", default_run_as: "system", timeout_seconds: 300, variables: null,
  builtin: false, updated_at: daysAgo(10 + id * 3), updated_by_name: userName(1 + (id % 4)), archived_at: null, runs_30d: (id * 17) % 60, last_run_at: hoursAgo(id * 5),
  created_by_name: userName(1), content, ...extra,
});

const scripts = [
  script(1, "Clear temporary files", "Maintenance", "Deletes files older than a number of days from the Windows and user temp folders.",
    `param([int]$Days = $env:DAYS)\nif (-not $Days) { $Days = 7 }\n$cutoff = (Get-Date).AddDays(-$Days)\n$paths = @("$env:windir\\Temp", "C:\\Users\\*\\AppData\\Local\\Temp")\n$freed = 0\nforeach ($p in $paths) {\n  Get-ChildItem -Path $p -Recurse -Force -ErrorAction SilentlyContinue |\n    Where-Object { -not $_.PSIsContainer -and $_.LastWriteTime -lt $cutoff } |\n    ForEach-Object { $freed += $_.Length; Remove-Item $_.FullName -Force -ErrorAction SilentlyContinue }\n}\n"Freed {0:N1} MB" -f ($freed / 1MB)\n`,
    { variables: [{ name: "DAYS", label: "Older than (days)", type: "integer", default: "7", required: false }] }),
  script(2, "Restart the print spooler", "Printing", "Stops the spooler, clears stuck jobs, and starts it again.",
    `Stop-Service -Name Spooler -Force\nRemove-Item "$env:windir\\System32\\spool\\PRINTERS\\*" -Force -ErrorAction SilentlyContinue\nStart-Service -Name Spooler\nGet-Service Spooler | Select-Object Status, Name\n`),
  script(3, "Flush DNS and renew the address", "Network", "Clears the DNS cache and renews DHCP leases on every adapter.",
    `ipconfig /flushdns\nipconfig /release | Out-Null\nipconfig /renew | Out-Null\nGet-NetIPConfiguration | Select-Object InterfaceAlias, IPv4Address, DNSServer\n`),
  script(4, "Check disk health", "Hardware", "Reports SMART status and free space for every fixed disk.",
    `Get-PhysicalDisk | Select-Object FriendlyName, HealthStatus, OperationalStatus, @{n='SizeGB';e={[math]::Round($_.Size/1GB)}}\nGet-Volume | Where-Object DriveType -eq 'Fixed' |\n  Select-Object DriveLetter, FileSystemLabel, @{n='FreeGB';e={[math]::Round($_.SizeRemaining/1GB,1)}}\n`),
  script(5, "List local administrators", "Security", "Lists members of the local Administrators group, for access reviews.",
    `Get-LocalGroupMember -Group Administrators | Select-Object Name, ObjectClass, PrincipalSource\n`),
  script(6, "Reset Windows Update components", "Patching", "Stops the update services, renames the download cache, and starts them again.",
    `$services = 'wuauserv','bits','cryptsvc'\nStop-Service $services -Force\nRename-Item "$env:windir\\SoftwareDistribution" "SoftwareDistribution.old-$(Get-Date -f yyyyMMdd)" -ErrorAction SilentlyContinue\nStart-Service $services\n"Windows Update components reset."\n`,
    { timeout_seconds: 900 }),
  script(7, "Map the shared drives", "Users", "Maps the office file shares for the signed-in user.",
    `New-PSDrive -Name S -PSProvider FileSystem -Root "\\\\$env:USERDNSDOMAIN\\shared" -Persist -Scope Global\n`,
    { default_run_as: "user" }),
  // Names a file from the file library (library.ts): the agent checks it and passes its path.
  script(8, "Install a package from the library", "Software", "Installs an .msi or .exe from the file library, quietly.",
    `$file = $env:INSTALLER\nif ($file -like "*.msi") {\n  $p = Start-Process msiexec.exe -ArgumentList "/i \`"$file\`" $env:ARGS" -Wait -PassThru\n} else {\n  $p = Start-Process $file -ArgumentList $env:ARGS -Wait -PassThru\n}\n"Exit code: $($p.ExitCode)"\nexit $p.ExitCode\n`,
    { timeout_seconds: 1800, variables: [
      { name: "INSTALLER", label: "Installer", type: "file", default: "2", required: true },
      { name: "ARGS", label: "Arguments", type: "string", default: "/quiet /norestart", required: false },
    ] }),
];

const tasks = [
  { id: 1, name: "Weekly temp cleanup", script_id: 1, targets: { all: true }, schedule: { type: "weekly", days: [0], time: "03:00" }, run_as: "system", variables: { DAYS: "14" }, enabled: true, last_run_at: daysAgo(4) },
  { id: 2, name: "Monthly disk health check", script_id: 4, targets: { client_ids: [1, 3] }, schedule: { type: "monthly", day_of_month: 1, time: "06:00" }, run_as: "system", variables: null, enabled: true, last_run_at: daysAgo(10) },
  { id: 3, name: "Quarterly administrator review", script_id: 5, targets: { client_ids: [2] }, schedule: { type: "monthly", day_of_month: 15, time: "07:30" }, run_as: "system", variables: null, enabled: false, last_run_at: daysAgo(57) },
  { id: 4, name: "Label printer driver for dispatch", script_id: 8, targets: { client_ids: [3] }, schedule: { type: "onboarding" }, run_as: "system", variables: { INSTALLER: "2" }, enabled: true, last_run_at: daysAgo(9) },
].map((t) => ({ ...t, script_name: scripts.find((s) => s.id === t.script_id)?.name ?? null }));

// ---------------------------------------------------------------- reports

const reportCatalog = [
  { key: "devices", title: "Device health", description: "Devices, health, patch compliance, and open alerts.", category: "Devices", groups: [{ value: "client", label: "Client" }, { value: "os", label: "Operating system" }, { value: "role", label: "Role" }], dated: false, needs_client: false },
  { key: "compliance", title: "Security compliance", description: "Whether each device meets the security requirements: encryption, firewall, antivirus, updates, Windows version, and configurations. For audits and cyber insurance.", category: "Devices", groups: [{ value: "device", label: "Device" }, { value: "client", label: "Client" }, { value: "check", label: "Requirement" }], dated: false, needs_client: false },
  { key: "tickets", title: "Service desk", description: "Tickets opened and resolved, and how many are still open.", category: "Service desk", groups: [{ value: "client", label: "Client" }, { value: "priority", label: "Priority" }], dated: true, needs_client: false },
];

function devicesReport(ctx: Ctx) {
  const group = ctx.query.get("group") || "client";
  const cid = ctx.query.get("client_id");
  const keyOf = (d: (typeof devices)[number]) => (group === "os" ? d.os_name ?? "Unknown" : group === "role" ? (d.role === "server" ? "Server" : "Workstation") : d.client_name);
  const groups = new Map<string, typeof devices>();
  for (const d of devices.filter((x) => !cid || String(x.client_id) === cid)) groups.set(keyOf(d), [...(groups.get(keyOf(d)) ?? []), d]);
  const rows = [...groups.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([name, ds]) => ({
    name, devices: ds.length, online: ds.filter((d) => d.online).length, offline_7d: 0, unhealthy: ds.filter((d) => d.health === "unhealthy").length,
    attention: ds.filter((d) => d.health === "attention").length,
    compliance: Math.round((100 * ds.filter((d) => !d.patch_summary.failed).length) / ds.length), patch_unknown: 0, // the demo's devices all scanned lately
    patches_failed: ds.reduce((n, d) => n + d.patch_summary.failed, 0), reboot_pending: ds.filter((d) => d.reboot_pending).length, open_alerts: ds.reduce((n, d) => n + d.open_alerts, 0),
  }));
  const sum = (k: keyof (typeof rows)[number]) => rows.reduce((n, r) => n + Number(r[k]), 0);
  const total = sum("devices");
  return {
    key: "devices", title: "Device health", group,
    columns: [
      { key: "name", label: group === "os" ? "Operating system" : group === "role" ? "Role" : "Client", kind: "text" }, { key: "devices", label: "Devices", kind: "number" },
      { key: "online", label: "Online", kind: "number" }, { key: "unhealthy", label: "Unhealthy", kind: "number" }, { key: "attention", label: "Needs attention", kind: "number" },
      { key: "compliance", label: "Patch compliance", kind: "percent" }, { key: "patch_unknown", label: "Updates not known", kind: "number" }, { key: "patches_failed", label: "Patches failed", kind: "number" },
      { key: "reboot_pending", label: "Restart pending", kind: "number" }, { key: "open_alerts", label: "Open alerts", kind: "number" },
    ],
    rows,
    totals: { name: "Total", devices: total, online: sum("online"), unhealthy: sum("unhealthy"), attention: sum("attention"), compliance: total ? Math.round(rows.reduce((n, r) => n + r.compliance * r.devices, 0) / total) : 0, patch_unknown: 0, patches_failed: sum("patches_failed"), reboot_pending: sum("reboot_pending"), open_alerts: sum("open_alerts") },
    notes: [],
  };
}

function ticketsReport(ctx: Ctx) {
  const group = ctx.query.get("group") || "client";
  const cid = ctx.query.get("client_id");
  const keyOf = (t: (typeof tickets)[number]) => (group === "priority" ? t.priority : t.client_name);
  const groups = new Map<string, typeof tickets>();
  for (const t of tickets.filter((x) => !cid || String(x.client_id) === cid)) groups.set(keyOf(t), [...(groups.get(keyOf(t)) ?? []), t]);
  const rows = [...groups.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([name, ts]) => ({
    name, opened: ts.length, resolved: ts.filter((t) => ["resolved", "closed"].includes(t.status)).length, open: ts.filter((t) => !["resolved", "closed"].includes(t.status)).length,
  }));
  const sum = (k: "opened" | "resolved" | "open") => rows.reduce((n, r) => n + r[k], 0);
  return {
    key: "tickets", title: "Service desk", group, from: ctx.query.get("from") ?? undefined, to: ctx.query.get("to") ?? undefined,
    columns: [{ key: "name", label: group === "priority" ? "Priority" : "Client", kind: "text" }, { key: "opened", label: "Opened", kind: "number" }, { key: "resolved", label: "Resolved", kind: "number" }, { key: "open", label: "Open now", kind: "number" }],
    rows, totals: { name: "Total", opened: sum("opened"), resolved: sum("resolved"), open: sum("open") }, notes: [],
  };
}

/** Chocolatey packages (Administration): part of the server's built-in list, the packages the demo's devices use among
 * them, and one an administrator removed from the list. Changes are kept for the visit. */
type ChocoEntry = { id: number; package_id: string; name: string; category: string | null; installed_as: string[]; hidden: boolean };
const chocoCatalog: ChocoEntry[] = ([
  ["googlechrome", "Google Chrome", "Browsers"], ["firefox", "Mozilla Firefox", "Browsers"], ["microsoft-edge", "Microsoft Edge", "Browsers"],
  ["adobereader", "Adobe Acrobat Reader DC", "Documents", ["Adobe Acrobat Reader*"]], ["sumatrapdf", "Sumatra PDF", "Documents", ["SumatraPDF"]],
  ["libreoffice-fresh", "LibreOffice Fresh", "Documents"],
  ["office365business", "Microsoft 365 Apps for business", "Office and collaboration"],
  ["microsoft-teams-new-bootstrapper", "Microsoft Teams (new, machine-wide)", "Office and collaboration", ["Microsoft Teams", "MSTeams"]],
  ["zoom", "Zoom Workplace", "Office and collaboration", ["Zoom"]], ["onedrive", "Microsoft OneDrive", "Office and collaboration"],
  ["7zip", "7-Zip", "Utilities"], ["winrar", "WinRAR", "Utilities"], ["notepadplusplus", "Notepad++", "Utilities"], ["treesizefree", "TreeSize Free", "Utilities"],
  ["vlc", "VLC media player", "Media and graphics"], ["paint.net", "Paint.NET", "Media and graphics"],
  ["vcredist140", "Microsoft Visual C++ Redistributable 2015 and later", "Runtimes", ["Microsoft Visual C++ 2015*"]],
  ["dotnet-8.0-desktopruntime", "Microsoft .NET 8.0 Desktop Runtime", "Runtimes"],
  ["powershell-core", "PowerShell 7", "IT tools", ["PowerShell 7*"]], ["putty", "PuTTY", "IT tools"], ["winscp", "WinSCP", "IT tools"],
  ["sysinternals", "Sysinternals Suite", "IT tools"],
  ["dellcommandupdate", "Dell Command | Update", "Hardware vendors", ["Dell Command | Update*"]],
  ["lenovo-thinkvantage-system-update", "Lenovo System Update", "Hardware vendors"],
] as [string, string, string, string[]?][]).map(([package_id, name, category, installed_as], i) => ({
  id: i + 1, package_id, name, category, installed_as: installed_as ?? [], hidden: package_id === "winrar",
}));
let nextChoco = chocoCatalog.length + 1;
function chocoEntry(body: Record<string, unknown>, target?: ChocoEntry): ChocoEntry {
  const pkg = String(body.package_id ?? target?.package_id ?? "").trim();
  const name = String(body.name ?? target?.name ?? "").trim();
  if (!pkg) throw new DemoError(400, "package_id is required", "bad_request");
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(pkg)) throw new DemoError(400, "package_id is a Chocolatey package ID: letters, digits, dots, dashes, and underscores", "bad_request");
  if (!name) throw new DemoError(400, "name is required", "bad_request");
  if (chocoCatalog.some((e) => e !== target && e.package_id.toLowerCase() === pkg.toLowerCase())) throw new DemoError(409, "that package is already in the list", "conflict");
  return {
    id: target?.id ?? nextChoco++, package_id: pkg, name, category: body.category !== undefined ? (String(body.category ?? "").trim() || null) : target?.category ?? null,
    installed_as: Array.isArray(body.installed_as) ? body.installed_as.map(String).filter(Boolean) : target?.installed_as ?? [],
    hidden: body.hidden !== undefined ? body.hidden === true : target?.hidden ?? false,
  };
}

/** Update agents automatically (Agent updates); kept for the visit. Every demo build has its rollout already. */
let autoRollout = "off";
let keepBuilds = 3;
let pauseOnFailures = true;
let maxFailures = 2;

/** Chocolatey for Business (Chocolatey packages); kept for the visit. A license file is read for what it says. */
const chocoBusiness: { license: { id: string; name: string; type: string; expires: string | null } | null; license_unreadable: boolean; problem: string | null; sources: { name: string; url: string; priority: number; username: string; has_password: boolean }[]; community: boolean } = {
  license: null, license_unreadable: false, problem: null, sources: [], community: true,
};

export function register() {
  get("/rmm/choco/catalog", (c) => list(chocoCatalog, c, { search: ["package_id", "name", "category"] }));
  on("POST", "/rmm/choco/catalog", (c) => {
    const e = chocoEntry((c.body ?? {}) as Record<string, unknown>);
    chocoCatalog.push(e);
    return e;
  });
  on("POST", "/rmm/choco/catalog/bulk", (c) => {
    const ids = ((c.body?.ids ?? []) as unknown[]).map(Number);
    const hidden = c.body?.hidden === true;
    const changing = chocoCatalog.filter((e) => ids.includes(e.id) && e.hidden !== hidden);
    for (const e of changing) e.hidden = hidden;
    return { changed: changing.length };
  });
  on("PATCH", "/rmm/choco/catalog/:id", (c) => {
    const e = find(chocoCatalog, c.params.id!, "Chocolatey package");
    return Object.assign(e, chocoEntry((c.body ?? {}) as Record<string, unknown>, e));
  });
  on("DELETE", "/rmm/choco/catalog/:id", (c) => {
    const e = find(chocoCatalog, c.params.id!, "Chocolatey package");
    chocoCatalog.splice(chocoCatalog.indexOf(e), 1);
    return { ok: true };
  });
  get("/rmm/choco/business", () => chocoBusiness);
  on("PUT", "/rmm/choco/business", (c) => {
    const body = (c.body ?? {}) as { sources?: { name: string; url: string; priority?: number; username?: string; password?: string }[]; community?: boolean };
    const had = new Map(chocoBusiness.sources.map((s) => [s.name.toLowerCase(), s.has_password]));
    chocoBusiness.sources = (body.sources ?? []).map((s) => ({
      name: s.name, url: s.url, priority: s.priority ?? 0, username: s.username ?? "",
      has_password: s.password === undefined ? !!had.get(s.name.toLowerCase()) : s.password !== "",
    }));
    chocoBusiness.community = body.community !== false;
    return { sources: chocoBusiness.sources, community: chocoBusiness.community };
  });
  on("PUT", "/rmm/choco/business/license", (c) => {
    const text = String((c.body as { license?: string } | null)?.license ?? "");
    if (!/<license[\s>]/.test(text) || !/<Signature[\s>]/.test(text)) throw new DemoError(400, "that is not a Chocolatey license file (chocolatey.license.xml): it has no signature", "bad_request");
    const attr = (n: string) => text.match(new RegExp(`${n}="([^"]*)"`))?.[1] ?? "";
    chocoBusiness.license = { id: attr("id"), name: text.match(/<name>([^<]*)<\/name>/)?.[1]?.trim() ?? "", type: attr("type"), expires: attr("expiration") ? `${attr("expiration").slice(0, 10)}T00:00:00Z` : null };
    return chocoBusiness.license;
  });
  on("DELETE", "/rmm/choco/business/license", () => {
    chocoBusiness.license = null;
    return { ok: true };
  });
  get("/rmm/agent-updates/settings", () => ({ auto_rollout: autoRollout, keep_builds: keepBuilds, pause_on_failures: pauseOnFailures, max_failures: maxFailures }));
  on("PUT", "/rmm/agent-updates/settings", (c) => {
    const body = (c.body ?? {}) as { auto_rollout?: string; keep_builds?: number; pause_on_failures?: boolean; max_failures?: number };
    if (body.auto_rollout === undefined && body.keep_builds === undefined && body.pause_on_failures === undefined && body.max_failures === undefined) {
      throw new DemoError(400, "nothing to change: send auto_rollout, keep_builds, pause_on_failures, or max_failures", "bad_request");
    }
    if (body.auto_rollout !== undefined && !["off", "pilot", "all"].includes(body.auto_rollout)) throw new DemoError(400, "auto_rollout must be off, pilot, or all", "bad_request");
    if (body.keep_builds !== undefined && !(Number.isInteger(body.keep_builds) && body.keep_builds >= 0 && body.keep_builds <= 100)) {
      throw new DemoError(400, "keep_builds must be 0 (keep every build) or 1 to 100", "bad_request");
    }
    if (body.max_failures !== undefined && !(Number.isInteger(body.max_failures) && body.max_failures >= 1 && body.max_failures <= 1000)) {
      throw new DemoError(400, "the failure limit must be between 1 and 1000", "bad_request");
    }
    if (body.auto_rollout !== undefined) autoRollout = body.auto_rollout;
    if (body.pause_on_failures !== undefined) pauseOnFailures = body.pause_on_failures;
    if (body.max_failures !== undefined) maxFailures = body.max_failures;
    if (body.keep_builds !== undefined) keepBuilds = body.keep_builds;
    // The demo has two builds, so a lower number deletes nothing.
    return { auto_rollout: autoRollout, keep_builds: keepBuilds, pause_on_failures: pauseOnFailures, max_failures: maxFailures, started: [], deleted: [] };
  });
  get("/rmm/scripts", (c) => {
    const lang = c.query.get("language");
    return list(scripts.filter((s) => (!lang || s.language === lang) && (c.query.get("archived") === "1") === !!s.archived_at), c, { search: ["name", "description", "category"], filters: ["category"], defaultSort: "name" });
  });
  get("/rmm/scripts/:id", (c) => find(scripts, c.params.id!, "script"));
  get("/rmm/scripts/:id/versions", () => ({ items: [], total: 0 }));
  on("POST", "/rmm/devices/:id/run", () => { throw unavailable("Running scripts"); });
  on("POST", "/rmm/devices/bulk", () => { throw unavailable("Running actions on devices"); });

  get("/rmm/tasks", (c) => list(tasks, c, { defaultSort: "name" }));
  get("/rmm/tasks/:id", (c) => find(tasks, c.params.id!, "task"));

  get("/reports", () => ({ items: reportCatalog, total: reportCatalog.length }));
  get("/reports/devices", devicesReport);
  get("/reports/tickets", ticketsReport);

  // The client portal is closed (Administration > Client portal), so /portal says so.
  get("/portal/status", () => ({ enabled: false, title: `${COMPANY} support`, welcome: "", logo_url: "", user: null }));
  get("/settings/company", () => ({ name: COMPANY, phone: "(720) 555-0100", email: "help@brightline-it.example", website: "https://brightline-it.example", address: "1450 Wynkoop St, Suite 200, Denver, CO 80202", timezone: "America/Denver" }));
  // MSP mode with several clients, so switching to single company mode is blocked until the others are archived.
  get("/settings/mode", () => ({ mode: "msp", company_client_id: 0, company_name: null, active_clients: clients.length, billing_records: 61 }));
  get("/settings/:key", () => ({}));
}
