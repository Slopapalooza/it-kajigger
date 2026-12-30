// Core: sign-in, the signed-in technician, users and roles, clients, the dashboards, and search.

import { COMPANY, SERVER_VERSION, clients, devices, me, users } from "./base";
import { activities, alerts, jobs, patches, threats } from "./rmm";
import { certificates, contacts, credentials, documents, domains, software, tickets } from "./psa";
import { DemoError, daysAgo, find, get, hoursAgo, list, minutesAgo, newId, notSaved, on, type Ctx } from "../server";
import { WHATS_NEW } from "../../lib/whatsNew";

let signedIn = true;

const OPEN_TICKET = (t: { status: string }) => !["resolved", "closed"].includes(t.status);
const OPEN_ALERT = (a: { status: string }) => a.status !== "resolved";

/** Server updates: past runs for History, with the steps and log the updater reports. One was rolled back. */
function updateRun(id: string, from: string, to: string, started: string, by: string, failed = false) {
  const at = (sec: number) => new Date(new Date(started).getTime() + sec * 1000).toISOString();
  const image = `ghcr.io/slopapalooza/it-kajigger:${to}`;
  const backup = `/opt/kajigger/backups/${started.slice(0, 10).replace(/-/g, "")}-${from}-to-${to}`;
  const log: [number, string][] = [
    [0, `Release ${to} verified (signed, image ${image})`],
    [1, "Database 28.4 MiB, data folder 64.0 MiB; 41.7 GiB free where backups go, 1.1 GiB needed"],
    [1, `Downloading ${image}`],
    [4, `Downloading ghcr.io/slopapalooza/it-kajigger-updater:${to}`],
    [5, "Ready to install; waiting for the server to turn maintenance mode on"],
    [9, `Maintenance mode is on; installing ${to}`],
    [9, "Dumping the database"],
    [10, "Archiving the data folder"],
    [11, `Starting ${image}`],
    ...(failed
      ? ([
        [611, `Version ${to} did not report its database migrations within 10 minutes`],
        [611, "Rolling back: restoring the database and the data folder"],
        [619, `Starting ghcr.io/slopapalooza/it-kajigger:${from}`],
        [625, `Version ${from} is back; health check passed`],
        [626, "rolled_back"],
      ] as [number, string][])
      : ([
        [14, `Version ${to} started; database migrations done`],
        [14, "Health check passed; watching it for 30s"],
        [44, "succeeded"],
      ] as [number, string][])),
  ];
  const step = (name: string, a: number, b: number, state = "done", message?: string) => ({ step: name, state, started_at: at(a), finished_at: at(b), message });
  const end = failed ? 626 : 44;
  return {
    id, from_version: from, to_version: to, state: failed ? "rolled_back" : "succeeded",
    notes_url: `https://github.com/Slopapalooza/it-kajigger/releases/tag/v${to}`, requested_by_name: by,
    started_at: started, install_at: at(9), finished_at: at(end), backup_dir: backup,
    error: failed ? `Version ${to} did not finish starting within 10 minutes. The backup was restored and ${from} is running again.` : "",
    status: {
      state: failed ? "rolled_back" : "succeeded", backup_dir: backup, backup_size: 66_060_288,
      steps: [
        step("verify", 0, 0, "done", `Signed release ${to}`), step("space", 1, 1), step("download", 1, 5),
        step("backup", 9, 11, "done", backup), step("install", 11, 12),
        ...(failed
          ? [step("health", 12, 611, "failed", "No migrations reported within 10 minutes"), step("rollback", 611, 625)]
          : [step("health", 12, 44), step("cleanup", 44, 44)]),
      ],
      log: log.map(([s, text]) => ({ at: at(s), text })),
    },
    agent_import: null,
  };
}

// Every update from 0.1.0 to the demo's release (SERVER_VERSION), newest first: enough for the History card to need a
// second page. The first try at 0.1.2 was rolled back, and the next try an hour later went through.
const releasePatch = Number(SERVER_VERSION.split(".")[2]);
const updateRuns = Array.from({ length: releasePatch }, (_, i) => i).flatMap((i) => {
  const from = releasePatch - 1 - i;
  const days = i < 3 ? [0.12, 0.9, 1.4][i]! : i <= 12 ? i - 1 : 14 + (i - 13) * 7;
  const id = (n: number) => `6c1f0e2d-4b3a-4c5d-9e6f-${String(n).padStart(12, "0")}`;
  if (from !== 1) return [updateRun(id(i + 1), `0.1.${from}`, `0.1.${from + 1}`, daysAgo(days), users[i % 2]!.name)];
  const retried = new Date(new Date(daysAgo(days)).getTime() + 3600_000).toISOString();
  return [updateRun(id(i + 1), "0.1.1", "0.1.2", retried, users[0]!.name), updateRun(id(900), "0.1.1", "0.1.2", daysAgo(days), users[1]!.name, true)];
});

function forClients(ids: number[] | null) {
  const inScope = (r: { client_id?: number | null }) => !ids || (r.client_id != null && ids.includes(r.client_id));
  const dev = devices.filter(inScope);
  const devIds = new Set(dev.map((d) => d.id));
  const onDev = (r: { device_id: number }) => devIds.has(r.device_id);
  return { inScope, dev, onDev };
}

function counts(clientId: number | null) {
  const { inScope, dev, onDev } = forClients(clientId ? [clientId] : null);
  const open = tickets.filter((t) => inScope(t) && OPEN_TICKET(t));
  const health = (h: string) => dev.filter((d) => d.health === h).length;
  const now = Date.now();
  return {
    clients: clients.length,
    contacts: contacts.filter(inScope).length,
    credentials: credentials.filter(inScope).length,
    documents: documents.filter(inScope).length,
    domains: domains.filter(inScope).length,
    certificates: certificates.filter(inScope).length,
    software: software.filter(inScope).length,
    devices: dev.length,
    devices_online: dev.filter((d) => d.online).length,
    devices_pending: 0,
    devices_unhealthy: health("unhealthy"),
    devices_attention: health("attention"),
    devices_unknown: health("unknown"),
    devices_reboot_pending: dev.filter((d) => d.reboot_pending).length,
    devices_isolated: 0,
    servers_offline: dev.filter((d) => d.role === "server" && !d.online).length,
    health_healthy: health("healthy"),
    health_attention: health("attention"),
    health_unhealthy: health("unhealthy"),
    health_unknown: health("unknown"),
    reboot_pending: dev.filter((d) => d.reboot_pending).length,
    isolated: 0,
    in_maintenance: 0,
    open_alerts: alerts.filter((a) => inScope(a) && OPEN_ALERT(a)).length,
    active_threats: threats.filter((t) => onDev(t) && t.status === "active").length,
    os_patches_pending: patches.filter((p) => onDev(p) && p.kind === "os" && ["pending", "approved"].includes(p.status)).length,
    software_patches_pending: patches.filter((p) => onDev(p) && p.kind === "software" && ["pending", "approved"].includes(p.status)).length,
    patches_pending: patches.filter((p) => onDev(p) && ["pending", "approved"].includes(p.status)).length,
    patches_failed: patches.filter((p) => onDev(p) && p.status === "failed").length,
    jobs_running: jobs.filter((j) => onDev(j) && ["queued", "sent", "running"].includes(j.status)).length,
    open_tickets: open.length,
    new_tickets: open.filter((t) => t.status === "new").length,
    unassigned_tickets: open.filter((t) => t.assigned_to == null).length,
    overdue_tickets: open.filter((t) => t.due_at && Date.parse(t.due_at) < now).length,
    expiring: expiring(clientId).length,
  };
}

function expiring(clientId: number | null) {
  const soon = Date.now() + 45 * 86400_000;
  const rows = [
    ...domains.map((d) => ({ kind: "domain", id: d.id, name: d.name, expires_at: d.expires_at, client_id: d.client_id })),
    ...certificates.map((c) => ({ kind: "certificate", id: c.id, name: c.name, expires_at: c.expires_at, client_id: c.client_id })),
    ...software.filter((s) => s.expires_at).map((s) => ({ kind: "software", id: s.id, name: s.name, expires_at: s.expires_at, client_id: s.client_id })),
  ];
  return rows.filter((r) => r.expires_at && Date.parse(r.expires_at) < soon && (!clientId || r.client_id === clientId))
    .sort((a, b) => a.expires_at!.localeCompare(b.expires_at!));
}

const alertRow = (a: (typeof alerts)[number]) => {
  const d = devices.find((x) => x.id === a.device_id);
  return { id: a.id, title: a.title, severity: a.severity, status: a.status, triggered_at: a.triggered_at, device_id: a.device_id ?? null, device_name: d?.hostname ?? null, client_id: a.client_id ?? null, client_name: clients.find((c) => c.id === a.client_id)?.name ?? null };
};

/** Client rows with the counts the server adds to them. */
const clientRows = () => clients.map((c) => ({
  ...c,
  contact_count: contacts.filter((x) => x.client_id === c.id).length,
  open_tickets: tickets.filter((t) => t.client_id === c.id && OPEN_TICKET(t)).length,
  open_alerts: alerts.filter((a) => a.client_id === c.id && OPEN_ALERT(a)).length,
}));

function search(ctx: Ctx) {
  const q = (ctx.query.get("q") ?? "").trim().toLowerCase();
  if (q.length < 2) return { results: [] };
  const hit = (s: string | null | undefined) => (s ?? "").toLowerCase().includes(q);
  const results = [
    ...clients.filter((c) => hit(c.name)).map((c) => ({ type: "client", id: c.id, title: c.name, subtitle: c.type, client_id: c.id })),
    ...devices.filter((d) => hit(d.hostname) || hit(d.last_user)).map((d) => ({ type: "device", id: d.id, title: d.hostname, subtitle: d.client_name, client_id: d.client_id })),
    ...tickets.filter((t) => hit(t.subject) || hit(String(t.number))).map((t) => ({ type: "ticket", id: t.id, title: `#${t.number} ${t.subject}`, subtitle: t.client_name ?? null, client_id: t.client_id })),
    ...contacts.filter((c) => hit(c.name) || hit(c.email)).map((c) => ({ type: "contact", id: c.id, title: c.name, subtitle: c.title ?? null, client_id: c.client_id })),
    ...documents.filter((d) => hit(d.name)).map((d) => ({ type: "document", id: d.id, title: d.name, subtitle: null, client_id: d.client_id ?? null })),
  ];
  return { results: results.slice(0, 25) };
}

/** The server's permission catalog (server/internal/auth/perms.go), in the role editor's order. */
const permissions = [
  {"key": "tickets.view", "group": "Service desk", "label": "View tickets", "help": "Tickets, replies, time, and attachments.", "write": false},
  {"key": "tickets.edit", "group": "Service desk", "label": "Work on tickets", "help": "Create, reply, log time, assign, change status, and merge.", "write": true},
  {"key": "tickets.delete", "group": "Service desk", "label": "Delete tickets", "help": "Remove a ticket with its replies and attachments.", "write": true},
  {"key": "canned_replies.manage", "group": "Service desk", "label": "Manage shared canned replies", "help": "Create, change, and archive the canned replies every technician can insert. Anyone who works on tickets keeps personal ones.", "write": true},
  {"key": "billing.view", "group": "Billing", "label": "View billing", "help": "Invoices, payments, quotes, agreements, unbilled work, and purchases.", "write": false},
  {"key": "billing.edit", "group": "Billing", "label": "Manage billing", "help": "Create and send invoices and quotes, record payments and refunds, manage agreements and purchases.", "write": true},
  {"key": "clients.edit", "group": "Clients", "label": "Manage clients", "help": "Create, edit, and archive clients, and give contacts access to the client portal. Creating clients needs access to all clients.", "write": true},
  {"key": "clients.export", "group": "Clients", "label": "Export clients", "help": "Make and download an encrypted file with everything stored for a client, for its hand-off to another provider. It holds every password, recovery key, document, and file of the client, also those the role does not show otherwise. Every export and download is in the audit log.", "write": true},
  {"key": "docs.view", "group": "Documentation", "label": "View documentation", "help": "Contacts, vendors, knowledge base, files, domains, certificates, and licenses.", "write": false},
  {"key": "docs.edit", "group": "Documentation", "label": "Edit documentation", "help": "Change those records.", "write": true},
  {"key": "credentials.view", "group": "Documentation", "label": "See credentials", "help": "The list of stored credentials, without their secrets.", "write": false},
  {"key": "credentials.reveal", "group": "Documentation", "label": "Reveal secrets", "help": "Show passwords, two-factor codes, notes, and license keys. Every reveal is in the audit log.", "write": true},
  {"key": "credentials.edit", "group": "Documentation", "label": "Edit credentials", "help": "Create, change, and archive stored credentials.", "write": true},
  {"key": "devices.view", "group": "Devices", "label": "View devices", "help": "Devices, alerts, patches, antivirus, software, jobs, backups, and activity.", "write": false},
  {"key": "devices.manage", "group": "Devices", "label": "Manage devices", "help": "Device settings, approval, maintenance mode, alerts, patch approvals, enrollment, and agent updates.", "write": true},
  {"key": "devices.run", "group": "Devices", "label": "Run on devices", "help": "Run scripts and device actions: reboot, scans, software installs.", "write": true},
  {"key": "devices.isolate", "group": "Devices", "label": "Isolate devices", "help": "Lock a device down to IT-Kajigger and its allow list, and release it.", "write": true},
  {"key": "remote.control", "group": "Devices", "label": "Remote control", "help": "Start ITKJ Remote sessions to see and control a device's screen.", "write": true},
  {"key": "remote.support", "group": "Devices", "label": "Give remote support with a code", "help": "Make support codes that let someone run ITKJ Remote Support on a computer IT-Kajigger does not manage, see who is waiting, and connect to them. Every code and every session is in the audit log.", "write": true},
  {"key": "remote.guest", "group": "Devices", "label": "Invite guests to remote control", "help": "Make links that let someone outside the company see or control one device through ITKJ Remote until the link expires. Every link and every session is in the audit log.", "write": true},
  {"key": "ghost.use", "group": "Devices", "label": "Use Ghost Shell", "help": "Open Ghost Shell workspaces: host tools and the terminal.", "write": true},
  {"key": "desktop_preview.view", "group": "Devices", "label": "See desktop previews", "help": "Pictures of the signed-in user's screen on devices whose policy takes them, and Capture now. Viewing is in the audit log.", "write": false},
  {"key": "recovery_keys.reveal", "group": "Devices", "label": "Reveal recovery keys", "help": "Show BitLocker recovery keys.", "write": true},
  {"key": "devices.encrypt", "group": "Devices", "label": "Turn on BitLocker", "help": "Turn on BitLocker drive encryption. The recovery key is stored here before encryption starts.", "write": true},
  {"key": "automation.edit", "group": "Devices", "label": "Edit automation", "help": "Scripts, policies, scheduled tasks, patch rules, and custom fields. These apply across clients.", "write": true, "all_clients": true},
  {"key": "library.edit", "group": "Devices", "label": "Manage the file library", "help": "Upload files and new versions, choose which clients get them, and delete them. Scripts may run these files as SYSTEM on devices.", "write": true, "all_clients": true},
  {"key": "netbox.view", "group": "Infrastructure", "label": "View infrastructure", "help": "Sites, racks, devices, IPAM, and the rest in NetBox.", "write": false},
  {"key": "netbox.edit", "group": "Infrastructure", "label": "Edit infrastructure", "help": "Create, change, and delete NetBox records.", "write": true},
  {"key": "reports.view", "group": "Reports", "label": "Run reports", "help": "Run and export reports for the clients the technician can see.", "write": false},
  {"key": "jit.view", "group": "Admin access", "label": "View admin access", "help": "Requests, leases, rules, the catalog, the blocklist, and the admin access audit trail.", "write": false},
  {"key": "jit.approve", "group": "Admin access", "label": "Approve admin access", "help": "Approve, deny, renew, and revoke administrator access on devices.", "write": true},
  {"key": "jit.technician", "group": "Admin access", "label": "Use Technician Mode and QR sign-in", "help": "Start Technician Mode on a device and approve temporary technician sign-ins.", "write": true},
  {"key": "jit.policy", "group": "Admin access", "label": "Author admin access rules", "help": "Draft and simulate rules and manage the task and application catalog.", "write": true},
  {"key": "jit.publish", "group": "Admin access", "label": "Publish admin access rules", "help": "Review and publish rules. Automatic approval for a whole client or every client needs a second person.", "write": true},
  {"key": "jit.security", "group": "Admin access", "label": "Manage admin access security", "help": "Blocklist, exceptions, guardrails, emergency controls, and accepting a changed device key.", "write": true},
  {"key": "admin", "group": "Administration", "label": "Administrator", "help": "Everything, including technicians, roles, settings, and integrations, on every client.", "write": true, "all_clients": true},
];

const roles = [
  { id: 1, name: "Administrator", description: "Everything, including technicians, roles, settings, and integrations.", permissions: ["admin"], builtin: "admin", level: "admin", users: 1 },
  // The built-in roles as migration 0077_access.sql seeds them, with the permissions added since.
  {
    id: 2, name: "Technician", description: "Works with clients, tickets, documentation, billing, and devices. Cannot change administration settings or delete tickets.",
    permissions: ["tickets.view", "tickets.edit", "canned_replies.manage", "billing.view", "billing.edit", "clients.edit", "docs.view", "docs.edit", "credentials.view", "credentials.reveal", "credentials.edit",
      "devices.view", "devices.manage", "devices.run", "devices.isolate", "remote.control", "remote.guest", "remote.support", "ghost.use", "recovery_keys.reveal", "devices.encrypt", "automation.edit", "netbox.view", "netbox.edit", "reports.view"],
    builtin: "technician", level: "technician", users: 3,
  },
  {
    id: 3, name: "Read-only", description: "Sees what a technician sees but cannot change anything, reveal secrets, or run anything on devices.",
    permissions: ["tickets.view", "billing.view", "docs.view", "credentials.view", "devices.view", "netbox.view", "reports.view"], builtin: "readonly", level: "readonly", users: 0,
  },
];

/** Server updates: this server runs the newest release, whose notes are its What's new entry. */
let checkedAt = minutesAgo(40);
function updateStatus() {
  const notes = WHATS_NEW.find((r) => r.version === SERVER_VERSION)?.items.map((i) => `### ${i.title}\n\n${i.body}`).join("\n\n") ?? "";
  return {
    version: SERVER_VERSION, commit: "demo", release_build: true, key_configured: true,
    config: { enabled: true, channel: "stable", repo: "Slopapalooza/it-kajigger", keep_backups: 3 }, has_token: false, checked_at: checkedAt, check_error: "",
    latest: {
      version: SERVER_VERSION, name: `IT-Kajigger ${SERVER_VERSION}`, notes_url: `https://github.com/Slopapalooza/it-kajigger/releases/tag/v${SERVER_VERSION}`,
      notes, published_at: hoursAgo(4), prerelease: false, agent_builds: 0,
    },
    available: false, can_update: false, blocked_reason: "Updates are not available in the demo.",
    updater: { ok: false, problem: "The demo has no updater." }, run: null, maintenance: null,
  };
}

/** Administration > HTTPS: the first order and a renewal, each with the steps the server logged. */
const HTTPS_NAME = "kajigger.brightline-it.example";
const httpsOrders = ([[2, "renew", 20, "Automatic renewal"], [1, "order", 80, users[0]!.name]] as const).map(([id, kind, days, by]) => {
  const at = (sec: number) => new Date(Date.parse(daysAgo(days)) + sec * 1000).toISOString();
  const validUntil = new Date(Date.parse(daysAgo(days - 90))).toUTCString().replace(/^\w+, (\d+) (\w+) (\d+) (\d+:\d+).*$/, "$2 $1, $3 $4 UTC");
  const fqdn = `_acme-challenge.${HTTPS_NAME}`;
  const log = [
    ...(kind === "order" ? [{ at: at(1), level: "info", text: "Created an ACME account at Let's Encrypt." }] : []),
    { at: at(1), level: "info", text: `Requesting a certificate for ${HTTPS_NAME} from Let's Encrypt (checked with a DNS record).` },
    { at: at(3), level: "info", text: `Added the TXT record ${fqdn} in the zone brightline-it.example` },
    { at: at(21), level: "info", text: "The zone's name servers give out the TXT record." },
    { at: at(27), level: "success", text: `Let's Encrypt issued the certificate (valid until ${validUntil}).` },
    { at: at(28), level: "success", text: "The certificate is saved and the server uses it now." },
  ];
  return {
    id, kind, status: "succeeded", names: [HTTPS_NAME], challenge: "dns-01", ca: "Let's Encrypt", error: "", certificate_id: id,
    started_by: by, created_at: at(0), finished_at: at(28), log,
  };
});

export function register() {
  get("/auth/status", () => ({
    needs_setup: false, setup_code_required: false, setup_closed: false, user: signedIn ? me : null, company_name: COMPANY, logo_url: "", mode: "msp", version: SERVER_VERSION,
    sso: { enabled: false, label: "", password_login: "all" }, maintenance: null,
  }));
  // Any email and password sign in again as the demo administrator.
  on("POST", "/auth/login", () => {
    signedIn = true;
    return { ok: true };
  });
  on("POST", "/auth/logout", () => {
    signedIn = false;
    return { ok: true };
  });
  on("PATCH", "/me", (c) => {
    if (c.body?.name) me.name = String(c.body.name);
    if (c.body?.preferences) me.preferences = { ...me.preferences, ...c.body.preferences };
    return me;
  });
  on("POST", "/me/password", () => { throw notSaved(); });
  on("POST", "/me/totp/:step", () => { throw notSaved(); });
  get("/system/https/problem", () => ({ problem: null }));
  get("/system/https/orders/:id", (c) => find(httpsOrders, c.params.id!, "order"));
  // Administration > HTTPS: switched to https two and a half months ago, renewed since, and everything moved over:
  // the agents and ITKJ Remote's rendezvous server.
  get("/system/https", () => {
    const name = HTTPS_NAME;
    const approved = devices.filter((d) => d.approval === "approved").length;
    const cert = (id: number, issued: number, active: boolean) => ({
      id, source: "acme", names: [name], issuer: "R11", ca: "Let's Encrypt", serial: `04${(id * 0x5b3e9d1).toString(16)}a7c2`,
      not_before: daysAgo(issued), not_after: daysAgo(issued - 90), active, created_at: daysAgo(issued),
      retired_at: active ? null : daysAgo(20), ...(active ? { renew_at: daysAgo(-40) } : {}),
    });
    return {
      config: {
        names: [name], challenge: "dns-01", dns_provider: "cloudflare", ca: "letsencrypt", directory: "", eab_key_id: "",
        email: me.email, profile: "", tos_agreed: true, auto_renew: true, redirect: true, switched_at: daysAgo(80),
        https_only: true, hsts: false,
      },
      has_cloudflare_token: true, has_eab_hmac: false,
      address: { current: `https://${name}`, environment: `http://${name}`, overridden: true, https: true, host: name },
      listener: { tls_listen: ":8443", published_http_port: 80, published_https_port: 443 },
      request: { https: true, direct_tls: true, host: name },
      certificate: cert(2, 20, true), certificates: [cert(2, 20, true), cert(1, 80, false)],
      orders: httpsOrders.map(({ log: _log, ...o }) => o), running_order: null,
      agents: { total: approved, current: approved, other: 0, other_offline: 0, old: 0 },
      remote: { state: "https", at: minutesAgo(3), from: "172.18.0.4", client: "itkj-hbbs/1.1.17", refused: false, recent: true, no_key: false },
      problem: null, integrations: [],
      ca: {
        name: "Let's Encrypt", directory: "https://acme-v02.api.letsencrypt.org/directory",
        test_directory: "https://acme-staging-v02.api.letsencrypt.org/directory", terms_url: "https://letsencrypt.org/repository/",
      },
      ready: "",
    };
  });
  get("/system/update", updateStatus);
  on("POST", "/system/update/check", () => {
    checkedAt = new Date().toISOString();
    return updateStatus();
  });
  get("/system/update/runs", (c) => {
    const items = updateRuns.map(({ status: _s, agent_import: _a, ...r }) => r);
    const offset = Number(c.query.get("offset") ?? 0);
    return { items: items.slice(offset, offset + Number(c.query.get("limit") ?? 50)), total: items.length };
  });
  get("/system/update/runs/:id", (c) => {
    const run = updateRuns.find((r) => r.id === c.params.id);
    if (!run) throw new DemoError(404, "update run not found", "not_found");
    return run;
  });

  get("/users", (c) => list(users, c, { search: ["name", "email"], defaultSort: "name" }));
  get("/users/:id", (c) => find(users, c.params.id!, "user"));
  get("/roles", () => ({ items: roles, total: roles.length, permissions }));

  get("/clients", (c) => list(clientRows(), c, { search: ["name", "abbreviation", "city"], defaultSort: "name" }));
  on("POST", "/clients", (c) => {
    const name = String(c.body?.name ?? "").trim();
    if (!name) throw new DemoError(400, "Validation failed", "validation");
    const row = { ...clients[0]!, ...c.body, id: newId(), name, abbreviation: c.body?.abbreviation ?? null, device_count: 0, devices_online: 0, contact_count: 0, open_tickets: 0, open_alerts: 0, netbox_tenant_id: null, netbox_tenant_slug: null, netbox_tenant_name: null, created_at: new Date().toISOString() };
    clients.push(row);
    return row;
  });
  get("/clients/:id", (c) => find(clientRows(), c.params.id!, "client"));
  on("PATCH", "/clients/:id", (c) => Object.assign(find(clients, c.params.id!, "client"), c.body));
  get("/clients/:id/overview", (c) => {
    const id = Number(c.params.id);
    find(clients, id, "client");
    return {
      counts: counts(id),
      expiring: expiring(id),
      tickets: tickets.filter((t) => t.client_id === id && OPEN_TICKET(t)).sort((a, b) => b.updated_at.localeCompare(a.updated_at)).slice(0, 8)
        .map((t) => ({ id: t.id, number: t.number, subject: t.subject, status: t.status, priority: t.priority, updated_at: t.updated_at, assigned_name: users.find((u) => u.id === t.assigned_to)?.name ?? null })),
      activity: activities.filter((a) => a.client_id === id).slice(0, 15),
    };
  });
  get("/dashboard", () => ({
    counts: counts(null),
    clients: clientRows().map((c) => {
      const dev = devices.filter((d) => d.client_id === c.id);
      return {
        id: c.id, name: c.name, devices: dev.length, unhealthy: dev.filter((d) => d.health === "unhealthy").length, attention: dev.filter((d) => d.health === "attention").length,
        unknown: dev.filter((d) => d.health === "unknown").length, open_alerts: c.open_alerts, open_tickets: c.open_tickets,
      };
    }),
    alerts: alerts.filter(OPEN_ALERT).sort((a, b) => b.triggered_at.localeCompare(a.triggered_at)).slice(0, 10).map(alertRow),
    activity: activities.slice(0, 20),
  }));
  get("/search", search);
  // `kind` matches by prefix, as on the server ("alert" finds "alert.triggered").
  get("/activities", (c) => {
    const kind = c.query.get("kind");
    return list(kind ? activities.filter((a) => a.kind.startsWith(kind)) : activities, c, { search: ["message", "device_name"], filters: ["device_id", "severity"] });
  });
}
