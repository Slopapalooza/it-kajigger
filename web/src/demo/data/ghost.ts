// Ghost Shell routes for the demo: who may open a workspace on which device, the workspaces themselves, every panel
// call, the record of changes, and the terminal. The pretend computers behind the panels are in ghost-host.ts and the
// terminal in ghost-shell.ts. Two other technicians' workspaces are seeded so the RMM > Ghost Shell list has history.

import { clients, devices, userName, type DemoDevice } from "./base";
import { tickets } from "./psa";
import { activities, ghostPolicyOf } from "./rmm";
import { DemoError, find, get, on, type Ctx } from "../server";
import {
  channelsOf, controlService, eventXml, findEvent, findService, hostFor, jobControl, killProcess, queryEvents, readJobs, readPanelPrinters, readProcesses,
  readServices, readUserJobs, restartSpooler, setStartup, spoolerOf, userJobControl, type Outcome,
} from "./ghost-host";
import { closeTerm, startTerm, termInput, termOutput, type Term } from "./ghost-shell";
import { describeRegistry, registryChange, registryRead, registryRefusal, REGISTRY_CHANGES } from "./ghost-registry";
import { describeFiles, filesChange, filesRead, filesRefusal, FILES_CHANGES, startDownload, startUpload, stageUpload, takeDownload } from "./ghost-files";
import { describeEmpty, dropScan, emptyLeft, emptyPlace, isSpaceRead, spaceRead, spaceRefusal } from "./ghost-space";

type Panel = "events" | "services" | "printers" | "processes" | "registry" | "files";
type WsRow = {
  id: number; device_id: number; user_id: number; ticket_id: number | null; purpose: string | null; read: Panel[]; write: Panel[]; terminal: "system" | null;
  state: "ready" | "closed"; generation: number; created: number; expires: number; closed: number | null; close_reason: string | null; closed_by: number | null;
};
type OpRow = {
  op_id: string; ws_id: number; operation: string; summary: string; status: string; error: string | null; result: unknown; expect: unknown; created_at: string;
  finished_at: string | null; technician: string | null;
};

const ME = 1;
const workspaces: WsRow[] = [];
const operations: OpRow[] = [];
const terms = new Map<string, Term>();
const switches = { host_tools: true, terminal: true };
let nextWs = 300;

const byName = (name: string) => devices.find((d) => d.hostname === name)!;
const ticketBySubject = (s: string) => tickets.find((t) => t.subject.startsWith(s)) ?? null;

// Seeds: Jordan has a workspace open on a Bluewater server right now; Priya and Marcus closed theirs earlier.
function seed(device: DemoDevice, user: number, ticket: string | null, purpose: string, startedHoursAgo: number, closed?: { hoursAgo: number; reason: string; by?: number }) {
  const pol = ghostPolicyOf(device).policy;
  const created = Date.now() - startedHoursAgo * 3600_000;
  workspaces.push({
    id: nextWs++, device_id: device.id, user_id: user, ticket_id: ticket ? ticketBySubject(ticket)?.id ?? null : null, purpose,
    read: pol.read as Panel[], write: pol.write as Panel[], terminal: pol.terminal === "system" ? "system" : null, state: closed ? "closed" : "ready", generation: 1,
    created, expires: created + pol.hours * 3600_000, closed: closed ? Date.now() - closed.hoursAgo * 3600_000 : null, close_reason: closed?.reason ?? null,
    closed_by: closed?.by ?? null,
  });
}
seed(byName("HVD-WS-101"), 2, "Monthly updates failed on hygiene room PC", "Clearing the update cache and retrying the cumulative update", 27, { hoursAgo: 26.2, reason: "ended by Priya Shah", by: 2 });
seed(byName("SRA-FS01"), 3, "File server almost out of space", "Finding what filled the D: drive", 7, { hoursAgo: 3, reason: "expired" });
seed(byName("SRA-DC01"), 3, null, "Checking replication after the patch window", 50, { hoursAgo: 49.1, reason: "ended by Marcus Lee", by: 3 });
seed(byName("BWL-APP01"), 4, null, "Watching the dispatch board service during the carrier cutover", 0.6);

function expireOld() {
  for (const w of workspaces) {
    if (w.state !== "closed" && Date.now() >= w.expires) Object.assign(w, { state: "closed", closed: w.expires, close_reason: "expired" });
  }
}

function view(w: WsRow) {
  expireOld();
  const d = find(devices, w.device_id, "device");
  const t = w.ticket_id ? tickets.find((x) => x.id === w.ticket_id) ?? null : null;
  const iso = (ms: number | null) => (ms == null ? null : new Date(ms).toISOString());
  return {
    id: w.id, device_id: d.id, device_name: d.hostname, client_id: d.client_id, client_name: d.client_name, os: `${d.os_name} ${d.os_version}`,
    last_user: d.role === "server" ? null : d.last_user, role: d.role, user_id: w.user_id, technician: userName(w.user_id) ?? "Unknown",
    ticket_id: w.ticket_id, ticket_number: t?.number ?? null, ticket_subject: t?.subject ?? null, purpose: w.purpose, read: w.read, write: w.write,
    terminal: switches.terminal ? w.terminal : null, state: w.state, error: null, generation: w.generation, expires_at: iso(w.expires)!,
    seconds_left: Math.max(0, Math.floor((w.expires - Date.now()) / 1000)), created_at: iso(w.created)!, ready_at: iso(w.created + 1200), closed_at: iso(w.closed),
    close_reason: w.close_reason, closed_by_name: w.closed_by ? userName(w.closed_by) : null, online: d.online, user_context: true, files_supported: true, files_tree_supported: true, files_scan_supported: true, files_create_supported: true, is_mine: w.user_id === ME,
  };
}

const openOn = (deviceId: number) => { expireOld(); return workspaces.find((w) => w.device_id === deviceId && w.state !== "closed") ?? null; };
const wsById = (id: string) => {
  const w = workspaces.find((x) => x.id === Number(id));
  if (!w) throw new DemoError(404, "workspace not found", "not_found");
  return w;
};
const mine = (w: WsRow) => {
  if (w.user_id !== ME) throw new DemoError(403, "only the technician who opened this workspace works in it", "forbidden");
  if (w.state === "closed") throw new DemoError(409, "this workspace is closed", "ControlExpired");
  return w;
};

function logActivity(d: DemoDevice, kind: string, severity: string, message: string) {
  activities.unshift({
    id: Math.max(0, ...activities.map((a) => a.id)) + 1, ts: new Date().toISOString(), kind, severity, message, device_id: d.id, device_name: d.hostname,
    client_id: d.client_id, client_name: clients.find((c) => c.id === d.client_id)?.name ?? null, user_name: userName(ME), data: null,
  });
}

function close(w: WsRow, reason: string, by: number | null) {
  Object.assign(w, { state: "closed", closed: Date.now(), close_reason: reason, closed_by: by });
  dropScan(w.id);
  for (const t of terms.values()) if (t.wsId === w.id) closeTerm(t, "closed", "The workspace ended, so the terminal stopped.");
}

// ---------------------------------------------------------------- panel calls

const opSeq = { n: 0 };
const opId = () => `op_${Date.now().toString(36)}${(++opSeq.n).toString(36).padStart(3, "0")}${Math.random().toString(36).slice(2, 8)}`;

function describe(op: string, params: Record<string, any>, expect: Record<string, any> | null): string {
  switch (op) {
    case "services.control": {
      const n = params.name;
      return params.action === "set_startup" ? `Set the startup type of service ${n} to ${params.startup}` : params.action === "start" ? `Start service ${n}` : params.action === "stop" ? `Stop service ${n}` : `Restart service ${n}`;
    }
    case "printers.job_control": {
      const verb = ({ cancel: "Cancel", pause: "Pause", resume: "Resume", restart: "Restart" } as Record<string, string>)[params.action] ?? "Change";
      // A printer a user connected for themselves: the change goes through their tray helper.
      return `${verb} job ${params.job_id} on ${params.printer}${params.user ? ` (${params.user}'s printer)` : ""}`;
    }
    case "printers.restart_spooler": return "Restart the print spooler";
    case "processes.kill": return `End process ${params.pid}${expect?.name ? ` (${expect.name})` : ""}`;
    default: return op.startsWith("registry.") ? describeRegistry(op, params, expect) : op === "files.empty" ? describeEmpty(params) : op.startsWith("files.") ? describeFiles(op, params, expect) : op;
  }
}

const panelOf = (op: string) => op.split(".")[0] as Panel;
const isChange = (op: string) => ["services.control", "printers.job_control", "printers.restart_spooler", "processes.kill"].includes(op) || REGISTRY_CHANGES.includes(op) || FILES_CHANGES.includes(op);

/** The change itself, after the check that the state is still what the technician saw. */
function change(d: DemoDevice, op: string, p: Record<string, any>, expect: Record<string, any> | null, run?: { wsId: number; opId: string }): Outcome | Promise<Outcome> {
  if (op.startsWith("registry.")) return registryChange(d, op, p, expect);
  if (op === "files.empty") return emptyPlace(d, p, expect, run);
  if (op.startsWith("files.")) return filesChange(d, op, p, expect, run);
  const h = hostFor(d);
  if (op === "services.control") {
    const s = findService(h, String(p.name ?? ""));
    if (!s) return { status: "failed", error: `There is no service named ${p.name} on this computer.`, result: null };
    if (expect && (expect.status !== s.status || (expect.pid ?? null) !== s.pid || (expect.start_type ?? null) !== s.start_type)) {
      return { status: "stale", error: null, result: { actual: { status: s.status, start_type: s.start_type, pid: s.pid } } };
    }
    if (p.action === "set_startup") return setStartup(s, p.startup);
    return controlService(h, s, p.action);
  }
  if (op === "processes.kill") {
    const proc = h.procs.find((x) => x.pid === Number(p.pid));
    const moved = (k: "name" | "started_at") => expect != null && k in expect && expect[k] !== proc?.[k];
    if (proc && (moved("name") || moved("started_at"))) {
      return { status: "stale", error: null, result: { actual: { name: proc.name, started_at: proc.started_at } } };
    }
    return killProcess(h, Number(p.pid));
  }
  if (op === "printers.restart_spooler") {
    const sp = spoolerOf(h);
    if (expect && "pid" in expect && (expect.pid ?? null) !== sp.pid) return { status: "stale", error: null, result: { actual: { pid: sp.pid, status: sp.status } } };
    return restartSpooler(h);
  }
  if (op === "printers.job_control") {
    // With user_sid the printer is one that user connected for themselves, and their tray helper makes the change.
    const sid = p.user_sid ? String(p.user_sid) : null;
    if (expect) {
      const queue = sid ? readUserJobs(h, String(p.printer), sid) : readJobs(h, String(p.printer));
      const job = queue.result as { jobs: { id: number; document: string; submitted: string | null }[] } | null;
      const j = job?.jobs.find((x) => x.id === Number(p.job_id));
      if (j && (j.document !== expect.document || j.submitted !== expect.submitted)) return { status: "stale", error: null, result: { actual: { document: j.document, submitted: j.submitted } } };
    }
    return sid
      ? userJobControl(h, String(p.printer), sid, Number(p.job_id), String(p.action))
      : jobControl(h, String(p.printer), Number(p.job_id), String(p.action));
  }
  return { status: "failed", error: `The agent does not know the operation ${op}.`, result: null };
}

/** A read, answered at once from the pretend computer. */
function read(d: DemoDevice, op: string, p: Record<string, any>): Outcome {
  const h = hostFor(d);
  switch (op) {
    case "services.list": return { status: "ok", error: null, result: { services: readServices(h) } };
    case "processes.list": return { status: "ok", error: null, result: { processes: readProcesses(h) } };
    case "printers.list": return { status: "ok", error: null, result: readPanelPrinters(h) };
    case "printers.jobs": return p.user_sid ? readUserJobs(h, String(p.printer ?? ""), String(p.user_sid)) : readJobs(h, String(p.printer ?? ""));
    case "events.channels": return { status: "ok", error: null, result: { channels: channelsOf(h) } };
    case "events.query": return { status: "ok", error: null, result: queryEvents(h, p) };
    case "events.detail": {
      const e = findEvent(h, String(p.channel), Number(p.record_id));
      if (!e) return { status: "failed", error: "The event is no longer in the log.", result: null };
      return { status: "ok", error: null, result: { xml: eventXml(e), message: e.message } };
    }
    default: return { status: "failed", error: `The agent does not know the operation ${op}.`, result: null };
  }
}

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function call(c: Ctx) {
  const w = mine(wsById(c.params.id!));
  const d = find(devices, w.device_id, "device");
  const op = String(c.body?.operation ?? "");
  const params = (c.body?.params ?? {}) as Record<string, any>;
  const expect = (c.body?.expect ?? null) as Record<string, any> | null;
  const panel = panelOf(op);
  if (!w.read.includes(panel)) throw new DemoError(403, `the ${panel} panel is not allowed in this workspace`, "PolicyDenied");
  if (!switches.host_tools) throw new DemoError(409, "an administrator has turned Ghost Shell off", "PolicyDenied");
  // Paths the agent would refuse, and transfers, never reach the device through /call.
  if (panel === "files") (isSpaceRead(op) || op === "files.empty" ? spaceRefusal : filesRefusal)(op, params);
  if (!isChange(op)) {
    // Reading the event log takes the agent a moment; the rest is quick.
    await wait(op.startsWith("events.") ? 250 + Math.random() * 350 : 120 + Math.random() * 200);
    if (panel === "registry") return { ...(await registryRead(d, w.id, op, params)), op_id: null };
    if (isSpaceRead(op)) return { ...spaceRead(d, op, params, w.id), op_id: null };
    if (panel === "files") return { ...(await filesRead(d, op, params, w.id)), op_id: null };
    return { ...read(d, op, params), op_id: null };
  }
  if (!w.write.includes(panel)) throw new DemoError(403, `the ${panel} panel is read-only in this workspace`, "PolicyDenied");
  // The server refuses a registry write that would store a secret before anything is recorded.
  const refusal = panel === "registry" ? registryRefusal(op, params, true) : null;
  if (refusal) throw new DemoError(403, refusal, "forbidden");
  return record(w, d, op, params, expect, describe(op, params, expect));
}

/** A change: recorded first, then made on the pretend computer, then logged. */
async function record(w: WsRow, d: DemoDevice, op: string, params: Record<string, any>, expect: Record<string, any> | null, summary: string) {
  const row: OpRow = {
    op_id: opId(), ws_id: w.id, operation: op, summary, status: "running", error: null, result: null, expect, created_at: new Date().toISOString(), finished_at: null,
    technician: userName(ME),
  };
  operations.unshift(row);
  await wait(op === "printers.restart_spooler" || params.action === "restart" ? 1600 : 700);
  const res = await change(d, op, params, expect, { wsId: w.id, opId: row.op_id });
  Object.assign(row, { status: res.status, error: res.error, result: res.result, finished_at: new Date().toISOString() });
  const words: Record<string, string> = { ok: "done", stale: "not changed: the state had moved on", refused: "refused", failed: "failed" };
  const severity: Record<string, string> = { ok: "success", stale: "warning", refused: "warning", failed: "error" };
  logActivity(d, "ghost.change", severity[res.status]!, `Ghost Shell: ${summary} (${userName(ME)}): ${words[res.status]}${res.error && res.status !== "ok" ? `. ${res.error}` : ""}${op === "files.empty" && res.status === "ok" ? emptyLeft(res.result) : ""}`);
  return { status: res.status, error: res.error, result: res.result, op_id: row.op_id };
}

/** A change as the lists show it: a registry change without its export and undo, which are served one at a time. */
function registryRow<T extends Omit<OpRow, "ws_id">>(o: T) {
  if (!o.operation.startsWith("registry.")) return o;
  const { reg, undo, ...rest } = (o.result ?? {}) as Record<string, unknown>;
  return { ...o, result: o.result ? rest : null, can_undo: o.status === "ok" && !!undo, has_export: o.status === "ok" && typeof reg === "string" };
}

// ---------------------------------------------------------------- routes

export function register() {
  get("/rmm/ghost/settings", () => ({ ...switches }));
  on("PUT", "/rmm/ghost/settings", (c) => {
    const next = { host_tools: c.body?.host_tools !== false, terminal: c.body?.terminal !== false };
    if (!next.host_tools) for (const w of workspaces) if (w.state !== "closed") close(w, "an administrator turned Ghost Shell off", ME);
    if (!next.terminal) for (const t of terms.values()) closeTerm(t, "closed", "An administrator turned the Ghost Shell terminal off.");
    Object.assign(switches, next);
    return { ...switches };
  });

  get("/rmm/devices/:id/ghost", (c) => {
    const d = find(devices, c.params.id!, "device");
    const pol = ghostPolicyOf(d);
    const why = d.os_family !== "windows" ? ["UnsupportedEdition", "Ghost Shell is for Windows devices"]
      : !pol.policy.enabled ? ["PolicyDenied", "Ghost Shell is turned off in this device's policy"]
        : !switches.host_tools ? ["PolicyDenied", "an administrator has turned Ghost Shell off for every client"]
          : !d.online ? ["SessionUnavailable", "the device is offline; Ghost Shell needs a live connection"] : ["", ""];
    const open = openOn(d.id);
    const openTickets = tickets.filter((t) => t.client_id === d.client_id && !["closed", "resolved"].includes(t.status))
      .map((t) => ({ id: t.id, number: t.number, subject: t.subject, status: t.status, this_device: t.device_id == null ? null : t.device_id === d.id }))
      .sort((a, b) => Number(b.this_device === true) - Number(a.this_device === true) || b.number - a.number);
    return {
      available: !why[0], code: why[0], reason: why[1], totp_enabled: true, policy_name: pol.policy_name, policy_id: pol.policy_id, policy: pol.policy,
      switches: { ...switches }, open: open ? view(open) : null, tickets: openTickets,
      device: { id: d.id, name: d.hostname, client_id: d.client_id, os: `${d.os_name} ${d.os_version}`, last_user: d.role === "server" ? null : d.last_user, role: d.role },
    };
  });

  on("POST", "/rmm/devices/:id/ghost", async (c) => {
    const d = find(devices, c.params.id!, "device");
    const pol = ghostPolicyOf(d).policy;
    if (!d.online) throw new DemoError(409, "the device is offline; Ghost Shell needs a live connection", "SessionUnavailable");
    if (!pol.enabled || !switches.host_tools) throw new DemoError(409, "Ghost Shell is turned off for this device", "PolicyDenied");
    const held = openOn(d.id);
    if (held && held.user_id !== ME) throw new DemoError(409, `${userName(held.user_id)} has a Ghost Shell workspace open on this device`, "Busy");
    if (held) close(held, "replaced by a new workspace", ME);
    const ticketId = c.body?.ticket_id ? Number(c.body.ticket_id) : null;
    const now = Date.now();
    const w: WsRow = {
      id: nextWs++, device_id: d.id, user_id: ME, ticket_id: ticketId, purpose: String(c.body?.purpose ?? "").trim() || null, read: pol.read as Panel[],
      write: pol.write as Panel[], terminal: pol.terminal === "system" ? "system" : null, state: "ready", generation: 1, created: now, expires: now + pol.hours * 3600_000,
      closed: null, close_reason: null, closed_by: null,
    };
    workspaces.push(w);
    // The device takes a moment to accept the grant.
    await wait(900);
    const t = ticketId ? tickets.find((x) => x.id === ticketId) : null;
    const list = (p: string[]) => (p.length ? p.join(", ") : "nothing");
    logActivity(d, "ghost.opened", "info", `${userName(ME)} opened Ghost Shell on ${d.hostname}${t ? ` for ticket #${t.number}` : ""} (read ${list(w.read)}; change ${list(w.write)}; terminal ${w.terminal ? "as SYSTEM" : "off"})`);
    return view(w);
  });

  get("/rmm/ghost", (c) => {
    expireOld();
    const state = c.query.get("state") ?? "open";
    const clientId = Number(c.query.get("client_id") ?? 0);
    const rows = workspaces
      .filter((w) => (state === "recent" ? w.state === "closed" : w.state !== "closed"))
      .filter((w) => !clientId || devices.find((d) => d.id === w.device_id)?.client_id === clientId)
      .sort((a, b) => (state === "recent" ? (b.closed ?? 0) - (a.closed ?? 0) : b.created - a.created))
      .map(view);
    return { items: rows, total: rows.length };
  });

  get("/rmm/ghost/:id", (c) => view(wsById(c.params.id!)));

  on("POST", "/rmm/ghost/:id/renew", (c) => {
    const w = mine(wsById(c.params.id!));
    const pol = ghostPolicyOf(find(devices, w.device_id, "device")).policy;
    w.expires = Date.now() + pol.hours * 3600_000;
    return view(w);
  });

  on("POST", "/rmm/ghost/:id/close", (c) => {
    const w = wsById(c.params.id!);
    if (w.state !== "closed") {
      close(w, `ended by ${userName(ME)}`, ME);
      logActivity(find(devices, w.device_id, "device"), "ghost.closed", "info", `Ghost Shell workspace of ${userName(w.user_id)} ended by ${userName(ME)}`);
    }
    return view(w);
  });

  on("POST", "/rmm/ghost/:id/revoke", (c) => {
    const w = wsById(c.params.id!);
    if (w.state !== "closed") {
      const reason = `revoked by ${userName(ME)}${c.body?.reason ? `: ${String(c.body.reason).slice(0, 300)}` : ""}`;
      close(w, reason, ME);
      logActivity(find(devices, w.device_id, "device"), "ghost.closed", "warning", `Ghost Shell workspace of ${userName(w.user_id)} ${reason}`);
    }
    return view(w);
  });

  on("POST", "/rmm/ghost/:id/call", call);

  get("/rmm/ghost/:id/operations", (c) => {
    const w = wsById(c.params.id!);
    const items = operations.filter((o) => o.ws_id === w.id).map(({ ws_id: _w, ...o }) => registryRow(o));
    return { items, total: items.length };
  });

  // Registry changes on the workspace's device, from any workspace; a change's export; Undo.
  const deviceOps = (w: WsRow) => operations.filter((o) => o.operation.startsWith("registry.") && workspaces.find((x) => x.id === o.ws_id)?.device_id === w.device_id);
  const registryWs = (c: Ctx, write: boolean) => {
    const w = mine(wsById(c.params.id!));
    if (!w.read.includes("registry")) throw new DemoError(403, "the registry panel is not allowed in this workspace", "PolicyDenied");
    if (write && !w.write.includes("registry")) throw new DemoError(403, "the registry panel is read-only in this workspace", "PolicyDenied");
    return w;
  };
  get("/rmm/ghost/:id/registry/changes", (c) => {
    const items = deviceOps(registryWs(c, false)).slice(0, 100).map(({ ws_id, ...o }) => ({ ...registryRow(o), workspace_id: ws_id }));
    return { items, total: items.length };
  });
  get("/rmm/ghost/:id/registry/changes/:op", (c) => {
    const o = deviceOps(registryWs(c, false)).find((x) => x.op_id === c.params.op && x.status === "ok");
    const res = (o?.result ?? null) as { key?: string; reg?: string } | null;
    if (!o || !res?.reg) throw new DemoError(404, "export not found", "not_found");
    return { op_id: o.op_id, summary: o.summary, key: res.key ?? null, reg: res.reg };
  });
  on("POST", "/rmm/ghost/:id/registry/undo", async (c) => {
    const w = registryWs(c, true);
    if (!switches.host_tools) throw new DemoError(409, "an administrator has turned Ghost Shell off", "PolicyDenied");
    const o = deviceOps(w).find((x) => x.op_id === c.body?.op_id);
    if (!o) throw new DemoError(404, "change not found", "not_found");
    if (o.status !== "ok") throw new DemoError(409, "only a change the device made can be undone");
    const plan = (o.result as { undo?: { operation: string; params: Record<string, any>; expect: Record<string, any> } | null }).undo;
    if (!plan) throw new DemoError(409, "this change cannot be undone: what it replaced held a secret, so it was never exported");
    const refusal = registryRefusal(plan.operation, plan.params, false);
    if (refusal) throw new DemoError(403, refusal, "forbidden");
    const d = find(devices, w.device_id, "device");
    return record(w, d, plan.operation, plan.params, plan.expect, `Undo ${o.op_id}: ${describe(plan.operation, plan.params, plan.expect)}`);
  });

  on("POST", "/rmm/ghost/:id/operations/:op/check", (c) => {
    const o = operations.find((x) => x.op_id === c.params.op);
    if (!o) return { status: "not_found", error: null, result: null, op_id: c.params.op };
    return { status: o.status, error: o.error, result: o.result, op_id: o.op_id };
  });

  // The terminal.
  // Files panel transfers (agent protocol 11.4): a download streams the file once; an upload is staged, then moved into
  // place as a recorded change with its SHA-256.
  const filesWs = (c: Ctx, write: boolean) => {
    const w = mine(wsById(c.params.id!));
    if (!w.read.includes("files")) throw new DemoError(403, "the files panel is not allowed in this workspace", "PolicyDenied");
    if (write && !w.write.includes("files")) throw new DemoError(403, "the files panel is read-only in this workspace", "PolicyDenied");
    return w;
  };
  on("POST", "/rmm/ghost/:id/files/downloads", async (c) => {
    const w = filesWs(c, false);
    await wait(150);
    return startDownload(find(devices, w.device_id, "device"), w.id, c.body?.path, c.body?.purpose);
  });
  get("/rmm/ghost/:id/files/downloads/:tid", async (c) => {
    const w = filesWs(c, false);
    const d = find(devices, w.device_id, "device");
    const t = await takeDownload(w.id, c.params.tid!);
    logActivity(d, "ghost.download", "info", `Ghost Shell: ${t.text} (${userName(ME)})`);
    return t.response;
  });
  on("POST", "/rmm/ghost/:id/files/uploads", async (c) => {
    const w = filesWs(c, true);
    await wait(120);
    return startUpload(w.id, c.body ?? {});
  });
  on("PUT", "/rmm/ghost/:id/files/uploads/:tid", async (c) => {
    const w = filesWs(c, true);
    const d = find(devices, w.device_id, "device");
    const { params, expect, summary } = await stageUpload(w.id, c.params.tid!, c.body);
    await wait(Math.min(2500, 300 + params.size / 40_000));
    return record(w, d, "files.upload", params, expect, summary);
  });
  on("POST", "/rmm/ghost/:id/terminals", async (c) => {
    const w = mine(wsById(c.params.id!));
    if (!w.terminal) throw new DemoError(403, "the terminal is not allowed in this workspace", "PolicyDenied");
    if (!switches.terminal) throw new DemoError(409, "an administrator has turned the Ghost Shell terminal off", "PolicyDenied");
    const d = find(devices, w.device_id, "device");
    const h = hostFor(d);
    const context = c.body?.context === "user" ? "user" : "system";
    if (context === "user" && !h.user) throw new DemoError(409, `nobody is signed in to ${d.hostname}, so there is no user context to add`, "NoUser");
    // One terminal per workspace: a new one replaces the old.
    for (const t of terms.values()) if (t.wsId === w.id) closeTerm(t, "closed", "Replaced by a new terminal.");
    await wait(300);
    const t = startTerm(w.id, h, c.body?.shell === "cmd" ? "cmd" : "powershell", context, Number(c.body?.cols) || 120);
    terms.set(t.id, t);
    return { term_id: t.id, shell: t.shell, context: t.context };
  });

  const term = (c: Ctx) => {
    const t = terms.get(c.params.term!);
    if (!t || t.wsId !== Number(c.params.id)) throw new DemoError(404, "terminal not found", "not_found");
    return t;
  };
  get("/rmm/ghost/:id/terminals/:term/output", (c) => termOutput(term(c), Number(c.query.get("after") ?? 0)));
  on("POST", "/rmm/ghost/:id/terminals/:term/input", (c) => {
    termInput(term(c), String(c.body?.data ?? ""));
    return {};
  });
  on("POST", "/rmm/ghost/:id/terminals/:term/lease", (c) => {
    const t = term(c);
    if (t.state !== "open" && t.state !== "starting") throw new DemoError(409, "the terminal has ended", "TermEnded");
    return {};
  });
  on("POST", "/rmm/ghost/:id/terminals/:term/resize", (c) => {
    const t = term(c);
    if (Number(c.body?.cols) > 20) t.cols = Number(c.body.cols);
    return {};
  });
  on("POST", "/rmm/ghost/:id/terminals/:term/close", (c) => {
    closeTerm(term(c), "closed");
    return {};
  });
}
