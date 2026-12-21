// Configurations: the office Wi-Fi of Bluewater Logistics, browser settings and a taskbar layout for every client's
// workstations, and Harborview Dental's clinic Wi-Fi and taskbar, which wins over the general one on clinical PCs.
// The policies that apply them are in rmm.ts (Windows workstations, Clinical workstations). Device states are made up
// from each device so they stay the same on every visit: one failure, users waiting to sign in, an overridden
// configuration, a contested browser setting, and desktops without a Wi-Fi adapter.

import { devices, type DemoDevice } from "./base";
import { configurationsOf, policiesListing } from "./rmm";
import { DemoError, daysAgo, get, hoursAgo, minutesAgo, newId, notSaved, on, type Ctx } from "../server";

type Rec = {
  id: number; name: string; description: string; type: "wifi" | "browser" | "taskbar"; all_clients: boolean; client_ids: number[];
  device_class: "workstation" | "server" | "all"; settings: Record<string, any>; has_password: boolean; secret_version: number; revision: number;
  created_at: string; created_by_name: string; updated_at: string; updated_by_name: string;
};
type Revision = { revision: number; settings: Record<string, any>; secret_changed: boolean; note: string | null; changed_at: string; changed_by_name: string };

const CLIENT_NAMES: Record<number, string> = { 1: "Summit Ridge Accounting", 2: "Harborview Dental", 3: "Bluewater Logistics" };
const WORKGROUP_WARNING = "This device is not domain-joined or managed, so Chrome and Edge ignore some policies here (for example the homepage and startup pages).";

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

const records: Rec[] = [
  {
    id: 1, name: "Office Wi-Fi", description: "The warehouse office network. Laptops join it on their own.", type: "wifi", all_clients: false, client_ids: [3],
    device_class: "workstation", settings: { ssid: "BWL-Office", security: "wpa2_personal", auto_connect: true, hidden: false }, has_password: true, secret_version: 2,
    revision: 3, created_at: daysAgo(41), created_by_name: "Priya Shah", updated_at: daysAgo(9), updated_by_name: "Priya Shah",
  },
  {
    id: 2, name: "Browsers: intranet and password manager off", description: "Opens the intranet, installs the password manager extension, and keeps passwords out of the browser.",
    type: "browser", all_clients: true, client_ids: [], device_class: "workstation", settings: browserSettings, has_password: false, secret_version: 0,
    revision: 2, created_at: daysAgo(30), created_by_name: "Alex Morgan", updated_at: daysAgo(6), updated_by_name: "Alex Morgan",
  },
  {
    id: 3, name: "Taskbar: Start on the left", description: "", type: "taskbar", all_clients: true, client_ids: [], device_class: "workstation",
    settings: { skip_admins: false, values: { start_alignment: { value: "left", mode: "once" }, search: { value: "icon", mode: "once" }, task_view: { value: false, mode: "once" } } },
    has_password: false, secret_version: 0, revision: 1, created_at: daysAgo(18), created_by_name: "Marcus Lee", updated_at: daysAgo(18), updated_by_name: "Marcus Lee",
  },
  {
    id: 4, name: "Clinic Wi-Fi", description: "WPA3 network for the chairside PCs.", type: "wifi", all_clients: false, client_ids: [2], device_class: "workstation",
    settings: { ssid: "HVD-Clinic", security: "wpa3_personal", auto_connect: true, hidden: true }, has_password: true, secret_version: 1,
    revision: 1, created_at: daysAgo(12), created_by_name: "Jordan Ellis", updated_at: daysAgo(12), updated_by_name: "Jordan Ellis",
  },
  {
    id: 5, name: "Clinic taskbar", description: "Centered, without Search or Widgets, so the imaging viewer has the screen.", type: "taskbar", all_clients: false, client_ids: [2],
    device_class: "workstation",
    settings: { skip_admins: true, values: {
      start_alignment: { value: "center", mode: "enforce" }, search: { value: "hidden", mode: "enforce" }, task_view: { value: false, mode: "enforce" }, widgets: { value: false, mode: "enforce" },
    } },
    has_password: false, secret_version: 0, revision: 2, created_at: daysAgo(12), created_by_name: "Jordan Ellis", updated_at: daysAgo(3), updated_by_name: "Jordan Ellis",
  },
];

const revisions = new Map<number, Revision[]>([
  [1, [
    { revision: 3, settings: records[0]!.settings, secret_changed: true, note: "New password after the office move", changed_at: daysAgo(9), changed_by_name: "Priya Shah" },
    { revision: 2, settings: { ...records[0]!.settings, auto_connect: false }, secret_changed: false, note: null, changed_at: daysAgo(30), changed_by_name: "Priya Shah" },
    { revision: 1, settings: { ...records[0]!.settings, ssid: "BWL-Warehouse", auto_connect: false }, secret_changed: true, note: null, changed_at: daysAgo(41), changed_by_name: "Priya Shah" },
  ]],
  [2, [
    { revision: 2, settings: browserSettings, secret_changed: false, note: "Edge too", changed_at: daysAgo(6), changed_by_name: "Alex Morgan" },
    { revision: 1, settings: browserSettingsChromeOnly, secret_changed: false, note: null, changed_at: daysAgo(30), changed_by_name: "Alex Morgan" },
  ]],
  [3, [{ revision: 1, settings: records[2]!.settings, secret_changed: false, note: null, changed_at: daysAgo(18), changed_by_name: "Marcus Lee" }]],
  [4, [{ revision: 1, settings: records[3]!.settings, secret_changed: true, note: null, changed_at: daysAgo(12), changed_by_name: "Jordan Ellis" }]],
  [5, [
    { revision: 2, settings: records[4]!.settings, secret_changed: false, note: "Enforce: staff kept moving Start", changed_at: daysAgo(3), changed_by_name: "Jordan Ellis" },
    { revision: 1, settings: { ...records[4]!.settings, skip_admins: false }, secret_changed: false, note: null, changed_at: daysAgo(12), changed_by_name: "Jordan Ellis" },
  ]],
]);

const scopeType = (t: string) => (t === "taskbar" ? "user" : "machine");
const isServer = (d: DemoDevice) => d.role === "server";

/** The conflict keys an item sets (agent protocol 16.2 to 16.4). */
function keysOf(r: Rec): string[] {
  if (r.type === "wifi") return [`wifi:${String(r.settings.ssid).toLowerCase()}`];
  if (r.type === "taskbar") return Object.keys(r.settings.values ?? {}).map((k) => `taskbar:${k}`);
  const all = r.settings.browsers as string[];
  return (r.settings.policies as { name: string; browsers?: string[] }[]).flatMap((p) => (p.browsers?.length ? p.browsers : all).map((b) => `${b}:${p.name}`));
}

/** A device's configurations, strongest first, with the keys a stronger one took. */
function resolved(d: DemoDevice) {
  const taken = new Map<string, Rec>();
  const out: { rec: Rec; sources: { kind: "policy"; policy_id: number; policy_name: string }[]; skipped: string[]; by: { key: string; configuration_id: number; name: string }[] }[] = [];
  for (const item of configurationsOf(d)) {
    const rec = records.find((r) => r.id === item.configuration_id);
    if (!rec) continue;
    if (!rec.all_clients && !rec.client_ids.includes(d.client_id)) continue;
    if (rec.device_class === "workstation" && isServer(d)) continue;
    if (rec.device_class === "server" && !isServer(d)) continue;
    const skipped: string[] = [];
    const by: { key: string; configuration_id: number; name: string }[] = [];
    for (const k of keysOf(rec)) {
      const winner = taken.get(k.toLowerCase());
      if (winner) {
        skipped.push(k);
        by.push({ key: k, configuration_id: winner.id, name: winner.name });
      } else taken.set(k.toLowerCase(), rec);
    }
    out.push({ rec, sources: item.sources, skipped, by });
  }
  return out;
}

function stateFor(d: DemoDevice, r: Rec, allSkipped: boolean, index: number) {
  const user = d.last_user ?? `${d.hostname.slice(0, 3)}\\user`;
  const base = {
    revision: r.revision, detail: null as string | null, warnings: [] as string[], keys: [] as { key: string; state: string; detail: string }[],
    users: [] as { sid: string; account: string; state: string; detail: string }[],
    applied_at: daysAgo(2 + (d.id % 5)), checked_at: minutesAgo(5 + (d.id % 50)), drift_corrections: 0, last_drift_at: null as string | null,
  };
  if (allSkipped) return { ...base, state: "overridden", revision: null, applied_at: null, checked_at: null, detail: "A stronger configuration sets everything this one sets." };
  if (!d.online) return { ...base, state: "pending", revision: Math.max(1, r.revision - 1), detail: "The device is offline; it applies the current revision when it reconnects.", checked_at: hoursAgo(26) };
  if (r.type === "wifi") {
    if (d.device_type !== "laptop" && r.id === 1) return { ...base, state: "not_applicable", detail: "This device has no Wi-Fi adapter." };
    if (r.id === 4 && index === 1) {
      return { ...base, state: "failed", detail: "The Wi-Fi adapter does not support WPA3-Personal (Intel Dual Band Wireless-AC 8265). Choose WPA2-Personal, or replace the adapter.", applied_at: null };
    }
    return { ...base, state: "applied" };
  }
  if (r.type === "browser") {
    const warnings = d.client_id === 1 ? [WORKGROUP_WARNING] : [];
    if (d.client_id === 3 && index === 0) {
      return {
        ...base, state: "applied", warnings: ["Something else keeps changing Chrome: HomepageLocation, usually Group Policy. The agent sets it again at each hourly check."],
        keys: [{ key: "chrome:HomepageLocation", state: "contested", detail: "Changed back 4 times in the last day" }], drift_corrections: 4, last_drift_at: hoursAgo(1),
      };
    }
    return { ...base, state: "applied", warnings };
  }
  // Taskbar: the signed-in user has it; every third device has a second user who has not signed in since.
  const users = [{ sid: `S-1-5-21-3141592653-589793238-462643383-${1100 + d.id}`, account: user, state: "applied", detail: "" }];
  if (d.id % 3 === 0) users.push({ sid: `S-1-5-21-3141592653-589793238-462643383-${1200 + d.id}`, account: `${d.hostname.slice(0, 3)}\\temp.staff`, state: "waiting_sign_in", detail: "" });
  const waiting = users.some((u) => u.state === "waiting_sign_in");
  return {
    ...base, users, state: waiting ? "waiting_sign_in" : "applied", detail: waiting ? `1 of ${users.length} users waits for sign-in` : null,
    drift_corrections: r.id === 5 && d.id % 2 === 0 ? 2 : 0, last_drift_at: r.id === 5 && d.id % 2 === 0 ? daysAgo(1) : null,
  };
}

/** Every device a configuration applies to, with its state. */
function deviceRows(r: Rec) {
  const rows: Record<string, any>[] = [];
  const perClient = new Map<number, number>();
  for (const d of devices) {
    const hit = resolved(d).find((x) => x.rec.id === r.id);
    if (!hit) continue;
    const index = perClient.get(d.client_id) ?? 0;
    perClient.set(d.client_id, index + 1);
    const allSkipped = hit.skipped.length > 0 && hit.skipped.length === keysOf(r).length;
    rows.push({
      device_id: d.id, device_name: d.hostname, client_id: d.client_id, client_name: d.client_name, online: d.online, agent_supported: true,
      sources: hit.sources, skipped_keys: hit.skipped, overridden_by: hit.by, ...stateFor(d, r, allSkipped, index),
    });
  }
  return rows;
}

const group = (s: string) => (s === "applied" ? "applied" : s === "failed" ? "failed" : ["pending", "waiting_sign_in", "waiting_secret", "removing"].includes(s) ? "waiting" : "other");

function row(r: Rec, clientId?: number | null) {
  const counts = { applied: 0, waiting: 0, failed: 0, other: 0 };
  for (const d of deviceRows(r)) if (!clientId || d.client_id === clientId) counts[group(d.state) as keyof typeof counts]++;
  return {
    id: r.id, name: r.name, description: r.description, type: r.type, scope: scopeType(r.type), all_clients: r.all_clients,
    clients: r.client_ids.map((id) => ({ id, name: CLIENT_NAMES[id] ?? `Client ${id}` })), device_class: r.device_class, settings: r.settings,
    secret_fields: r.type === "wifi" ? ["password"] : [], has_secrets: r.type === "wifi" ? { password: r.has_password } : {}, secret_version: r.secret_version,
    revision: r.revision, used_by_count: policiesListing(r.id).length, devices: counts, failed: counts.failed,
    created_at: r.created_at, created_by_name: r.created_by_name, updated_at: r.updated_at, updated_by_name: r.updated_by_name,
  };
}

const recOf = (id: string) => {
  const r = records.find((x) => String(x.id) === id);
  if (!r) throw new DemoError(404, "configuration not found", "not_found");
  return r;
};

function checkBody(b: Record<string, any>, creating: boolean) {
  if (creating && !["wifi", "browser", "taskbar"].includes(b.type)) throw new DemoError(400, "type must be wifi, browser, or taskbar", "bad_request");
  if ("name" in b && !String(b.name ?? "").trim()) throw new DemoError(400, "name is required", "bad_request");
  if (creating && !b.settings) throw new DemoError(400, "settings is required", "bad_request");
}

function list(ctx: Ctx) {
  const q = ctx.query;
  const clientId = q.get("client_id") ? Number(q.get("client_id")) : null;
  let rows = records.filter((r) => !clientId || r.all_clients || r.client_ids.includes(clientId)).map((r) => row(r, clientId));
  const type = q.get("type");
  if (type) rows = rows.filter((r) => r.type === type);
  if (q.get("state") === "failed") rows = rows.filter((r) => r.devices.failed > 0);
  const text = (q.get("q") ?? "").trim().toLowerCase();
  if (text) rows = rows.filter((r) => `${r.name} ${r.description}`.toLowerCase().includes(text));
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

export function register() {
  get("/rmm/configurations", list);
  get("/rmm/configurations/:id", (c) => {
    const r = recOf(c.params.id!);
    return { ...row(r, c.query.get("client_id") ? Number(c.query.get("client_id")) : null), used_by: policiesListing(r.id), overrides: [] };
  });
  on("POST", "/rmm/configurations", (c) => {
    const b = (c.body ?? {}) as Record<string, any>;
    checkBody(b, true);
    const now = new Date().toISOString();
    const r: Rec = {
      id: newId(), name: String(b.name).trim(), description: String(b.description ?? ""), type: b.type, all_clients: b.all_clients !== false,
      client_ids: (b.client_ids ?? []).map(Number), device_class: b.device_class ?? "workstation", settings: b.settings,
      has_password: !!b.secrets?.password, secret_version: b.secrets?.password ? 1 : 0, revision: 1,
      created_at: now, created_by_name: "Alex Morgan", updated_at: now, updated_by_name: "Alex Morgan",
    };
    records.push(r);
    revisions.set(r.id, [{ revision: 1, settings: r.settings, secret_changed: r.has_password, note: null, changed_at: now, changed_by_name: "Alex Morgan" }]);
    return row(r);
  });
  on("PATCH", "/rmm/configurations/:id", (c) => {
    const r = recOf(c.params.id!);
    const b = (c.body ?? {}) as Record<string, any>;
    checkBody(b, false);
    if ("name" in b) r.name = String(b.name).trim();
    if ("description" in b) r.description = String(b.description ?? "");
    if ("all_clients" in b) r.all_clients = !!b.all_clients;
    if ("client_ids" in b) r.client_ids = (b.client_ids ?? []).map(Number);
    if ("device_class" in b) r.device_class = b.device_class;
    const secret = !!b.secrets?.password;
    const changed = ("settings" in b && JSON.stringify(b.settings) !== JSON.stringify(r.settings)) || secret;
    if ("settings" in b) r.settings = b.settings;
    if (secret) { r.has_password = true; r.secret_version++; }
    r.updated_at = new Date().toISOString();
    r.updated_by_name = "Alex Morgan";
    if (changed) {
      r.revision++;
      revisions.get(r.id)?.unshift({ revision: r.revision, settings: r.settings, secret_changed: secret, note: b.note ?? null, changed_at: r.updated_at, changed_by_name: "Alex Morgan" });
    }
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
    if (r.type === "wifi") {
      // As the server: an open network drops the stored password; a secured one needs a stored password.
      if (old.settings.security === "open") r.has_password = false;
      else if (!r.has_password) throw new DemoError(400, "secrets.password: required", "invalid", { "secrets.password": "required" });
    }
    r.settings = old.settings;
    r.revision++;
    r.updated_at = new Date().toISOString();
    revisions.get(r.id)!.unshift({ revision: r.revision, settings: r.settings, secret_changed: false, note: `Restored revision ${old.revision}`, changed_at: r.updated_at, changed_by_name: "Alex Morgan" });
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
    rows.sort((a, b) => ({ failed: 0, waiting: 1, applied: 2, other: 3 }[group(a.state)]! - { failed: 0, waiting: 1, applied: 2, other: 3 }[group(b.state)]!) || String(a.device_name).localeCompare(String(b.device_name)));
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
      return {
        configuration_id: r.id, name: r.name, type: r.type, scope: scopeType(r.type), current_revision: r.revision,
        ...one,
      };
    });
    return { supported: true, items, reported_at: d.online ? minutesAgo(4) : hoursAgo(26) };
  });
}
