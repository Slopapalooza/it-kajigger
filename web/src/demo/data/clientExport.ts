// Client exports: one that is ready, one that expired, and new ones that take a few seconds to make. The counts come
// from the other modules' tables. The keys are made up, and there is no file behind the download.

import { clientName, clients, devices, me, userName } from "./base";
import { certificates, contacts, credentials, documents, domains, files, software, tickets, vendors } from "./psa";
import { recoveryKeys } from "./rmm";
import { DemoError, daysAgo, find, get, hoursAgo, iso, list, newId, on, unavailable } from "../server";

type Row = Record<string, any>;

const active = (rows: Row[], clientId: number) => rows.filter((r) => r.client_id === clientId && !r.archived_at);

function counts(clientId: number) {
  const own = new Set(devices.filter((d) => d.client_id === clientId).map((d) => d.id));
  const licenses = active(software, clientId);
  return {
    credentials: active(credentials, clientId).length,
    recovery_keys: recoveryKeys.filter((k) => (k.device_id != null ? own.has(k.device_id) : k.client_id === clientId)).length,
    admin_passwords: 0,
    license_keys: licenses.filter((s) => s.has_key).length,
    articles: active(documents, clientId).length,
    contacts: active(contacts, clientId).length,
    vendors: active(vendors, clientId).length,
    domains: active(domains, clientId).length,
    certificates: active(certificates, clientId).length,
    licenses: licenses.length,
    devices: own.size,
    files: clientFiles(clientId).length,
  };
}

const clientFiles = (clientId: number) => files.filter((f) => (f.entity_type === "ticket" ? tickets.find((t) => t.id === f.entity_id)?.client_id === clientId : f.client_id === clientId));
const fileBytes = (clientId: number) => clientFiles(clientId).reduce((n, f) => n + f.size, 0);
/** What the finished export says it holds: the counts, and the NetBox records in it. */
const contents = (clientId: number) => ({ ...counts(clientId), infrastructure: 40 + clientId * 7 });

const base = { include_notes: false, ready_at: null, expires_at: null, ended_at: null, ended_by_name: null, error: null, warnings: [], contents: {}, size: null, downloads: 0, last_download_at: null, file_missing: false };

const exports: Row[] = [
  {
    ...base, id: 2, client_id: 2, client_name: clientName(2), status: "ready", days: 7, created_by_name: userName(3), created_at: hoursAgo(26), ready_at: hoursAgo(26),
    expires_at: iso(6 * 86400 - 2 * 3600), contents: contents(2), size: 164_212, downloads: 1, last_download_at: hoursAgo(25),
  },
  {
    ...base, id: 1, client_id: 2, client_name: clientName(2), status: "expired", days: 3, created_by_name: me.name, created_at: daysAgo(12), ready_at: daysAgo(12),
    expires_at: daysAgo(9), ended_at: daysAgo(9), downloads: 0,
  },
];

/** New exports wait, are made, and are ready within a few seconds, going by the clock. */
function advance(e: Row): Row {
  const age = Date.now() - Date.parse(e.created_at);
  if (e.status === "queued" && age > 1500) e.status = "building";
  if (e.status === "building" && age > 6000) {
    const ready = new Date();
    Object.assign(e, {
      status: "ready", ready_at: ready.toISOString(), expires_at: new Date(ready.getTime() + e.days * 86400_000).toISOString(),
      contents: contents(e.client_id), size: 40_000 + fileBytes(e.client_id),
    });
  }
  return e;
}

const running = (e: Row) => e.status === "queued" || e.status === "building";

export function register() {
  get("/client-exports", (c) => list(exports.map(advance), c, { defaultSort: "-created_at" }));
  get("/client-exports/preview", (c) => {
    const client = find(clients, c.query.get("client_id") ?? "", "client");
    return { ...counts(client.id), file_bytes: fileBytes(client.id), infrastructure: client.netbox_tenant_id != null };
  });
  // The page asks for one export only before it downloads the file, which the demo does not have.
  get("/client-exports/:id", () => { throw unavailable("Downloading an export"); });
  on("POST", "/client-exports", (c) => {
    const client = find(clients, c.body?.client_id ?? "", "client");
    const days = Number(c.body?.days ?? 7);
    if (!Number.isInteger(days) || days < 1 || days > 30) throw new DemoError(400, "days must be between 1 and 30");
    if (exports.map(advance).some((e) => e.client_id === client.id && running(e))) throw new DemoError(409, "an export of this client is already being made", "conflict");
    const row = { ...base, id: newId(), client_id: client.id, client_name: client.name, status: "queued", days, include_notes: !!c.body?.include_notes, created_by_name: me.name, created_at: new Date().toISOString() };
    exports.push(row);
    return row;
  });
  on("POST", "/client-exports/:id/reveal", (c) => {
    if (advance(find(exports, c.params.id!, "export")).status !== "ready") throw new DemoError(410, "this export has expired or was deleted", "export_gone");
    return { zip_key: "demo2-kq7wt-x4mzn-8hbrc-v3fys-9pjge", vault_key: "demo3-tw5yh-m9cks-2rqxf-b6znu-7gvda" };
  });
  on("DELETE", "/client-exports/:id", (c) =>
    Object.assign(find(exports, c.params.id!, "export"), { status: "deleted", ended_at: new Date().toISOString(), ended_by_name: me.name }));
}
