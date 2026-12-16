// Custom fields: the definitions (Automation > Custom fields) and the values on clients, tickets, and contacts. Device
// values are worked out in rmm.ts from the device; every value a visitor saves is kept here until the page reloads.

import { clients } from "./base";
import { contacts, tickets } from "./psa";
import { DemoError, daysAgo, find, get, on, unavailable, type Ctx } from "../server";

type Entity = "device" | "client" | "ticket" | "contact";
type Def = {
  id: number; entity: Entity; key: string; label: string; type: string; options: string[]; description: string;
  technicians: "edit" | "read" | "hidden"; scripts: "none" | "read" | "read_write"; sort_order: number; required: boolean;
};
const def = (id: number, entity: Entity, key: string, label: string, type: string, extra: Partial<Def> = {}): Def => ({
  id, entity, key, label, type, options: [], description: "", technicians: "edit", scripts: entity === "device" || entity === "client" ? "read" : "none",
  sort_order: id, required: false, ...extra,
});

/** The device fields match the values rmm.ts gives each device (customFields there). */
export const fieldDefs: Def[] = [
  def(1, "device", "asset_tag", "Asset tag", "text"),
  def(2, "device", "location", "Location", "text"),
  def(3, "device", "warranty_expires", "Warranty expires", "date", { description: "Filled in by the warranty lookup script.", scripts: "read_write" }),
  def(4, "device", "backup_verified", "Backup restore tested", "checkbox"),
  def(5, "client", "service_plan", "Service plan", "select", { options: ["Essentials", "Complete", "Complete Plus"], description: "Decides what is covered by the agreement." }),
  def(6, "client", "onsite_day", "Onsite day", "select", { options: ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"] }),
  def(7, "client", "after_hours_approver", "After-hours approver", "text", { description: "Who may approve billable after-hours work." }),
  def(8, "client", "alarm_code", "Alarm panel code", "secret", { scripts: "none", description: "For onsite visits outside business hours." }),
  def(9, "ticket", "vendor_case", "Vendor case number", "text"),
  def(10, "ticket", "affected_users", "Users affected", "number"),
  def(11, "contact", "preferred_contact", "Preferred contact method", "select", { options: ["Email", "Phone", "Text message"] }),
  def(12, "contact", "after_hours_ok", "May be called after hours", "checkbox"),
];

type Value = string | number | boolean | null;
type Stored = { value: Value; by: string | null; at: string };

// What each record starts with: entity:id -> key -> value.
const seed: Record<string, Record<string, Value>> = {
  "client:1": { service_plan: "Complete", onsite_day: "Tuesday", after_hours_approver: "Dana Warren", alarm_code: "set" },
  "client:2": { service_plan: "Complete Plus", onsite_day: "Thursday", after_hours_approver: "Dr. Grace Kim" },
  "client:3": { service_plan: "Essentials", after_hours_approver: "Jake Carter", alarm_code: "set" },
};
// Tickets with a vendor involved or more than one person affected.
const ticketSeed: [number, string | null, number | null][] = [[1, null, 9], [3, "NDI-220187", 1], [4, null, 1], [5, "BVS-11842", 4]];
for (const [id, vendorCase, affected] of ticketSeed) {
  seed[`ticket:${id}`] = { ...(vendorCase ? { vendor_case: vendorCase } : {}), ...(affected ? { affected_users: affected } : {}) };
}
for (const c of contacts) {
  const preferred = c.is_primary ? "Phone" : c.department === "Warehouse" || c.department === "Dispatch" ? "Text message" : "Email";
  seed[`contact:${c.id}`] = { preferred_contact: preferred, ...(c.is_primary || c.is_important ? { after_hours_ok: true } : {}) };
}
const saved = new Map<string, Record<string, Stored>>();
for (const [k, values] of Object.entries(seed)) {
  const n = Number(k.split(":")[1]);
  saved.set(k, Object.fromEntries(Object.entries(values).map(([key, value]) => [key, { value, by: key === "alarm_code" ? "Alex Morgan" : "Priya Shah", at: daysAgo(20 + n * 3) }])));
}

function rows(entity: Entity, id: number) {
  const own = saved.get(`${entity}:${id}`) ?? {};
  return fieldDefs.filter((f) => f.entity === entity && f.technicians !== "hidden").map((f) => {
    const s = own[f.key];
    const has = s != null && s.value !== null && s.value !== "";
    return {
      id: f.id, key: f.key, label: f.label, type: f.type, options: f.options, description: f.description, required: f.required, technicians: f.technicians, scripts: f.scripts,
      // A secret's value is never sent; it is revealed on request.
      value: has && f.type !== "secret" ? s!.value : null, has_value: has, source: has ? "technician" : null, updated_at: has ? s!.at : null, updated_by_name: has ? s!.by : null,
    };
  });
}

/** PUT {values: {key: value}}: keys left out stay as they are; null or "" clears a value. */
export function saveValues(entity: Entity, id: number, c: Ctx, user: string) {
  const values = (c.body as { values?: Record<string, unknown> } | null)?.values ?? {};
  if (Object.keys(values).length === 0) throw new DemoError(400, "no values to save", "bad_request");
  const own = { ...(saved.get(`${entity}:${id}`) ?? {}) };
  for (const [key, raw] of Object.entries(values)) {
    const f = fieldDefs.find((x) => x.entity === entity && x.key === key);
    if (!f) throw new DemoError(400, `${key}: no such field`, "bad_request");
    if (f.technicians !== "edit") throw new DemoError(400, `${f.label} is read-only for technicians`, "bad_request");
    if (raw === null || raw === "") {
      delete own[key];
      continue;
    }
    let value: Value = raw as Value;
    if (f.type === "number") {
      value = Number(raw);
      if (!Number.isFinite(value)) throw new DemoError(400, `${f.label} must be a number`, "bad_request");
    }
    if (f.type === "checkbox") value = raw === true || raw === "true";
    if (f.type === "select" && !f.options.includes(String(raw))) throw new DemoError(400, `${f.label} must be one of: ${f.options.join(", ")}`, "bad_request");
    if (f.type === "date" && !/^\d{4}-\d{2}-\d{2}$/.test(String(raw))) throw new DemoError(400, `${f.label} must be a date (YYYY-MM-DD)`, "bad_request");
    own[key] = { value, by: user, at: new Date().toISOString() };
  }
  saved.set(`${entity}:${id}`, own);
}
/** A device's saved values over the ones rmm.ts works out. */
export function savedDeviceValues(id: number) {
  return saved.get(`device:${id}`) ?? {};
}

const valueCount = (f: Def) => {
  if (f.entity === "device") return f.key === "warranty_expires" ? 17 : f.key === "backup_verified" ? 9 : 22;
  let n = 0;
  for (const [k, own] of saved) if (k.startsWith(`${f.entity}:`) && own[f.key] != null) n++;
  return n;
};
const envName = (f: Def) => (f.entity === "client" ? `KJ_CLIENT_FIELD_${f.key.toUpperCase()}` : f.entity === "device" ? `KJ_FIELD_${f.key.toUpperCase()}` : "");

export function register() {
  get("/custom-fields", (c) => {
    const entity = c.query.get("entity");
    if (entity && !["device", "client", "ticket", "contact"].includes(entity)) throw new DemoError(400, "entity must be device, client, ticket, or contact", "bad_request");
    const items = fieldDefs.filter((f) => !entity || f.entity === entity).map((f) => ({ ...f, env_name: envName(f), value_count: valueCount(f) }));
    return { items, total: items.length };
  });
  const owners: [Entity, string, () => { id: number }[]][] = [["client", "/clients", () => clients], ["ticket", "/tickets", () => tickets], ["contact", "/contacts", () => contacts as { id: number }[]]];
  for (const [entity, prefix, records] of owners) {
    get(`${prefix}/:id/custom-fields`, (c) => {
      const r = find(records(), c.params.id!, entity);
      const items = rows(entity, r.id);
      return { items, total: items.length };
    });
    on("PUT", `${prefix}/:id/custom-fields`, (c) => {
      const r = find(records(), c.params.id!, entity);
      saveValues(entity, r.id, c, "Alex Morgan");
      const items = rows(entity, r.id);
      return { items, total: items.length };
    });
    on("POST", `${prefix}/:id/custom-fields/:key/reveal`, () => { throw unavailable("Showing secret fields"); });
  }
}
