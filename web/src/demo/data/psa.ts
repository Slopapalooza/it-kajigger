// PSA: tickets and replies, time, projects, contacts, vendors, the knowledge base, files, credentials, domains,
// certificates, licenses, canned replies, and SLA policies.
//
// Tickets are numbered from 1001 and their ids are `number - 1000`. Times are minutes relative to when the demo loaded.
// Time entries are the record of work: a reply with minutes owns one entry, and billing.ts bills entries (it sets
// `invoice_id` on the ones its invoices include), so ticket totals, the timesheet, and unbilled work always agree.

import { clientName, clients, deviceByName, deviceName, devices, me, userName, users } from "./base";
import { DemoError, day, find, get, iso, list, newId, on, unavailable, type Ctx } from "../server";

type Row = Record<string, any>;

const nowIso = () => new Date().toISOString();
const ago = (minutes: number) => iso(-minutes * 60);

/** A date-only value the way the server returns it: midnight UTC. `days` from today. */
export const dateOnly = (days: number) => `${day(days)}T00:00:00Z`;
/** A YYYY-MM-DD (or longer) input as a date-only value, or null. */
export const asDate = (v: unknown) => (typeof v === "string" && v.trim() ? `${v.slice(0, 10)}T00:00:00Z` : null);

/** The request with some query parameters removed, for handlers that apply those themselves before `list()`. */
export function without(ctx: Ctx, ...keys: string[]): Ctx {
  const query = new URLSearchParams(ctx.query);
  for (const k of keys) query.delete(k);
  return { ...ctx, query };
}

/** Records that may be global (client_id null): `client_id` (+ `include_global=1`), `global=1`, `client_only=1`. */
function byOwner<T extends Row>(rows: T[], q: URLSearchParams): T[] {
  const cid = q.get("client_id");
  if (cid) return rows.filter((r) => String(r.client_id) === cid || (q.get("include_global") === "1" && r.client_id == null));
  if (q.get("global") === "1") return rows.filter((r) => r.client_id == null);
  if (q.get("client_only") === "1") return rows.filter((r) => r.client_id != null);
  return rows;
}

/** `archived=1` only archived, `archived=all` both, otherwise active only. */
function byArchived<T extends Row>(rows: T[], q: URLSearchParams): T[] {
  const a = q.get("archived");
  if (a === "all") return rows;
  if (a === "1") return rows.filter((r) => r.archived_at);
  return rows.filter((r) => !r.archived_at);
}

/** Body fields a client may write: everything except ids and timestamps; "" clears a value. */
function writable(body: unknown, drop: string[] = []): Row {
  const skip = new Set(["id", "created_at", "updated_at", "archived_at", ...drop]);
  return Object.fromEntries(Object.entries((body ?? {}) as Row).filter(([k]) => !skip.has(k) && !k.endsWith("_name")).map(([k, v]) => [k, v === "" ? null : v]));
}

function required(body: Row, field: string, label = field) {
  if (body[field] == null || String(body[field]).trim() === "") throw new DemoError(400, `${label} is required`, "validation");
}

type ResourceOpts = {
  /** Noun for 404s ("contact not found"). */
  what: string;
  search?: string[];
  /** Exact-match query parameters. */
  filters?: string[];
  defaultSort?: string;
  /** client_id may be null (a global record): supports include_global, global, and client_only. */
  owner?: boolean;
  archivable?: boolean;
  /** Derived fields (names, counts) for every response. */
  view?: (r: Row) => Row;
  /** Extra filtering for the list, before search and paging. */
  where?: (rows: Row[], q: URLSearchParams) => Row[];
  /** Turns a request body into stored fields (strip secrets, set has_* flags). */
  accept?: (body: Row, existing: Row | null) => Row;
  /** Fields a new record starts with. */
  defaults?: () => Row;
  requiredFields?: string[];
};

/**
 * The generated REST resource the server uses for simple tables: list, get, create, update, archive or delete, and
 * restore. Writes are kept in memory for the visit.
 */
export function resource(path: string, rows: Row[], o: ResourceOpts) {
  const view = o.view ?? ((r: Row) => r);
  const accept = o.accept ?? ((b: Row) => writable(b));
  get(path, (c) => {
    let out = rows;
    if (o.archivable) out = byArchived(out, c.query);
    if (o.owner) out = byOwner(out, c.query);
    if (o.where) out = o.where(out, c.query);
    return list(out.map(view), without(c, "archived", ...(o.owner ? ["client_id"] : [])), { search: o.search, filters: o.filters, defaultSort: o.defaultSort });
  });
  get(`${path}/:id`, (c) => view(find(rows, c.params.id!, o.what)));
  on("POST", path, (c) => {
    const body = (c.body ?? {}) as Row;
    for (const f of o.requiredFields ?? ["name"]) required(body, f);
    const row: Row = { ...(o.defaults?.() ?? {}), ...accept(body, null), id: newId(), created_at: nowIso(), updated_at: nowIso() };
    if (o.archivable) row.archived_at = null;
    rows.push(row);
    return view(row);
  });
  on("PATCH", `${path}/:id`, (c) => {
    const row = find(rows, c.params.id!, o.what);
    const body = writable(c.body, ["client_id"]);
    Object.assign(row, accept(body, row), { updated_at: nowIso() });
    return view(row);
  });
  on("DELETE", `${path}/:id`, (c) => {
    const row = find(rows, c.params.id!, o.what);
    if (!o.archivable || c.query.get("permanent") === "1") {
      rows.splice(rows.indexOf(row), 1);
      return { ok: true, action: "delete" };
    }
    row.archived_at = nowIso();
    return { ok: true, action: "archive" };
  });
  if (o.archivable) {
    on("POST", `${path}/:id/restore`, (c) => {
      const row = find(rows, c.params.id!, o.what);
      row.archived_at = null;
      return view(row);
    });
  }
}

/** Sorts a copy of rows by `sort` ("-field" for descending); `rank` maps a field's values to an order. */
function sortRows<T extends Row>(rows: T[], sort: string, rank: Record<string, string[]> = {}): T[] {
  const desc = sort.startsWith("-");
  const key = desc ? sort.slice(1) : sort;
  const order = rank[key];
  const val = (r: T) => (order ? order.indexOf(r[key]) : r[key]);
  return [...rows].sort((a, b) => {
    const x = val(a);
    const y = val(b);
    if (x == null && y == null) return 0;
    if (x == null) return 1;
    if (y == null) return -1;
    const cmp = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
    return desc ? -cmp : cmp;
  });
}

const email = (first: string, last: string, domain: string) => `${first}.${last}`.toLowerCase().replace(/[^a-z.]/g, "") + "@" + domain;
const domainOf = (clientId: number) => new URL(clients.find((c) => c.id === clientId)!.website).hostname;

// ---------------------------------------------------------------- vendors

// client_id null: Brightline IT's own vendors, offered for every client.
export const vendors: Row[] = [
  { id: 1, client_id: null, name: "Larkspur Distribution", description: "Hardware distributor", contact_name: "Erin Vance", phone: "(800) 555-0161", email: "orders@larkspur-distribution.example", website: "https://larkspur-distribution.example", account_number: "BRT-20417", hours: "Mon-Fri 7am-6pm CT", sla: "Next business day shipping on stock items", code: "LARK", notes: "Net 30 terms on account." },
  { id: 2, client_id: null, name: "Bluejay Registrar", description: "Domain registrations", contact_name: null, phone: "(800) 555-0174", email: "support@bluejay-registrar.example", website: "https://bluejay-registrar.example", account_number: "BJ-88213", hours: "24x7", sla: null, code: "BLUEJAY", notes: "Reseller account; renewals auto-charge the company card." },
  { id: 3, client_id: null, name: "Tallgrass Web Hosting", description: "DNS and website hosting", contact_name: null, phone: "(800) 555-0139", email: "help@tallgrass-hosting.example", website: "https://tallgrass-hosting.example", account_number: "TG-5521", hours: "24x7", sla: "4-hour response", code: "TALLGRASS", notes: null },
  { id: 4, client_id: 1, name: "Granite Peak Fiber", description: "Internet service (500 Mbps fiber)", contact_name: "Business support", phone: "(303) 555-0168", email: "business@granitepeak-fiber.example", website: "https://granitepeak-fiber.example", account_number: "GPF-301-77812", hours: "24x7", sla: "4-hour repair", code: null, notes: "Circuit ID DEN-FBR-44190. Static block 192.0.2.80/29." },
  { id: 5, client_id: 1, name: "Redstone Office Equipment", description: "Copier lease and service", contact_name: "Chris Avila", phone: "(303) 555-0151", email: "service@redstone-office.example", website: "https://redstone-office.example", account_number: "LEASE-4471", hours: "Mon-Fri 8am-5pm MT", sla: "Next business day", code: null, notes: "Holds the copier admin login; call to change scan destinations." },
  { id: 6, client_id: 2, name: "Narrows Dental Imaging Service", description: "Imaging sensors and imaging software support", contact_name: "Imaging support desk", phone: "(253) 555-0192", email: "support@narrows-imaging.example", website: "https://narrows-imaging.example", account_number: "HVD-1182", hours: "Mon-Fri 7am-7pm PT", sla: "Same-day callback", code: null, notes: "Support contract renews every March." },
  { id: 7, client_id: 2, name: "Bayside Voice Systems", description: "Phone system and SIP trunks", contact_name: "Lena Ortiz", phone: "(253) 555-0115", email: "lena.ortiz@bayside-voice.example", website: "https://bayside-voice.example", account_number: "BVS-9930", hours: "Mon-Fri 8am-5pm PT", sla: null, code: null, notes: null },
  { id: 8, client_id: 3, name: "Coastal Plain Fiber", description: "Internet service and backup LTE", contact_name: null, phone: "(912) 555-0144", email: "noc@coastalplain-fiber.example", website: "https://coastalplain-fiber.example", account_number: "CPF-77310", hours: "24x7", sla: "8-hour repair", code: null, notes: null },
  { id: 9, client_id: 3, name: "Live Oak Label Supply", description: "Thermal label printers and labels", contact_name: "Dwayne Hollis", phone: "(912) 555-0108", email: "dwayne@liveoak-labels.example", website: "https://liveoak-labels.example", account_number: "BWL-002", hours: "Mon-Fri 8am-5pm ET", sla: null, code: null, notes: "Printer service is under their maintenance plan through next June." },
].map((v, i) => ({ ...v, archived_at: null, created_at: iso(-(300 - i * 20) * 86400), updated_at: iso(-(40 - i * 3) * 86400) }));
const vendorName = (id: number | null | undefined) => vendors.find((v) => v.id === id)?.name ?? null;

// ---------------------------------------------------------------- contacts

type ContactSeed = [clientId: number, first: string, last: string, title: string, department: string | null, ext: string | null, mobile: string | null, flags: string];
const contactSeeds: ContactSeed[] = [
  [1, "Dana", "Warren", "Managing Partner", "Leadership", "101", "(720) 555-0131", "primary billing important"],
  [1, "Kemi", "Okafor", "Office Manager", "Administration", "100", "(720) 555-0146", "technical"],
  [1, "Luis", "Bennett", "Senior Accountant", "Tax", "112", null, ""],
  [1, "Maya", "Hayes", "Tax Associate", "Tax", "114", null, ""],
  [1, "Tom", "Ross", "Staff Accountant", "Audit", "116", null, ""],
  [2, "Grace", "Kim", "Dentist and Owner", "Clinical", null, "(253) 555-0170", "primary important"],
  [2, "Nina", "Rivera", "Practice Manager", "Administration", "20", "(253) 555-0175", "billing technical"],
  [2, "Sam", "Brooks", "Front Desk Coordinator", "Front desk", "10", null, ""],
  [2, "Hannah", "Cole", "Dental Hygienist", "Clinical", null, null, ""],
  [3, "Jake", "Carter", "Operations Director", "Operations", "201", "(912) 555-0152", "primary important"],
  [3, "Megan", "Foster", "Controller", "Finance", "210", null, "billing"],
  [3, "Pedro", "Lopez", "Dispatch Supervisor", "Dispatch", "230", "(912) 555-0157", ""],
  [3, "Rachel", "Walsh", "Warehouse Manager", "Warehouse", "240", "(912) 555-0163", ""],
  [3, "Owen", "Price", "IT Liaison", "Operations", "205", null, "technical"],
];
const mainPhone: Record<number, string> = { 1: "(303) 555-0142", 2: "(253) 555-0187", 3: "(912) 555-0123" };

export const contacts: Row[] = contactSeeds.map(([clientId, first, last, title, department, ext, mobile, flags], i) => ({
  id: i + 1, client_id: clientId, name: `${first} ${last}`, title, department, email: email(first, last, domainOf(clientId)),
  phone: mainPhone[clientId], extension: ext, mobile, notes: null,
  is_primary: flags.includes("primary"), is_billing: flags.includes("billing"), is_technical: flags.includes("technical"), is_important: flags.includes("important"),
  portal_access: flags.includes("primary") || flags.includes("billing"), portal_role: flags.includes("primary") || flags.includes("billing") ? "manager" : "user",
  netbox_site_id: null, archived_at: null, created_at: iso(-(320 - i * 9) * 86400), updated_at: iso(-(30 - i) * 86400),
}));
contacts[3]!.notes = "Works remotely Mondays and Fridays during busy season.";
contacts[6]!.notes = "Approves all purchases for the practice.";
const contactName = (id: number | null | undefined) => contacts.find((c) => c.id === id)?.name ?? null;
const contactView = (c: Row) => ({ ...c, client_name: clientName(c.client_id), custom_fields: {} });

// ---------------------------------------------------------------- work types and SLA policies

export const workTypes: Row[] = [
  { id: 1, name: "Remote support", description: "Help desk and remote work.", rate: null, rate_multiplier: 1, billable: true, is_default: true },
  { id: 2, name: "Onsite support", description: "Work at the client's office.", rate: null, rate_multiplier: 1.25, billable: true, is_default: false },
  { id: 3, name: "After-hours support", description: "Evenings, weekends, and holidays.", rate: null, rate_multiplier: 1.5, billable: true, is_default: false },
  { id: 4, name: "Internal", description: "Our own admin and documentation time. Never billed.", rate: null, rate_multiplier: 1, billable: false, is_default: false },
].map((w) => ({ ...w, archived_at: null, created_at: iso(-300 * 86400), updated_at: iso(-60 * 86400) }));

type Targets = Record<string, number>;
const slaPolicies: { id: number; name: string; description: string; response: Targets; resolve: Targets; pause_on_hold: boolean; is_default: boolean; escalate_to: string[] }[] = [
  {
    id: 1, name: "Standard support", description: "Business hours targets for every managed client.", pause_on_hold: true, is_default: true, escalate_to: ["alex.morgan@brightline-it.example"],
    response: { low: 480, medium: 240, high: 60, critical: 30 }, resolve: { low: 4320, medium: 2880, high: 1440, critical: 480 },
  },
  {
    id: 2, name: "Extended hours", description: "Faster targets for clients on the premium agreement.", pause_on_hold: true, is_default: false, escalate_to: [],
    response: { low: 240, medium: 120, high: 30, critical: 15 }, resolve: { low: 2880, medium: 1440, high: 480, critical: 240 },
  },
];

// ---------------------------------------------------------------- tickets

export type Ticket = {
  id: number; number: number; subject: string; details: string; status: string; priority: string; source: string; category: string | null;
  requester_name: string | null; requester_email: string | null; client_id: number; client_name: string; contact_id: number | null; device_id: number | null;
  assigned_to: number | null; created_by: number | null; alert_id: number | null; billable: boolean; due_at: string | null;
  first_response_at: string | null; resolved_at: string | null; closed_at: string | null; created_at: string; updated_at: string;
  sla_policy_id: number | null; project_id: number | null; watchers: string[];
  /** Demo only: when the ticket went on hold (the SLA clock pauses). */
  on_hold_at: string | null;
};
export type Reply = {
  id: number; ticket_id: number; kind: "public" | "internal" | "system"; author_user_id: number | null; author_contact_id: number | null; author_name: string | null;
  body: string; minutes_worked: number; via: "web" | "email" | "portal" | "api"; created_at: string;
};
export type TimeEntry = {
  id: number; user_id: number | null; ticket_id: number | null; client_id: number | null; reply_id: number | null; work_type_id: number | null;
  started_at: string; minutes: number; notes: string | null; billable: boolean; invoice_id: number | null; invoice_number: string | null; agreement_id: number | null;
};

/** The Harborview Dental agreement in billing.ts (id 1) covers its support time; its entries carry this id. */
export const HVD_AGREEMENT = { id: 1, name: "Managed services" };

type ReplySeed = {
  /** Minutes after the ticket was opened. */
  at: number; kind?: "public" | "internal" | "system"; user?: number; contact?: number; body: string; minutes?: number; workType?: number; via?: "web" | "email" | "portal";
};
type TicketSeed = {
  client: number; subject: string; details: string; status: string; priority: string; source: string; category: string | null;
  contact?: number; requester?: [string, string]; device?: string; assignee?: number; createdBy?: number;
  /** Minutes before the demo loaded. */
  opened: number; dueIn?: number; project?: number; watchers?: string[];
  resolvedAt?: number; closedAt?: number; holdAt?: number; replies: ReplySeed[];
};

// Ordered by when they were opened: #1001 is the oldest.
const ticketSeeds: TicketSeed[] = [
  {
    client: 1, subject: "VPN drops for remote staff during busy season", category: "Network", priority: "high", status: "closed", source: "email", contact: 4, assignee: 1,
    opened: 34 * 1440, resolvedAt: 3 * 1440, closedAt: 6 * 1440, project: 4,
    details: "Since Monday the VPN disconnects every 10 to 15 minutes for everyone working from home. We have to sign in again each time and it kicks us out of the tax software.\n\nMaya",
    replies: [
      { at: 35, user: 1, body: "Thanks Maya. I can see the tunnels dropping on the firewall at the same interval for every remote user, so it is not your laptop. I'm looking at the firewall settings now.", minutes: 30 },
      { at: 190, kind: "internal", user: 1, body: "Idle timeout on the remote access profile was 10 minutes after last week's firmware update reset it. Raised to 8 hours, turned dead peer detection back on, and saved a config backup.", minutes: 90 },
      { at: 1500, contact: 4, via: "email", body: "Worked from home all day today with no drops. Thank you!" },
      { at: 3 * 1440, user: 1, body: "Great to hear. I'm resolving this; reply here if it comes back.", minutes: 30 },
      { at: 3 * 1440, kind: "system", body: "Status changed from Open to Resolved by Alex Morgan" },
      { at: 6 * 1440, kind: "system", body: "Closed automatically after 72 hours with no update" },
    ],
  },
  {
    client: 3, subject: "Set up new hire: warehouse coordinator (Ana Diaz)", category: "Onboarding", priority: "medium", status: "closed", source: "technician", contact: 13, assignee: 4,
    opened: 27 * 1440, resolvedAt: 5 * 1440, closedAt: 7 * 1440,
    details: "Ana Diaz starts as warehouse coordinator on the 1st. She needs:\n\n- A laptop and dock at desk 14\n- Email and the shared warehouse calendar\n- Access to the dispatch software (read only)\n- A badge for the dock door (we'll handle that)",
    replies: [
      { at: 50, user: 4, body: "Thanks Rachel. Ana's account and mailbox are created and the laptop and dock are ordered. I'll set everything up at her desk once it arrives.", minutes: 30 },
      { at: 3 * 1440, kind: "internal", user: 4, body: "Laptop and dock arrived on PO-1001. Imaged, enrolled, BitLocker on, dispatch software installed read-only. Set up at desk 14 with the second monitor.", minutes: 60, workType: 2 },
      { at: 5 * 1440 - 60, contact: 13, via: "email", body: "She's all set and loving the dual screens. Thank you!" },
      { at: 5 * 1440, kind: "system", body: "Status changed from Open to Resolved by Jordan Ellis" },
      { at: 7 * 1440, kind: "system", body: "Status changed from Resolved to Closed by Jordan Ellis" },
    ],
  },
  {
    client: 2, subject: "Imaging sensor not detected after workstation replacement", category: "Hardware", priority: "high", status: "closed", source: "portal", contact: 7, device: "HVD-WS-102", assignee: 3,
    opened: 22 * 1440, resolvedAt: 4 * 1440, closedAt: 7 * 1440,
    details: "Since the new PC went into operatory 1 the X-ray sensor isn't recognized. The imaging software says \"no device\". We moved two patients to operatory 2 today.",
    replies: [
      { at: 40, user: 3, body: "Sorry about the hassle, Nina. I'll connect to the new PC now and check the sensor driver.", minutes: 30 },
      { at: 180, kind: "internal", user: 3, body: "Sensor driver was missing from the new image. Installed the imaging vendor's current driver package; the front USB port can't power the sensor, so it's on a rear port now. Added the driver to the HVD workstation image notes.", minutes: 45 },
      { at: 4 * 1440 - 120, contact: 7, via: "portal", body: "Working perfectly all week. Thanks Marcus." },
      { at: 4 * 1440, kind: "system", body: "Status changed from Open to Resolved by Marcus Lee" },
      { at: 7 * 1440, kind: "system", body: "Closed automatically after 72 hours with no update" },
    ],
  },
  {
    client: 1, subject: "Windows 10 desk keeps failing a cumulative update", category: "Software", priority: "medium", status: "on_hold", source: "alert", contact: 3, device: "SRA-WS-103", assignee: 4,
    opened: 9 * 1440, dueIn: 10 * 1440, holdAt: 5 * 1440, project: 1,
    details: "Monitoring reported that the monthly cumulative update failed to install on SRA-WS-103 three nights in a row.",
    replies: [
      { at: 120, kind: "internal", user: 4, body: "Fails with 0x800f0922: the recovery partition is too small for the update. This is one of the three Windows 10 desks in the refresh quote (Q-1001), so I'd rather replace it than resize partitions.", minutes: 25 },
      { at: 200, user: 4, body: "Hi Luis, your PC can't install this month's update because of how its disk was set up years ago. It's one of the three desks we've quoted to replace, so we'll swap it rather than patch it. Nothing you need to do for now.", minutes: 15 },
      { at: 4 * 1440, contact: 3, via: "email", body: "Sounds good. Dana approved the quote this morning." },
      { at: 5 * 1440, kind: "system", body: "Status changed from Open to On hold by Jordan Ellis" },
      { at: 5 * 1440 + 5, kind: "internal", user: 4, body: "Replacement desktops ordered on PO-1003. Waiting for delivery; on hold until then." },
    ],
  },
  {
    client: 2, subject: "Phones drop calls in operatory 3", category: "Network", priority: "low", status: "resolved", source: "portal", contact: 8, assignee: 3,
    opened: 6 * 1440, resolvedAt: 4 * 1440,
    details: "The desk phone in operatory 3 drops calls after a minute or two. Other phones are fine.",
    replies: [
      { at: 90, user: 3, body: "Thanks Sam. I'll check the phone's network port remotely first and come by tomorrow morning if needed.", minutes: 20 },
      { at: 1500, kind: "internal", user: 3, body: "Switch port 14 was negotiating 10 Mb half duplex. Replaced the patch cable behind the cabinet and the port came up at 1 Gb full. Test calls clean.", minutes: 40, workType: 2 },
      { at: 3 * 1440, contact: 8, via: "portal", body: "No dropped calls since the new cable. Thank you!" },
      { at: 4 * 1440, user: 3, body: "Glad it's fixed. Resolving this ticket now." },
      { at: 4 * 1440, kind: "system", body: "Status changed from Open to Resolved by Marcus Lee" },
    ],
  },
  {
    client: 2, subject: "New hygienist starting next week: account and email", category: "Onboarding", priority: "medium", status: "on_hold", source: "email", contact: 7, assignee: 2,
    opened: 4 * 1440, dueIn: 4 * 1440, holdAt: 1440,
    details: "We hired a new hygienist who starts next week. She'll need a login for the practice software and an email address.",
    replies: [
      { at: 45, user: 2, body: "Happy to set her up, Nina. Could you send her full name, start date, and which operatory she'll work in?", minutes: 10 },
      { at: 600, contact: 7, via: "email", body: "Her name is Leah Park, starting the 15th, operatory 2." },
      { at: 1440, kind: "internal", user: 2, body: "Account and mailbox created, license assigned, added to the Clinical group. Practice software login waits for her start date (vendor requires the signed user agreement).", minutes: 15 },
      { at: 1440, kind: "system", body: "Status changed from Open to On hold by Priya Shah" },
    ],
  },
  {
    client: 3, subject: "Shared mailbox for carrier claims", category: "Email", priority: "low", status: "open", source: "email", contact: 11, assignee: 1,
    opened: 3600, watchers: ["pedro.lopez@bluewater-logistics.example"],
    details: "We'd like a shared claims@ mailbox for freight damage claims so Pedro and I both see them.",
    replies: [
      { at: 60, user: 1, body: "Good idea, Megan. I'll create claims@bluewater-logistics.example and give you and Pedro access. It will show up in Outlook by itself within an hour.", minutes: 10 },
      { at: 240, kind: "internal", user: 1, body: "Created the shared mailbox, granted Megan and Pedro full access and send-as, added an auto-reply with the claims form link.", minutes: 30 },
      { at: 2900, contact: 11, via: "email", body: "It's working, thanks. Could Rachel get access too? She files most of the damage photos." },
    ],
  },
  {
    client: 1, subject: "Add new partner to the shared tax calendar", category: "Access and accounts", priority: "low", status: "resolved", source: "portal", contact: 1, assignee: 2,
    opened: 4300, resolvedAt: 3100,
    details: "Please give our new partner, Ellen Marsh, edit access to the shared tax deadlines calendar.",
    replies: [
      { at: 120, user: 2, body: "Done: Ellen can now edit the Tax Deadlines calendar. It may take a few minutes to appear in her calendar list.", minutes: 20 },
      { at: 900, contact: 1, via: "portal", body: "She sees it. Thanks Priya!" },
      { at: 3100, kind: "system", body: "Status changed from Open to Resolved by Priya Shah" },
    ],
  },
  {
    client: 1, subject: "Scanner at reception sends to the wrong folder", category: "Printing", priority: "medium", status: "open", source: "email", contact: 5, assignee: 2,
    opened: 2700, dueIn: -1200,
    details: "When I scan at the reception copier and pick my name, the PDF doesn't show up in my Scans folder anymore.",
    replies: [
      { at: 50, user: 2, body: "Hi Tom, could you send a photo or export of the copier's address book entry for your name? That tells me where it is sending the scans.", minutes: 15 },
      { at: 400, contact: 5, via: "email", body: "Attached the settings export from the copier screen." },
      { at: 600, kind: "internal", user: 2, body: "Address book entries still point at \\\\SRA-FS01\\Scans\\Old since the share move. Need the copier admin login from Redstone (copier lease vendor) to change them; called and left a message.", minutes: 15 },
    ],
  },
  {
    client: 1, subject: "File server almost out of space", category: "Hardware", priority: "high", status: "open", source: "alert", contact: 2, device: "SRA-FS01", assignee: 3,
    opened: 1800, watchers: ["dana.warren@summitridge-cpa.example"],
    details: "Monitoring alert: free space on C: of SRA-FS01 is below 10%.",
    replies: [
      { at: 0, kind: "system", body: "Opened from a monitoring alert: low disk space on SRA-FS01" },
      { at: 70, kind: "internal", user: 3, body: "Scans share holds 180 GB of 2019-2020 client folders; shadow copies use another 60 GB. Proposing to archive closed client folders to the backup archive.", minutes: 25 },
      { at: 90, user: 3, body: "Hi Kemi, the file server is nearly full. Can we move closed client folders from 2019 and earlier to the backup archive? They stay searchable and we can restore any of them within the hour.", minutes: 10 },
      { at: 400, contact: 2, via: "email", body: "Yes, please go ahead with anything older than 2020." },
    ],
  },
  {
    client: 3, subject: "Dispatch PC offline since yesterday", category: "Hardware", priority: "high", status: "open", source: "technician", contact: 12, device: "BWL-WS-102", assignee: 4,
    opened: 1560, dueIn: -120,
    details: "The dispatch PC by the loading dock hasn't checked in since yesterday afternoon.",
    replies: [
      { at: 30, user: 4, body: "Pedro, is the PC at the dock powered on? It stopped checking in yesterday at 3:40 pm.", minutes: 15 },
      { at: 200, contact: 12, via: "email", body: "It's on, but it says no network. The cable runs along the floor by the charger station." },
      { at: 260, kind: "internal", user: 4, body: "Most likely the patch cable got crushed by the forklift charger cart. Taking a replacement cable from stock and checking the switch port this afternoon.", minutes: 35, workType: 2 },
    ],
  },
  {
    client: 2, subject: "Monthly updates failed on hygiene room PC", category: "Software", priority: "medium", status: "open", source: "alert", device: "HVD-WS-101", assignee: 4,
    opened: 1200,
    details: "Monitoring alert: 2 updates failed to install on HVD-WS-101.",
    replies: [
      { at: 0, kind: "system", body: "Opened from a monitoring alert: updates failed on HVD-WS-101" },
      { at: 300, kind: "internal", user: 4, body: "Both failed with 0x80070002. Cleared the update cache and reset the update components; the retry is scheduled for tonight's maintenance window.", minutes: 30 },
    ],
  },
  {
    client: 3, subject: "Operations laptop needs a restart to finish updates", category: "Software", priority: "low", status: "new", source: "alert", device: "BWL-LT-202",
    opened: 420,
    details: "Monitoring alert: BWL-LT-202 has a restart pending for updates installed 19 days ago.",
    replies: [{ at: 0, kind: "system", body: "Opened from a monitoring alert: restart pending on BWL-LT-202" }],
  },
  {
    client: 1, subject: "Front desk PC needs a restart to finish updates", category: "Software", priority: "low", status: "new", source: "alert", device: "SRA-WS-102",
    opened: 300,
    details: "Monitoring alert: SRA-WS-102 has a restart pending for updates installed 19 days ago.",
    replies: [{ at: 0, kind: "system", body: "Opened from a monitoring alert: restart pending on SRA-WS-102" }],
  },
  {
    client: 2, subject: "Practice software slow on the imaging server", category: "Software", priority: "high", status: "open", source: "email", contact: 7, device: "HVD-APP01", assignee: 1,
    opened: 240, project: 2,
    details: "Charts take 20-30 seconds to open since this morning, on every PC. X-rays are even slower.",
    replies: [
      { at: 15, user: 1, body: "Thanks Nina. The imaging server's memory is at 91%, which explains the slowness. I'm looking at what's using it now.", minutes: 20 },
      { at: 70, kind: "internal", user: 1, body: "The imaging service has grown to 11 GB since last night's vendor update. Restarting it during lunch is safe; opened a case with the imaging vendor about the leak. Memory upgrade for APP01 is on the parts list.", minutes: 30 },
    ],
  },
  {
    client: 1, subject: "Threat alert: suspicious download on Dana's laptop", category: "Security", priority: "critical", status: "open", source: "alert", contact: 1, device: "SRA-LT-201", assignee: 2,
    opened: 120, watchers: ["kemi.okafor@summitridge-cpa.example"],
    details: "Monitoring alert: antivirus detected and quarantined a threat on SRA-LT-201 (Downloads\\invoice-2026.zip).",
    replies: [
      { at: 0, kind: "system", body: "Opened from a monitoring alert: threat detected on SRA-LT-201" },
      { at: 10, kind: "internal", user: 2, body: "Antivirus quarantined a script trojan inside invoice-2026.zip in Downloads. No other detections, no new startup items or scheduled tasks. Full scan running; mailbox rule check next.", minutes: 20 },
      { at: 25, user: 2, body: "Hi Dana, your laptop blocked a harmful file that arrived in a zip attachment. It was stopped before it could run. Please don't open that email again; I'm checking your mailbox for any others like it.", minutes: 15 },
      { at: 60, contact: 1, via: "email", body: "It looked like a client invoice. I didn't open the zip, only saved it." },
    ],
  },
  {
    client: 3, subject: "Label printer in bay 2 prints blank labels", category: "Printing", priority: "medium", status: "new", source: "portal", contact: 13,
    opened: 60,
    details: "The label printer in bay 2 feeds labels but they come out blank. We swapped the roll and it's the same. I attached the printer's configuration printout.",
    replies: [],
  },
  {
    client: 2, subject: "Front desk laptop: antivirus protection is off", category: "Security", priority: "high", status: "new", source: "alert", device: "HVD-LT-202",
    opened: 40,
    details: "Monitoring alert: real-time protection is turned off on HVD-LT-202.",
    replies: [{ at: 0, kind: "system", body: "Opened from a monitoring alert: antivirus real-time protection off on HVD-LT-202" }],
  },
];

export const tickets: Ticket[] = [];
export const replies: Reply[] = [];
export const timeEntries: TimeEntry[] = [];
const ticketEmails: Row[] = [];

let nextReply = 1;
let nextEntry = 1;
let nextEmail = 1;

ticketSeeds.forEach((s, i) => {
  const id = i + 1;
  const opened = s.opened;
  const at = (offset: number) => ago(opened - offset);
  const contact = s.contact ? contacts.find((c) => c.id === s.contact)! : null;
  const t: Ticket = {
    id, number: 1000 + id, subject: s.subject, details: s.details, status: s.status, priority: s.priority, source: s.source, category: s.category,
    requester_name: contact?.name ?? s.requester?.[0] ?? null, requester_email: contact?.email ?? s.requester?.[1] ?? null,
    client_id: s.client, client_name: clientName(s.client)!, contact_id: s.contact ?? null, device_id: s.device ? deviceByName(s.device).id : null,
    assigned_to: s.assignee ?? null, created_by: s.source === "technician" ? s.assignee ?? 1 : null, alert_id: null, billable: true,
    due_at: s.dueIn != null ? iso(s.dueIn * 60) : null, first_response_at: null,
    resolved_at: s.resolvedAt != null ? at(s.resolvedAt) : null, closed_at: s.closedAt != null ? at(s.closedAt) : null,
    created_at: ago(opened), updated_at: ago(opened), sla_policy_id: 1, project_id: s.project ?? null, watchers: s.watchers ?? [],
    on_hold_at: s.holdAt != null ? at(s.holdAt) : null,
  };
  for (const r of s.replies) {
    const createdAt = at(r.at);
    const kind = r.kind ?? "public";
    const reply: Reply = {
      id: nextReply++, ticket_id: id, kind, author_user_id: r.user ?? null, author_contact_id: r.contact ?? null,
      author_name: r.user ? userName(r.user) : r.contact ? contactName(r.contact) : null, body: r.body, minutes_worked: r.minutes ?? 0,
      via: r.via ?? "web", created_at: createdAt,
    };
    replies.push(reply);
    if (kind === "public" && r.user && !t.first_response_at) t.first_response_at = createdAt;
    if (r.minutes) {
      timeEntries.push({
        id: nextEntry++, user_id: r.user ?? null, ticket_id: id, client_id: s.client, reply_id: reply.id, work_type_id: r.workType ?? 1,
        started_at: iso(-(opened - r.at) * 60 - r.minutes * 60), minutes: r.minutes, notes: null, billable: true, invoice_id: null, invoice_number: null, agreement_id: null,
      });
    }
    if (kind === "public" && r.user && contact) {
      ticketEmails.push({
        id: nextEmail++, ticket_id: id, reply_id: reply.id, kind: "requester_reply", to_addrs: [contact.email], cc_addrs: t.watchers,
        status: "sent", last_error: null, attempts: 1, created_at: createdAt, sent_at: createdAt,
      });
    }
    if (createdAt > t.updated_at) t.updated_at = createdAt;
  }
  tickets.push(t);
});

// Time logged without a reply: on a ticket, for a client, and internal time.
const directTime: Omit<TimeEntry, "id" | "invoice_id" | "invoice_number" | "agreement_id">[] = [
  { user_id: 3, ticket_id: 10, client_id: 1, reply_id: null, work_type_id: 1, started_at: ago(180), minutes: 40, notes: "Archived 2014-2019 client folders to the backup archive; 212 GB freed.", billable: true },
  { user_id: 1, ticket_id: null, client_id: 1, reply_id: null, work_type_id: 2, started_at: ago(5 * 1440 + 600), minutes: 60, notes: "Quarterly network and backup review with Dana.", billable: true },
  { user_id: 1, ticket_id: null, client_id: null, reply_id: null, work_type_id: 4, started_at: ago(1440 + 120), minutes: 45, notes: "Cleaned up the onboarding checklist template.", billable: false },
  { user_id: 2, ticket_id: null, client_id: 3, reply_id: null, work_type_id: 1, started_at: ago(2 * 1440 + 300), minutes: 30, notes: "Reviewed backup job report with Owen.", billable: true },
];
for (const e of directTime) timeEntries.push({ ...e, id: nextEntry++, invoice_id: null, invoice_number: null, agreement_id: null });
for (const e of timeEntries) {
  // Harborview Dental's agreement covers its billable support time (it never reaches time and materials billing).
  if (e.client_id === 2 && e.billable && e.work_type_id !== 4) e.agreement_id = HVD_AGREEMENT.id;
}

// A timer running for the signed-in technician (shown in the top bar).
let timer: Row | null = { user_id: 1, ticket_id: 7, client_id: 3, work_type_id: 1, notes: "Adding Rachel to the claims mailbox", started_at: ago(12) };

// ---------------------------------------------------------------- ticket helpers

const STATUS_ORDER = ["new", "open", "on_hold", "resolved", "closed"];
const PRIORITY_ORDER = ["low", "medium", "high", "critical"];
const statusLabel: Record<string, string> = { new: "New", open: "Open", on_hold: "On hold", resolved: "Resolved", closed: "Closed" };
const priorityLabel: Record<string, string> = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };
const isOpen = (t: { status: string }) => t.status !== "resolved" && t.status !== "closed";
const ticketOf = (id: number | null | undefined) => (id ? tickets.find((t) => t.id === id) ?? null : null);

/** Whether time on this entry is billable after the ticket's and the work type's flags. */
function entryBillable(e: TimeEntry) {
  const wt = workTypes.find((w) => w.id === e.work_type_id);
  const t = ticketOf(e.ticket_id);
  return e.billable && (wt ? !!wt.billable : true) && (t ? t.billable : true);
}

/** Unbilled, uncovered, billable time: what billing.ts offers on the unbilled list. */
export const isUnbilled = (e: TimeEntry) => !e.invoice_id && !e.agreement_id && entryBillable(e) && (e.client_id ?? ticketOf(e.ticket_id)?.client_id) != null;

function slaFields(t: Ticket) {
  const p = slaPolicies.find((x) => x.id === t.sla_policy_id);
  if (!p) return { sla_policy_name: null, response_due_at: null, resolve_due_at: null, sla_paused_at: null, sla_paused_minutes: 0, sla_response_breached: false, sla_resolve_breached: false };
  const created = Date.parse(t.created_at);
  const responseDue = created + (p.response[t.priority] ?? 240) * 60_000;
  const resolveDue = created + (p.resolve[t.priority] ?? 2880) * 60_000;
  const paused = p.pause_on_hold && t.status === "on_hold" ? t.on_hold_at ?? t.updated_at : null;
  const open = isOpen(t);
  const now = Date.now();
  return {
    sla_policy_name: p.name, response_due_at: new Date(responseDue).toISOString(), resolve_due_at: new Date(resolveDue).toISOString(),
    sla_paused_at: paused, sla_paused_minutes: 0,
    sla_response_breached: open && !t.first_response_at && now > responseDue,
    sla_resolve_breached: open && !paused && now > resolveDue,
  };
}

/** A ticket the way `GET /tickets` returns it. */
export function ticketRow(t: Ticket) {
  const { watchers: _w, on_hold_at: _h, ...base } = t;
  const own = replies.filter((r) => r.ticket_id === t.id && r.kind !== "system");
  const entries = timeEntries.filter((e) => e.ticket_id === t.id);
  return {
    ...base,
    client_name: clientName(t.client_id), contact_name: contactName(t.contact_id), assigned_name: userName(t.assigned_to),
    created_by_name: userName(t.created_by), device_name: deviceName(t.device_id),
    reply_count: own.length, minutes_total: entries.reduce((n, e) => n + e.minutes, 0),
    minutes_unbilled: entries.filter((e) => !e.invoice_id).reduce((n, e) => n + e.minutes, 0),
    last_reply_at: own.reduce<string | null>((m, r) => (!m || r.created_at > m ? r.created_at : m), null),
    custom_fields: {},
    ...slaFields(t),
  };
}

function replyView(r: Reply) {
  const e = timeEntries.find((x) => x.reply_id === r.id);
  const wt = workTypes.find((w) => w.id === e?.work_type_id);
  return { ...r, minutes_worked: e?.minutes ?? 0, invoice_id: e?.invoice_id ?? null, work_type_id: e?.work_type_id ?? null, work_type_name: wt?.name ?? null };
}

/** A ticket with its replies, attachments, watchers, and email log: what every ticket write returns. */
export function ticketDetail(t: Ticket) {
  return {
    ...ticketRow(t),
    replies: replies.filter((r) => r.ticket_id === t.id).sort((a, b) => a.created_at.localeCompare(b.created_at) || a.id - b.id).map(replyView),
    attachments: files.filter((f) => f.entity_type === "ticket" && f.entity_id === t.id).map(fileView),
    watchers: [...t.watchers],
    emails: ticketEmails.filter((e) => e.ticket_id === t.id).map(({ ticket_id: _t, ...e }) => e),
  };
}

function systemNote(t: Ticket, body: string) {
  replies.push({ id: nextReply++, ticket_id: t.id, kind: "system", author_user_id: null, author_contact_id: null, author_name: null, body, minutes_worked: 0, via: "web", created_at: nowIso() });
}

function setStatus(t: Ticket, status: string) {
  if (!STATUS_ORDER.includes(status)) throw new DemoError(400, `unknown status ${status}`, "validation");
  if (status === t.status) return;
  systemNote(t, `Status changed from ${statusLabel[t.status]} to ${statusLabel[status]} by ${me.name}`);
  t.status = status;
  if (status === "resolved") { t.resolved_at = nowIso(); t.closed_at = null; }
  else if (status === "closed") { t.closed_at = nowIso(); t.resolved_at ??= t.closed_at; }
  else { t.resolved_at = null; t.closed_at = null; }
  t.on_hold_at = status === "on_hold" ? nowIso() : null;
}

function assign(t: Ticket, to: number | null) {
  if (to === t.assigned_to) return;
  if (to != null && !users.some((u) => u.id === to)) throw new DemoError(400, "assigned_to must be an active user", "validation");
  const from = userName(t.assigned_to);
  const next = userName(to);
  systemNote(t, !from ? `Assigned to ${next} by ${me.name}` : !next ? `Unassigned from ${from} by ${me.name}` : `Assignment changed from ${from} to ${next} by ${me.name}`);
  t.assigned_to = to;
}

const numOrNull = (v: unknown) => (v == null || v === "" ? null : Number(v));

function patchTicket(t: Ticket, b: Row) {
  const reopening = b.status != null && b.status !== "closed";
  if (t.status === "closed" && !reopening) throw new DemoError(409, "The ticket is closed. Reopen it to make changes.", "closed");
  if ("subject" in b) {
    const s = String(b.subject ?? "").trim();
    if (!s) throw new DemoError(400, "subject cannot be empty", "validation");
    t.subject = s;
  }
  if ("details" in b) t.details = String(b.details ?? "");
  for (const k of ["category", "requester_name", "requester_email"] as const) if (k in b) t[k] = b[k] ? String(b[k]) : null;
  if ("billable" in b) t.billable = !!b.billable;
  if ("due_at" in b) t.due_at = b.due_at ? new Date(b.due_at).toISOString() : null;
  if ("sla_policy_id" in b) t.sla_policy_id = numOrNull(b.sla_policy_id);
  if ("project_id" in b) t.project_id = numOrNull(b.project_id);
  if ("client_id" in b && b.client_id && Number(b.client_id) !== t.client_id) {
    t.client_id = Number(b.client_id);
    t.client_name = clientName(t.client_id) ?? "";
    if (!("contact_id" in b)) t.contact_id = null;
    if (!("device_id" in b)) t.device_id = null;
  }
  if ("contact_id" in b) {
    t.contact_id = numOrNull(b.contact_id);
    const c = contacts.find((x) => x.id === t.contact_id);
    if (c) { t.requester_name = c.name; t.requester_email = c.email; }
  }
  if ("device_id" in b) t.device_id = numOrNull(b.device_id);
  if (b.priority && b.priority !== t.priority) {
    if (!PRIORITY_ORDER.includes(b.priority)) throw new DemoError(400, `unknown priority ${b.priority}`, "validation");
    systemNote(t, `Priority changed from ${priorityLabel[t.priority]} to ${priorityLabel[b.priority]} by ${me.name}`);
    t.priority = b.priority;
  }
  if ("assigned_to" in b) assign(t, numOrNull(b.assigned_to));
  if (b.status) setStatus(t, b.status);
  t.updated_at = nowIso();
}

function ticketList(c: Ctx) {
  const q = c.query;
  const multi = (k: string) => (q.get(k) ?? "").split(",").filter(Boolean);
  let rows = tickets.map(ticketRow);
  for (const k of ["device_id", "contact_id", "project_id"]) {
    const v = q.get(k);
    if (v) rows = rows.filter((t) => String((t as Row)[k]) === v);
  }
  const statuses = multi("status");
  if (statuses.length) rows = rows.filter((t) => statuses.includes(t.status));
  const priorities = multi("priority");
  if (priorities.length) rows = rows.filter((t) => priorities.includes(t.priority));
  if (q.get("open") === "1") rows = rows.filter(isOpen);
  if (q.get("overdue") === "1") rows = rows.filter((t) => isOpen(t) && t.due_at && Date.parse(t.due_at) < Date.now());
  const who = q.get("assigned_to");
  if (who === "me") rows = rows.filter((t) => t.assigned_to === me.id);
  else if (who === "none") rows = rows.filter((t) => t.assigned_to == null);
  else if (who) rows = rows.filter((t) => String(t.assigned_to) === who);
  const sla = q.get("sla");
  if (sla === "breached") rows = rows.filter((t) => t.sla_response_breached || t.sla_resolve_breached);
  if (sla === "due_soon") {
    const soon = Date.now() + 2 * 3600_000;
    rows = rows.filter((t) => isOpen(t) && !t.sla_paused_at && [!t.first_response_at ? t.response_due_at : null, t.resolve_due_at].some((d) => d && Date.parse(d) > Date.now() && Date.parse(d) < soon));
  }
  const text = (q.get("q") ?? "").trim().toLowerCase();
  if (text) {
    const n = text.replace(/^#/, "");
    rows = rows.filter((t) => String(t.number).startsWith(n) || [t.subject, t.requester_name, t.requester_email, t.contact_name].some((s) => (s ?? "").toLowerCase().includes(text)));
  }
  rows = sortRows(rows, q.get("sort") || "-created_at", { status: STATUS_ORDER, priority: PRIORITY_ORDER });
  return list(rows, without(c, "q", "sort", "status", "priority", "device_id", "contact_id", "project_id", "open", "overdue", "assigned_to", "sla"));
}

function ticketSummary(c: Ctx) {
  const cid = c.query.get("client_id");
  const rows = tickets.filter((t) => !cid || String(t.client_id) === cid).map(ticketRow);
  const open = rows.filter(isOpen);
  return {
    by_status: Object.fromEntries(STATUS_ORDER.map((s) => [s, rows.filter((t) => t.status === s).length])),
    open: open.length,
    mine_open: open.filter((t) => t.assigned_to === me.id).length,
    unassigned_open: open.filter((t) => t.assigned_to == null).length,
    overdue: open.filter((t) => t.due_at && Date.parse(t.due_at) < Date.now()).length,
    sla_breached: open.filter((t) => t.sla_response_breached || t.sla_resolve_breached).length,
  };
}

function createTicket(b: Row) {
  required(b, "subject");
  const contact = contacts.find((c) => c.id === numOrNull(b.contact_id));
  const device = devices.find((d) => d.id === numOrNull(b.device_id));
  const clientId = numOrNull(b.client_id) ?? contact?.client_id ?? device?.client_id ?? null;
  if (!clientId) throw new DemoError(400, "Choose a client", "validation");
  const assignee = numOrNull(b.assigned_to);
  const t: Ticket = {
    id: newId(), number: Math.max(...tickets.map((x) => x.number), 1000) + 1, subject: String(b.subject).trim(), details: String(b.details ?? ""),
    status: b.status ?? (assignee ? "open" : "new"), priority: b.priority ?? "medium", source: "technician", category: b.category || null,
    requester_name: contact?.name ?? (b.requester_name || null), requester_email: contact?.email ?? (b.requester_email || null),
    client_id: clientId, client_name: clientName(clientId) ?? "", contact_id: contact?.id ?? null, device_id: device?.id ?? null,
    assigned_to: assignee, created_by: me.id, alert_id: null, billable: b.billable ?? true, due_at: b.due_at ? new Date(b.due_at).toISOString() : null,
    first_response_at: null, resolved_at: null, closed_at: null, created_at: nowIso(), updated_at: nowIso(), sla_policy_id: 1,
    project_id: numOrNull(b.project_id), watchers: [], on_hold_at: null,
  };
  tickets.push(t);
  return ticketDetail(t);
}

function addReply(t: Ticket, b: Row) {
  if (t.status === "closed") throw new DemoError(409, "The ticket is closed. Reopen it to reply.", "closed");
  const body = String(b.body ?? "");
  if (!body.trim()) throw new DemoError(400, "body is required", "validation");
  const kind = b.kind === "internal" ? "internal" : "public";
  const minutes = Math.max(0, Math.min(10080, Number(b.minutes_worked) || 0));
  const reply: Reply = {
    id: nextReply++, ticket_id: t.id, kind, author_user_id: me.id, author_contact_id: null, author_name: me.name, body, minutes_worked: minutes, via: "web", created_at: nowIso(),
  };
  replies.push(reply);
  if (minutes) {
    timeEntries.push({
      id: nextEntry++, user_id: me.id, ticket_id: t.id, client_id: t.client_id, reply_id: reply.id, work_type_id: numOrNull(b.work_type_id) ?? 1,
      started_at: iso(-minutes * 60), minutes, notes: null, billable: true, invoice_id: null, invoice_number: null, agreement_id: null,
    });
  }
  if (kind === "public" && !t.first_response_at) t.first_response_at = reply.created_at;
  if (b.status) setStatus(t, b.status);
  else if (t.status === "new") setStatus(t, "open");
  t.updated_at = nowIso();
  return ticketDetail(t);
}

function editReply(t: Ticket, r: Reply, b: Row) {
  if (t.status === "closed") throw new DemoError(409, "The ticket is closed.", "closed");
  if (r.kind === "system") throw new DemoError(400, "system notes cannot be changed", "validation");
  if ("body" in b) {
    if (!String(b.body ?? "").trim()) throw new DemoError(400, "body is required", "validation");
    r.body = String(b.body);
  }
  if (b.kind === "public" || b.kind === "internal") r.kind = b.kind;
  if ("minutes_worked" in b) {
    const minutes = Math.max(0, Number(b.minutes_worked) || 0);
    const e = timeEntries.find((x) => x.reply_id === r.id);
    if (e?.invoice_id && minutes !== e.minutes) throw new DemoError(409, "This time is on an invoice and cannot change.", "invoiced");
    if (e && minutes) e.minutes = minutes;
    else if (e) timeEntries.splice(timeEntries.indexOf(e), 1);
    else if (minutes) {
      timeEntries.push({
        id: nextEntry++, user_id: r.author_user_id, ticket_id: t.id, client_id: t.client_id, reply_id: r.id, work_type_id: 1,
        started_at: r.created_at, minutes, notes: null, billable: true, invoice_id: null, invoice_number: null, agreement_id: null,
      });
    }
    r.minutes_worked = minutes;
  }
  t.updated_at = nowIso();
  return ticketDetail(t);
}

function mergeTicket(source: Ticket, b: Row) {
  const target = find(tickets, b.into_ticket_id, "ticket");
  if (target.id === source.id) throw new DemoError(400, "A ticket cannot be merged into itself.", "validation");
  if (target.client_id !== source.client_id) throw new DemoError(400, "Both tickets must belong to the same client.", "validation");
  if (source.status === "closed" || target.status === "closed") throw new DemoError(409, "Closed tickets cannot be merged.", "closed");
  for (const r of replies) if (r.ticket_id === source.id) r.ticket_id = target.id;
  for (const e of timeEntries) if (e.ticket_id === source.id) e.ticket_id = target.id;
  for (const f of files) if (f.entity_type === "ticket" && f.entity_id === source.id) f.entity_id = target.id;
  target.watchers = [...new Set([...target.watchers, ...source.watchers])];
  const note = (t: Ticket, body: string) => replies.push({ id: nextReply++, ticket_id: t.id, kind: "internal", author_user_id: me.id, author_contact_id: null, author_name: me.name, body, minutes_worked: 0, via: "web", created_at: nowIso() });
  note(target, `Ticket #${source.number} (${source.subject}) was merged into this ticket.\n\n${source.details}`);
  note(source, `Merged into ticket #${target.number}.`);
  setStatus(source, "closed");
  source.updated_at = target.updated_at = nowIso();
  return ticketDetail(target);
}

// ---------------------------------------------------------------- time

function timeRow(e: TimeEntry) {
  const t = ticketOf(e.ticket_id);
  const wt = workTypes.find((w) => w.id === e.work_type_id);
  const clientId = t?.client_id ?? e.client_id;
  return {
    id: e.id, user_id: e.user_id, user_name: userName(e.user_id), ticket_id: e.ticket_id, ticket_number: t?.number ?? null, ticket_subject: t?.subject ?? null,
    client_id: clientId, client_name: clientName(clientId), reply_id: e.reply_id, work_type_id: e.work_type_id, work_type_name: wt?.name ?? null,
    started_at: e.started_at, minutes: e.minutes, notes: e.notes, billable: entryBillable(e), entry_billable: e.billable,
    invoice_id: e.invoice_id, invoice_number: e.invoice_number, agreement_id: e.agreement_id,
    agreement_name: e.agreement_id === HVD_AGREEMENT.id ? HVD_AGREEMENT.name : null,
  };
}

function logTime(b: Row, userId: number) {
  const minutes = Math.round(Number(b.minutes));
  if (!(minutes >= 1 && minutes <= 10080)) throw new DemoError(400, "minutes must be between 1 and 10080", "validation");
  const t = ticketOf(numOrNull(b.ticket_id));
  if (t?.status === "closed") throw new DemoError(409, "The ticket is closed.", "closed");
  const e: TimeEntry = {
    id: nextEntry++, user_id: userId, ticket_id: t?.id ?? null, client_id: t?.client_id ?? numOrNull(b.client_id), reply_id: null,
    work_type_id: numOrNull(b.work_type_id) ?? 1, started_at: b.started_at ? new Date(b.started_at).toISOString() : iso(-minutes * 60), minutes,
    notes: b.notes ? String(b.notes) : null, billable: b.billable ?? true, invoice_id: null, invoice_number: null, agreement_id: null,
  };
  timeEntries.push(e);
  if (t) t.updated_at = nowIso();
  return e;
}

function timerView() {
  if (!timer) return null;
  const t = ticketOf(timer.ticket_id);
  const clientId = t?.client_id ?? timer.client_id;
  return {
    ...timer, ticket_number: t?.number ?? null, ticket_subject: t?.subject ?? null, client_id: clientId, client_name: clientName(clientId),
    work_type_name: workTypes.find((w) => w.id === timer!.work_type_id)?.name ?? null, seconds: Math.max(0, Math.round((Date.now() - Date.parse(timer.started_at)) / 1000)),
  };
}

function stopTimer(b: Row) {
  if (!timer) throw new DemoError(409, "No timer is running.", "no_timer");
  const t = timer;
  timer = null;
  if (b.discard) return { entry: null };
  const minutes = Math.max(1, Math.round((Date.now() - Date.parse(t.started_at)) / 60000));
  const e = logTime({ ticket_id: t.ticket_id, client_id: t.client_id, minutes, work_type_id: b.work_type_id ?? t.work_type_id, notes: b.notes ?? t.notes, started_at: t.started_at }, t.user_id);
  return { entry: timeRow(e) };
}

const localDay = (ts: string) => {
  const d = new Date(ts);
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
};

// ---------------------------------------------------------------- projects

export const projects: Row[] = [
  { id: 1, client_id: 1, name: "Windows 11 desktop refresh", description: "Replace the last three Windows 10 desktops (tax and audit desks) with new small form factor PCs, migrate profiles, and recycle the old units.", status: "active", manager_id: 4, starts_on: dateOnly(-9), due_on: dateOnly(21), budget_hours: 8, budget_amount: 3297, quote_id: 1, completed_at: null },
  { id: 2, client_id: 2, name: "Imaging server performance", description: "Stabilize the imaging service and upgrade memory on HVD-APP01.", status: "active", manager_id: 3, starts_on: dateOnly(-1), due_on: dateOnly(14), budget_hours: 6, budget_amount: null, quote_id: null, completed_at: null },
  { id: 3, client_id: 3, name: "Warehouse wireless upgrade", description: "Site survey and six ceiling access points for the warehouse and loading docks.", status: "planned", manager_id: 3, starts_on: dateOnly(14), due_on: dateOnly(45), budget_hours: 12, budget_amount: 6800, quote_id: 2, completed_at: null },
  { id: 4, client_id: 1, name: "Busy-season readiness", description: "Remote access, backups, and printer checks before tax season.", status: "completed", manager_id: 1, starts_on: dateOnly(-40), due_on: dateOnly(-25), budget_hours: 6, budget_amount: null, quote_id: null, completed_at: iso(-28 * 86400) },
].map((p) => ({ ...p, created_at: p.starts_on, updated_at: iso(-86400) }));

/** Quote numbers for projects started from a quote; billing.ts fills this in. */
export const quoteNumbers: Record<number, string> = {};

function projectRow(p: Row): Row {
  const own = tickets.filter((t) => t.project_id === p.id);
  const ids = new Set(own.map((t) => t.id));
  return {
    ...p, client_name: clientName(p.client_id), manager_name: userName(p.manager_id), tickets: own.length,
    tickets_done: own.filter((t) => !isOpen(t)).length, minutes: timeEntries.filter((e) => e.ticket_id != null && ids.has(e.ticket_id)).reduce((n, e) => n + e.minutes, 0),
    quote_number: p.quote_id ? quoteNumbers[p.quote_id] ?? null : null,
    overdue: !!p.due_on && !["completed", "canceled"].includes(p.status) && Date.parse(p.due_on) < Date.now() - 86400_000,
  };
}

// ---------------------------------------------------------------- folders, documents, files

export const folders: Row[] = [
  { id: 1, name: "Procedures", kind: "document", parent_id: null, client_id: null },
  { id: 2, name: "Onboarding", kind: "document", parent_id: null, client_id: null },
  { id: 3, name: "Network", kind: "document", parent_id: null, client_id: 1 },
  { id: 4, name: "Imaging", kind: "document", parent_id: null, client_id: 2 },
  { id: 5, name: "Warehouse", kind: "document", parent_id: null, client_id: 3 },
  { id: 6, name: "Contracts", kind: "file", parent_id: null, client_id: 1 },
  { id: 7, name: "Diagrams", kind: "file", parent_id: null, client_id: 3 },
  { id: 8, name: "Security", kind: "document", parent_id: 1, client_id: null },
].map((f, i) => ({ ...f, created_at: iso(-(200 - i * 10) * 86400) }));
const folderName = (id: number | null | undefined) => folders.find((f) => f.id === id)?.name ?? null;

const doc = (id: number, clientId: number | null, folderId: number | null, title: string, content: string, opts: { template?: boolean; portal?: boolean; by?: number; edited?: number; age?: number } = {}) => ({
  id, client_id: clientId, folder_id: folderId, title, content, is_template: !!opts.template, portal_visible: !!opts.portal,
  created_by: opts.by ?? 1, updated_by: opts.by ?? 1, archived_at: null, created_at: iso(-(opts.age ?? 120) * 86400), updated_at: iso(-(opts.edited ?? 10) * 86400),
});

export const documents: Row[] = [
  doc(1, null, 2, "New user onboarding checklist", `# New user onboarding

Copy this checklist into the onboarding ticket and tick items off as you go.

## Before the start date
- [ ] Account created with the client's naming standard
- [ ] Mailbox and license assigned
- [ ] Added to the right security and distribution groups
- [ ] Line-of-business software access requested (some vendors need a signed user agreement)
- [ ] Device ordered or taken from stock

## On the first day
- [ ] Device imaged, enrolled in monitoring, disk encryption on
- [ ] Multi-factor sign-in set up with the user
- [ ] Printers and scan-to-folder tested
- [ ] Welcome email with how to reach the help desk`, { template: true, edited: 1, age: 300 }),
  doc(2, null, 1, "Finishing a pending restart after updates", `# Pending restart after updates

Monitoring flags a device when updates have been waiting for a restart for more than 7 days.

1. Check who is signed in (device page, **Logged in users**).
2. If someone is working, message them and offer a time. Never restart a server during business hours.
3. Restart from the device page, or schedule it for the maintenance window.
4. After it comes back, confirm the update history shows the updates as installed and the alert clears.

> Front desk and dispatch PCs: always ask first. They run check-in and dispatch screens all day.`, { portal: false, by: 2, edited: 30, age: 250 }),
  doc(3, null, 8, "Responding to a threat alert", `# Threat alert response

1. **Contain.** If the threat is active or the device shows other suspicious activity, isolate it from the network from the device page.
2. **Confirm** what was detected, where, and whether antivirus quarantined it.
3. **Look for persistence:** startup items, scheduled tasks, new services, browser extensions.
4. **Check the mailbox** the file came from for forwarding rules and similar messages.
5. **Full scan**, then release isolation.
6. **Tell the user** in plain words what happened and what to watch for. Log everything as internal notes.

Escalate to Alex for anything involving credentials, finance staff, or more than one device.`, { by: 1, edited: 14, age: 200 }),
  doc(4, null, 1, "Freeing disk space on a file server", `# Freeing space on a file server

- Run a folder size report on the data volume and sort by size.
- Look at shadow copy storage (\`vssadmin list shadowstorage\`); cap it at 10-15% of the volume.
- Old client or project folders: agree with the client which years can move to the backup archive.
- Never delete user data without written approval in the ticket.
- Clear the update cache and old installer files on the system drive only.`, { by: 3, edited: 45, age: 180 }),
  doc(5, 1, 3, "Network overview", `# Summit Ridge Accounting network

| Item | Value |
| --- | --- |
| Internet | Granite Peak Fiber, 500 Mbps, static 192.0.2.80/29 |
| Firewall | Office firewall at 10.30.0.1, remote access VPN for staff |
| Servers | SRA-DC01 (domain, DNS, DHCP), SRA-FS01 (files and scans), SRA-APP01 (tax software database) |
| Wi-Fi | SRA-Staff (WPA3, domain sign-in), SRA-Guest (internet only) |
| Copier | Reception copier, leased from Redstone Office Equipment |

Backups run nightly at 11 pm to the local appliance and replicate offsite by 4 am.`, { by: 1, edited: 6, age: 160 }),
  doc(6, 1, null, "Scan-to-folder setup for the reception copier", `# Scan to folder

Scans go to \`\\\\SRA-FS01\\Scans\\<username>\`. The copier signs in with the **svc-scan** account (credential: *Copier scan service account*).

To change destinations you need the copier admin login, which Redstone Office Equipment keeps. Call their service line and ask for a remote session.`, { by: 2, edited: 1, age: 90 }),
  doc(7, 2, 4, "Imaging server: practice software and sensor drivers", `# Imaging at Harborview Dental

- **HVD-APP01** runs the practice management database and the imaging service.
- Each operatory PC needs the imaging vendor's sensor driver package. The front USB ports cannot power the sensors: use a rear port.
- Vendor support: Narrows Dental Imaging Service, (253) 555-0192, contract number on the vendor record.
- Updates to the imaging service are installed by the vendor after hours. Restarting the service during the day logs everyone out of imaging, so warn the front desk first.`, { by: 3, edited: 15, age: 140 }),
  doc(8, 2, null, "After-hours contacts and building access", `# After hours

- Alarm company and door codes: ask Nina Rivera; never stored here.
- Dr. Kim approves any after-hours work on the servers.
- The server closet is behind the sterilization room; the key is with the front desk.`, { by: 1, edited: 60, age: 130, portal: true }),
  doc(9, 3, 5, "Dispatch workstation setup", `# Dispatch PCs

Dispatch PCs run the routing and dispatch software full screen on two monitors.

- Auto sign-in is **off**; each dispatcher signs in with their own account.
- Restarts only between 9 pm and 4 am.
- The PC at the loading dock is on a long patch cable along the floor. Check it first when the PC goes offline.`, { by: 4, edited: 1, age: 110 }),
  doc(10, 3, 5, "Label printers in the warehouse", `# Label printers

Bays 1-4 each have a thermal label printer on the warehouse network (10.10.40.50-53). Live Oak Label Supply services them under a maintenance plan.

**Blank labels** usually mean the label stock was loaded upside down, or direct thermal labels are being used with a ribbon setting (or the other way around). Print a configuration label and check the media type.`, { by: 4, edited: 20, age: 100 }),
];
const docVersions: Row[] = [
  { id: 1, document_id: 1, title: "New user onboarding checklist", content: "# New user onboarding\n\n- Account\n- Mailbox\n- Device", size: 52, created_by: 2, created_at: iso(-120 * 86400) },
  { id: 2, document_id: 1, title: "New user onboarding checklist", content: "# New user onboarding\n\n- Account created\n- Mailbox and license\n- Groups\n- Device ordered\n- Welcome email", size: 98, created_by: 1, created_at: iso(-30 * 86400) },
  { id: 3, document_id: 6, title: "Scan to folder (reception)", content: "# Scan to folder\n\nScans go to `\\\\SRA-FS01\\Scans\\Old\\<username>`.", size: 70, created_by: 2, created_at: iso(-60 * 86400) },
];

// As the server: a heading on the first line is left out.
const excerpt = (content: string) => content.replace(/^\s*#[^\n]*\n/, "").replace(/\s+/g, " ").trim().slice(0, 200);
function docView(d: Row, full: boolean) {
  const { content, ...rest } = d;
  return {
    ...rest, ...(full ? { content } : { excerpt: excerpt(content) }), client_name: clientName(d.client_id), folder_name: folderName(d.folder_id),
    created_by_name: userName(d.created_by), updated_by_name: userName(d.updated_by), version_count: docVersions.filter((v) => v.document_id === d.id).length,
  };
}

export const files: Row[] = [
  { id: 1, client_id: 1, folder_id: 6, entity_type: null, entity_id: null, name: "Managed services agreement 2026.pdf", mime: "application/pdf", size: 284_311, description: "Signed agreement and rate sheet.", uploaded_by: 1, age: 300 },
  { id: 2, client_id: 1, folder_id: null, entity_type: null, entity_id: null, name: "Office network diagram.pdf", mime: "application/pdf", size: 142_870, description: null, uploaded_by: 1, age: 160 },
  { id: 3, client_id: 2, folder_id: null, entity_type: null, entity_id: null, name: "Imaging vendor support contract.pdf", mime: "application/pdf", size: 98_404, description: "Renews every March.", uploaded_by: 3, age: 140 },
  { id: 4, client_id: 3, folder_id: 7, entity_type: null, entity_id: null, name: "Warehouse floor plan with access point locations.pdf", mime: "application/pdf", size: 1_204_551, description: "From the wireless site survey walkthrough.", uploaded_by: 3, age: 4 },
  { id: 5, client_id: 3, folder_id: null, entity_type: null, entity_id: null, name: "Phone line inventory.xlsx", mime: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", size: 23_118, description: null, uploaded_by: 4, age: 75 },
  { id: 6, client_id: 1, folder_id: null, entity_type: "ticket", entity_id: 9, name: "copier-scan-settings-export.pdf", mime: "application/pdf", size: 61_240, description: null, uploaded_by: null, age: 1.6 },
  { id: 7, client_id: 3, folder_id: null, entity_type: "ticket", entity_id: 17, name: "bay2-printer-configuration.txt", mime: "text/plain", size: 3_412, description: null, uploaded_by: null, age: 0.04 },
].map(({ age, ...f }) => ({ ...f, sha256: fakeHash(f.name), created_at: iso(-age * 86400) }));

/** A stable hex string for the demo's file records (not a real digest). */
function fakeHash(s: string) {
  let h = 0x811c9dc5;
  let out = "";
  for (let i = 0; out.length < 64; i++) {
    h = Math.imul(h ^ s.charCodeAt(i % s.length) ^ i, 16777619) >>> 0;
    out += h.toString(16).padStart(8, "0");
  }
  return out.slice(0, 64);
}

function fileView(f: Row) {
  return { ...f, client_name: clientName(f.client_id), folder_name: folderName(f.folder_id), uploaded_by_name: f.uploaded_by ? userName(f.uploaded_by) : f.entity_type === "ticket" ? contactName(ticketOf(f.entity_id)?.contact_id) : null };
}

// ---------------------------------------------------------------- credentials (no secrets are ever stored here)

type CredSeed = [clientId: number, name: string, description: string | null, uri: string | null, opts: { user?: boolean; otp?: boolean; notes?: boolean; important?: boolean; device?: string; contact?: number; vendor?: number; changed?: number }];
const credSeeds: CredSeed[] = [
  [1, "Domain administrator", "Break-glass domain admin for SUMMITRIDGE.", null, { user: true, important: true, device: "SRA-DC01", changed: 75, notes: true }],
  [1, "Cloud email admin", "Global administrator for the firm's email tenant.", "https://admin.cloud-mail.example", { user: true, otp: true, important: true, changed: 40 }],
  [1, "Office firewall", "Web admin for the office firewall.", "https://10.30.0.1:8443", { user: true, changed: 120 }],
  [1, "Copier scan service account", "svc-scan, used by the reception copier for scan to folder.", null, { user: true, device: "SRA-FS01", vendor: 5, changed: 400 }],
  [1, "Tax software admin portal", "License and user admin for the tax preparation software.", "https://portal.tax-software.example", { user: true, contact: 1, changed: 200 }],
  [1, "Wi-Fi: SRA-Staff", "Pre-shared key for devices that cannot use domain sign-in.", null, { changed: 220 }],
  [2, "Domain administrator", "Break-glass domain admin for HARBORVIEW.", null, { user: true, important: true, device: "HVD-DC01", changed: 60, notes: true }],
  [2, "Practice management software admin", "Admin login for the practice management software.", null, { user: true, important: true, device: "HVD-APP01", contact: 7, changed: 150 }],
  [2, "Imaging service account", "Runs the imaging service on HVD-APP01.", null, { user: true, device: "HVD-APP01", vendor: 6, changed: 300 }],
  [2, "Phone system portal", "Bayside Voice Systems customer portal.", "https://portal.bayside-voice.example", { user: true, otp: true, vendor: 7, changed: 90 }],
  [2, "Wi-Fi: HVD-Guest", "Waiting room guest network.", null, { changed: 30 }],
  [3, "Domain administrator", "Break-glass domain admin for BLUEWATER.", null, { user: true, important: true, device: "BWL-DC01", changed: 50, notes: true }],
  [3, "Dispatch software admin", "Admin console for the routing and dispatch software.", "https://dispatch.bluewater-logistics.example/admin", { user: true, important: true, contact: 12, changed: 110 }],
  [3, "Claims shared mailbox", "claims@bluewater-logistics.example (shared, no direct sign-in).", null, { user: true, contact: 11, changed: 2 }],
  [3, "Label printer web admin", "Same login on all four bay printers.", "http://10.10.40.50", { user: true, vendor: 9, changed: 500 }],
  [3, "Internet router (ISP)", "Coastal Plain Fiber handoff router.", "https://203.0.113.1", { user: true, vendor: 8, changed: 260 }],
];
export const credentials: Row[] = credSeeds.map(([clientId, name, description, uri, o], i) => ({
  id: i + 1, client_id: clientId, name, description, uri, contact_id: o.contact ?? null, vendor_id: o.vendor ?? null, device_id: o.device ? deviceByName(o.device).id : null,
  netbox_object_type: null, netbox_object_id: null, important: !!o.important, password_changed_at: o.changed ? iso(-o.changed * 86400) : null,
  has_username: !!o.user, has_password: true, has_otp_secret: !!o.otp, has_notes: !!o.notes,
  archived_at: null, created_at: iso(-(330 - i * 7) * 86400), updated_at: iso(-((o.changed ?? 30) - 1) * 86400),
}));
// The credential import. The demo never reads the uploaded file: any file previews as this sample export, and the
// import adds the chosen sample records (with their has_* flags, no secrets) until the page is reloaded.
type ImportSeed = [name: string, kind: string, username: string, uri: string, folder: string,
  o: { otp?: boolean; notes?: boolean; fields?: number; noPassword?: boolean; reason?: string; warning?: string }];
const importSeeds: ImportSeed[] = [
  ["Domain administrator", "login", "administrator", "", "Servers", { notes: true }],
  ["Backup appliance", "login", "backupadmin", "https://10.0.0.20", "Servers", { otp: true }],
  ["Accounting software", "login", "owner@clientmail.example", "https://books.cloud-ledger.example", "Finance", {}],
  ["Domain registrar", "login", "it@clientmail.example", "https://registrar.example", "Web", { otp: true, notes: true, fields: 1 }],
  ["Website hosting panel", "login", "webadmin", "https://panel.hosting.example", "Web", { notes: true, fields: 2 }],
  ["Payroll portal", "login", "owner@clientmail.example", "https://payroll.example", "Finance", { warning: "The passkey is not imported; only the password is." }],
  ["Shared front desk mailbox", "login", "frontdesk@clientmail.example", "https://mail.cloud-mail.example", "Email", {}],
  ["Guest Wi-Fi", "note", "", "", "Office", { notes: true, noPassword: true }],
  ["Alarm panel codes", "note", "", "", "Office", { notes: true, noPassword: true }],
  ["Company card", "payment", "", "", "Finance", { notes: true, fields: 4, noPassword: true }],
  ["Old VPN", "login", "vpnuser", "https://vpn.old-provider.example", "Archive", { reason: "In the trash" }],
];

function importRows(clientId: number) {
  return importSeeds.map(([name, kind, username, uri, folder, o], index) => {
    const dup = credentials.find((c) => c.client_id === clientId && !c.archived_at && c.name.toLowerCase() === name.toLowerCase());
    const reason = o.reason ?? (kind === "payment" ? "Payment details" : null);
    return {
      index, kind, name, username, uri, folder, has_password: !o.noPassword, has_otp_secret: !!o.otp, has_notes: !!o.notes || !!o.fields,
      fields: o.fields ?? 0, suggested: !reason, reason, warnings: o.warning ? [o.warning] : [], duplicate: dup ? { id: dup.id, name: dup.name } : null,
    };
  });
}

function importClient(c: Ctx): number {
  const id = Number(c.body instanceof FormData ? c.body.get("client_id") : NaN);
  if (!clients.some((x) => x.id === id)) throw new DemoError(400, "client_id is required");
  return id;
}

function importPreview(c: Ctx) {
  const rows = importRows(importClient(c));
  return {
    format: "bitwarden_json", format_label: "Sample export", items: rows, total: rows.length, duplicates: rows.filter((r) => r.duplicate).length,
    ignored: 0, warnings: ["The demo shows this sample instead of reading your file. Nothing you choose is uploaded."], fingerprint: "demo",
  };
}

function importCredentials(c: Ctx) {
  const clientId = importClient(c);
  const form = c.body as FormData;
  const chosen: number[] = JSON.parse(String(form.get("rows") ?? "[]"));
  const skipDuplicates = form.get("duplicates") !== "import";
  const rows = importRows(clientId);
  let imported = 0, skipped = 0;
  for (const i of chosen) {
    const r = rows[i];
    if (!r) continue;
    if (r.duplicate && skipDuplicates) {
      skipped++;
      continue;
    }
    credentials.push({
      id: newId(), client_id: clientId, name: r.name, description: r.folder || null, uri: r.uri || null, contact_id: null, vendor_id: null, device_id: null,
      netbox_object_type: null, netbox_object_id: null, important: false, password_changed_at: r.has_password ? nowIso() : null,
      has_username: !!r.username, has_password: r.has_password, has_otp_secret: r.has_otp_secret, has_notes: r.has_notes,
      archived_at: null, created_at: nowIso(), updated_at: nowIso(),
    });
    imported++;
  }
  return { imported, skipped_duplicates: skipped, not_selected: rows.length - chosen.length };
}

const credentialView = (c: Row) => ({ ...c, client_name: clientName(c.client_id), contact_name: contactName(c.contact_id), vendor_name: vendorName(c.vendor_id), device_name: deviceName(c.device_id) });

/** Secrets sent to the demo are dropped; only the `has_*` flags remember that something was entered. */
function acceptCredential(b: Row, existing: Row | null): Row {
  const { username, password, otp_secret, notes, ...rest } = b;
  const out: Row = { ...rest };
  const flag = (key: string, v: unknown) => {
    if (v === undefined) { if (!existing) out[key] = false; return; }
    out[key] = v != null && v !== "";
  };
  flag("has_username", username);
  flag("has_password", password);
  flag("has_otp_secret", otp_secret);
  flag("has_notes", notes);
  if (password !== undefined && password) out.password_changed_at = nowIso();
  return out;
}

// ---------------------------------------------------------------- domains and certificates

export const domains: Row[] = [
  { id: 1, client_id: 1, name: "summitridge-cpa.example", description: "Main website and email", registrar_id: 2, dns_host_id: 3, web_host_id: 3, mail_host_id: null, expires_at: dateOnly(29), ip: "192.0.2.80", name_servers: "ns1.tallgrass-hosting.example\nns2.tallgrass-hosting.example", mail_servers: "10 mx1.cloud-mail.example\n20 mx2.cloud-mail.example", txt_records: "v=spf1 include:spf.cloud-mail.example -all", notes: "Auto-renew is off at the registrar: renew by hand." },
  { id: 2, client_id: 2, name: "harborviewdental.example", description: "Website, patient forms, email", registrar_id: 2, dns_host_id: 3, web_host_id: 3, mail_host_id: null, expires_at: dateOnly(214), ip: "198.51.100.40", name_servers: "ns1.tallgrass-hosting.example\nns2.tallgrass-hosting.example", mail_servers: "10 mx1.cloud-mail.example", txt_records: "v=spf1 include:spf.cloud-mail.example include:forms-mailer.example -all", notes: null },
  { id: 3, client_id: 2, name: "harborview-smiles.example", description: "Marketing domain, redirects to the main site", registrar_id: 2, dns_host_id: 3, web_host_id: null, mail_host_id: null, expires_at: dateOnly(131), ip: "198.51.100.40", name_servers: "ns1.tallgrass-hosting.example\nns2.tallgrass-hosting.example", mail_servers: "", txt_records: "v=spf1 -all", notes: null },
  { id: 4, client_id: 3, name: "bluewater-logistics.example", description: "Website and email", registrar_id: 2, dns_host_id: 3, web_host_id: 3, mail_host_id: null, expires_at: dateOnly(402), ip: "203.0.113.25", name_servers: "ns1.tallgrass-hosting.example\nns2.tallgrass-hosting.example", mail_servers: "10 mx1.cloud-mail.example\n20 mx2.cloud-mail.example", txt_records: "v=spf1 include:spf.cloud-mail.example -all", notes: null },
  { id: 5, client_id: 3, name: "bwl-tracking.example", description: "Customer shipment tracking site", registrar_id: 2, dns_host_id: 3, web_host_id: null, mail_host_id: null, expires_at: dateOnly(96), ip: "203.0.113.30", name_servers: "ns1.tallgrass-hosting.example\nns2.tallgrass-hosting.example", mail_servers: "", txt_records: "", notes: "Hosted by the dispatch software vendor." },
].map((d, i) => ({ ...d, last_checked_at: iso(-(2 + i) * 86400), archived_at: null, created_at: iso(-(260 - i * 15) * 86400), updated_at: iso(-(2 + i) * 86400) }));
const domainView = (d: Row) => ({
  ...d, client_name: clientName(d.client_id), registrar_name: vendorName(d.registrar_id), dns_host_name: vendorName(d.dns_host_id),
  web_host_name: vendorName(d.web_host_id), mail_host_name: vendorName(d.mail_host_id),
});

const ISSUER = "CN=Example Issuing CA R3, O=Example Trust Services, C=US";
export const certificates: Row[] = [
  { id: 1, client_id: 1, name: "Client portal", domain: "portal.summitridge-cpa.example", port: 443, domain_id: 1, description: "Document exchange portal for clients", expires_at: iso(62 * 86400) },
  { id: 2, client_id: 1, name: "VPN gateway", domain: "vpn.summitridge-cpa.example", port: 443, domain_id: 1, description: "Remote access for staff", expires_at: iso(9 * 86400) },
  { id: 3, client_id: 2, name: "Patient forms", domain: "forms.harborviewdental.example", port: 443, domain_id: 2, description: "Online new patient forms", expires_at: iso(33 * 86400) },
  { id: 4, client_id: 3, name: "Shipment tracking", domain: "track.bwl-tracking.example", port: 443, domain_id: 5, description: null, expires_at: iso(181 * 86400) },
  { id: 5, client_id: 3, name: "Remote desktop gateway", domain: "rdg.bluewater-logistics.example", port: 443, domain_id: 4, description: "Remote access for dispatchers on call", expires_at: iso(301 * 86400) },
].map((c, i) => ({
  ...c, subject: `CN=${c.domain}`, issued_by: ISSUER, public_key: "", notes: null, last_checked_at: iso(-(3 + i) * 3600), last_error: null,
  archived_at: null, created_at: iso(-(200 - i * 20) * 86400), updated_at: iso(-(3 + i) * 3600),
}));
const certificateView = (c: Row) => ({ ...c, client_name: clientName(c.client_id), domain_name: domains.find((d) => d.id === c.domain_id)?.name ?? null });

// ---------------------------------------------------------------- licenses

export const software: Row[] = [
  { id: 1, client_id: 1, name: "Tax preparation software", version: "2026", description: "Professional tax suite, network edition.", type: "Desktop application", license_type: "Subscription", seats: 5, purchase_date: dateOnly(-290), expires_at: dateOnly(75), vendor_id: null },
  { id: 2, client_id: 1, name: "Office suite (business)", version: null, description: "Email, documents, and file sharing.", type: "Cloud service", license_type: "Subscription", seats: 6, purchase_date: dateOnly(-400), expires_at: dateOnly(140), vendor_id: null },
  { id: 3, client_id: 1, name: "PDF editor", version: "12", description: null, type: "Desktop application", license_type: "Perpetual", seats: 3, purchase_date: dateOnly(-700), expires_at: null, vendor_id: 1 },
  { id: 4, client_id: 2, name: "Practice management software", version: "22.4", description: "Scheduling, charting, and billing.", type: "Client/server", license_type: "Subscription", seats: 6, purchase_date: dateOnly(-500), expires_at: dateOnly(190), vendor_id: null },
  { id: 5, client_id: 2, name: "Dental imaging software", version: "8.2", description: "Sensor capture and image viewing.", type: "Client/server", license_type: "Perpetual with support", seats: 3, purchase_date: dateOnly(-800), expires_at: null, vendor_id: 6 },
  { id: 6, client_id: 3, name: "Dispatch and routing software", version: "2025.3", description: null, type: "Desktop application", license_type: "Subscription", seats: 4, purchase_date: dateOnly(-200), expires_at: dateOnly(300), vendor_id: null },
  { id: 7, client_id: 3, name: "Office suite (business)", version: null, description: null, type: "Cloud service", license_type: "Subscription", seats: 8, purchase_date: dateOnly(-365), expires_at: dateOnly(220), vendor_id: null },
].map((s, i) => ({ ...s, has_key: s.license_type !== "Subscription" || s.id === 1, notes: null, archived_at: null, created_at: iso(-(280 - i * 10) * 86400), updated_at: iso(-(20 + i) * 86400) }));

const assignments: Row[] = [];
{
  const add = (softwareId: number, who: { contact?: number; device?: string }) =>
    assignments.push({ id: assignments.length + 1, software_id: softwareId, contact_id: who.contact ?? null, device_id: who.device ? deviceByName(who.device).id : null, created_at: iso(-90 * 86400) });
  for (const c of [1, 3, 4, 5]) add(1, { contact: c });
  for (const c of [1, 2, 3, 4, 5]) add(2, { contact: c });
  add(3, { device: "SRA-WS-101" });
  add(3, { device: "SRA-LT-201" });
  for (const c of [6, 7, 8, 9]) add(4, { contact: c });
  add(5, { device: "HVD-APP01" });
  add(5, { device: "HVD-WS-101" });
  add(5, { device: "HVD-WS-102" });
  for (const d of ["BWL-WS-101", "BWL-WS-102", "BWL-LT-201"]) add(6, { device: d });
  for (const c of [10, 11, 12, 13, 14]) add(7, { contact: c });
}
const softwareView = (s: Row) => ({ ...s, client_name: clientName(s.client_id), vendor_name: vendorName(s.vendor_id), seats_used: assignments.filter((a) => a.software_id === s.id).length });
const assignmentView = (a: Row) => {
  const c = contacts.find((x) => x.id === a.contact_id);
  return { ...a, contact_name: c?.name ?? null, contact_email: c?.email ?? null, device_name: deviceName(a.device_id) };
};

// ---------------------------------------------------------------- canned replies

const cannedReplies: Row[] = [
  { id: 1, name: "Restart needed to finish updates", category: "Updates", client_id: null, user_id: null, use_count: 41, body: "Hi {{contact.first_name}},\n\nYour computer installed updates that need a restart to finish. Could you save your work and restart it when you have a moment today? If now is a bad time, reply with a time that suits you and we'll do it remotely.\n\nThanks,\n{{technician.first_name}}" },
  { id: 2, name: "Resolved: please confirm", category: "General", client_id: null, user_id: null, use_count: 128, body: "Hi {{contact.first_name}},\n\nWe believe ticket {{ticket.number}} ({{ticket.subject}}) is fixed. If anything still isn't right, just reply to this email and the ticket reopens.\n\n{{technician.name}}\n{{company.name}} · {{company.phone}}" },
  { id: 3, name: "Waiting on you", category: "General", client_id: null, user_id: null, use_count: 63, body: "Hi {{contact.first_name}},\n\nWe're waiting on a reply from you before we can continue with {{ticket.number}}. We'll check back in two business days." },
  { id: 4, name: "Password reset done", category: "Accounts", client_id: null, user_id: null, use_count: 37, body: "Hi {{contact.first_name}},\n\nYour password has been reset. You'll be asked to choose a new one the first time you sign in. Never share it with anyone, including us." },
  { id: 5, name: "Threat blocked: what to watch for", category: "Security", client_id: null, user_id: null, use_count: 9, body: "Hi {{contact.first_name}},\n\nYour computer blocked a harmful file before it could run. Please don't open that email or attachment again, and let us know if you see any other messages like it. No action is needed on your side." },
  { id: 6, name: "Imaging service restart notice", category: "Clinical systems", client_id: 2, user_id: null, use_count: 6, body: "Hi {{contact.first_name}},\n\nWe need to restart the imaging service for a minute at lunch today. Imaging will be unavailable for about two minutes; charts stay open." },
  { id: 7, name: "Thanks, closing", category: null, client_id: null, user_id: 1, use_count: 15, body: "Thanks {{contact.first_name}}! Closing this one out. Have a great day." },
].map((r, i) => ({ ...r, created_by: r.user_id ?? 1, last_used_at: iso(-(i * 3 + 1) * 86400), archived_at: null, created_at: iso(-(200 - i * 15) * 86400), updated_at: iso(-(30 - i) * 86400) }));
const cannedView = (r: Row) => ({ ...r, client_name: clientName(r.client_id), shared: r.user_id == null, owner_name: userName(r.user_id), can_edit: true });

const placeholders = [
  ["contact.name", "Contact name"], ["contact.first_name", "Contact first name"], ["contact.last_name", "Contact last name"], ["contact.email", "Contact email"],
  ["client.name", "Client name"], ["ticket.number", "Ticket number"], ["ticket.subject", "Ticket subject"], ["ticket.status", "Ticket status"],
  ["ticket.priority", "Ticket priority"], ["ticket.category", "Ticket category"], ["ticket.assignee", "Assignee"],
  ["technician.name", "Your name"], ["technician.first_name", "Your first name"], ["technician.email", "Your email"],
  ["company.name", "Company name"], ["company.phone", "Company phone"], ["company.email", "Company email"],
].map(([key, label]) => ({ key, label }));

function renderCanned(r: Row, t: Ticket) {
  const c = contacts.find((x) => x.id === t.contact_id);
  const name = c?.name ?? t.requester_name ?? "";
  const values: Record<string, string> = {
    "contact.name": name, "contact.first_name": name.split(" ")[0] ?? "", "contact.last_name": name.split(" ").slice(1).join(" "), "contact.email": c?.email ?? t.requester_email ?? "",
    "client.name": clientName(t.client_id) ?? "", "ticket.number": `#${t.number}`, "ticket.subject": t.subject, "ticket.status": statusLabel[t.status] ?? t.status,
    "ticket.priority": priorityLabel[t.priority] ?? t.priority, "ticket.category": t.category ?? "", "ticket.assignee": userName(t.assigned_to) ?? "",
    "technician.name": me.name, "technician.first_name": me.name.split(" ")[0] ?? "", "technician.email": me.email,
    "company.name": "Brightline IT", "company.phone": "(303) 555-0100", "company.email": "support@brightline-it.example",
  };
  const missing: string[] = [];
  const body = String(r.body).replace(/\{\{\s*([\w.]+)\s*\}\}/g, (_m, key: string) => {
    const v = values[key.toLowerCase()] ?? "";
    if (!v && !missing.includes(key)) missing.push(key);
    return v;
  });
  r.use_count += 1;
  r.last_used_at = nowIso();
  return { body, missing };
}

// ---------------------------------------------------------------- routes

export function register() {
  // Tickets. `/tickets/summary` first, so it is not read as a ticket id.
  get("/tickets/summary", ticketSummary);
  get("/tickets", ticketList);
  on("POST", "/tickets", (c) => createTicket((c.body ?? {}) as Row));
  get("/tickets/:id", (c) => ticketDetail(find(tickets, c.params.id!, "ticket")));
  on("PATCH", "/tickets/:id", (c) => {
    const t = find(tickets, c.params.id!, "ticket");
    patchTicket(t, (c.body ?? {}) as Row);
    return ticketDetail(t);
  });
  on("DELETE", "/tickets/:id", (c) => {
    const t = find(tickets, c.params.id!, "ticket");
    tickets.splice(tickets.indexOf(t), 1);
    for (let i = replies.length - 1; i >= 0; i--) if (replies[i]!.ticket_id === t.id) replies.splice(i, 1);
    for (let i = timeEntries.length - 1; i >= 0; i--) if (timeEntries[i]!.ticket_id === t.id && !timeEntries[i]!.invoice_id) timeEntries.splice(i, 1);
    return { ok: true, action: "delete" };
  });
  on("POST", "/tickets/:id/replies", (c) => addReply(find(tickets, c.params.id!, "ticket"), (c.body ?? {}) as Row));
  on("PATCH", "/tickets/:id/replies/:replyId", (c) => {
    const t = find(tickets, c.params.id!, "ticket");
    const r = replies.find((x) => x.ticket_id === t.id && String(x.id) === c.params.replyId);
    if (!r) throw new DemoError(404, "reply not found", "not_found");
    return editReply(t, r, (c.body ?? {}) as Row);
  });
  on("DELETE", "/tickets/:id/replies/:replyId", (c) => {
    const t = find(tickets, c.params.id!, "ticket");
    const r = replies.find((x) => x.ticket_id === t.id && String(x.id) === c.params.replyId);
    if (!r) throw new DemoError(404, "reply not found", "not_found");
    if (r.kind === "system") throw new DemoError(400, "system notes cannot be deleted", "validation");
    const e = timeEntries.find((x) => x.reply_id === r.id);
    if (e?.invoice_id) throw new DemoError(409, "This reply's time is on an invoice, so the reply cannot be deleted.", "invoiced");
    if (e) timeEntries.splice(timeEntries.indexOf(e), 1);
    replies.splice(replies.indexOf(r), 1);
    return ticketDetail(t);
  });
  on("POST", "/tickets/:id/merge", (c) => mergeTicket(find(tickets, c.params.id!, "ticket"), (c.body ?? {}) as Row));
  on("POST", "/tickets/:id/watchers", (c) => {
    const t = find(tickets, c.params.id!, "ticket");
    const addr = String(c.body?.email ?? "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(addr)) throw new DemoError(400, "email must be a valid address", "validation");
    if (!t.watchers.includes(addr)) t.watchers.push(addr);
    return ticketDetail(t);
  });
  on("DELETE", "/tickets/:id/watchers/:email", (c) => {
    const t = find(tickets, c.params.id!, "ticket");
    const addr = c.params.email!.toLowerCase();
    if (!t.watchers.includes(addr)) throw new DemoError(404, "not watching", "not_found");
    t.watchers = t.watchers.filter((w) => w !== addr);
    return ticketDetail(t);
  });

  // Time.
  get("/time", (c) => {
    const q = c.query;
    let rows = timeEntries.map(timeRow);
    const who = q.get("user_id");
    if (who) rows = rows.filter((e) => String(e.user_id) === (who === "me" ? String(me.id) : who));
    for (const k of ["ticket_id", "work_type_id"] as const) {
      const v = q.get(k);
      if (v) rows = rows.filter((e) => String(e[k]) === v);
    }
    const from = q.get("from");
    const to = q.get("to");
    if (from) rows = rows.filter((e) => e.started_at >= new Date(from).toISOString());
    if (to) rows = rows.filter((e) => e.started_at < new Date(to).toISOString());
    if (q.get("unbilled") === "1") rows = rows.filter((e) => e.billable && !e.invoice_id && !e.agreement_id);
    const cid = q.get("client_id");
    if (cid) rows = rows.filter((e) => String(e.client_id) === cid);
    const minutes = rows.reduce((n, e) => n + e.minutes, 0);
    return { ...list(rows, without(c, "user_id", "ticket_id", "work_type_id", "from", "to", "unbilled", "client_id"), { search: ["notes", "ticket_subject", "client_name"], defaultSort: "-started_at" }), minutes };
  });
  on("POST", "/time", (c) => {
    const b = (c.body ?? {}) as Row;
    if (!b.ticket_id && !b.client_id && b.client_id !== null) throw new DemoError(400, "choose a ticket or a client", "validation");
    return timeRow(logTime(b, numOrNull(b.user_id) ?? me.id));
  });
  on("PATCH", "/time/:id", (c) => {
    const e = find(timeEntries, c.params.id!, "time entry");
    if (e.invoice_id) throw new DemoError(409, "This time is on an invoice and cannot change.", "invoiced");
    const b = (c.body ?? {}) as Row;
    if ("minutes" in b) {
      const m = Math.round(Number(b.minutes));
      if (!(m >= 1 && m <= 10080)) throw new DemoError(400, "minutes must be between 1 and 10080", "validation");
      e.minutes = m;
      const r = replies.find((x) => x.id === e.reply_id);
      if (r) r.minutes_worked = m;
    }
    if (b.started_at) e.started_at = new Date(b.started_at).toISOString();
    if ("work_type_id" in b) e.work_type_id = numOrNull(b.work_type_id) ?? 1;
    if ("notes" in b) e.notes = b.notes ? String(b.notes) : null;
    if ("billable" in b) e.billable = !!b.billable;
    return timeRow(e);
  });
  on("DELETE", "/time/:id", (c) => {
    const e = find(timeEntries, c.params.id!, "time entry");
    if (e.invoice_id) throw new DemoError(409, "This time is on an invoice and cannot be deleted.", "invoiced");
    const r = replies.find((x) => x.id === e.reply_id);
    if (r) r.minutes_worked = 0;
    timeEntries.splice(timeEntries.indexOf(e), 1);
    return { ok: true, action: "delete" };
  });
  get("/time/timer", () => ({ timer: timerView() }));
  on("POST", "/time/timer/start", (c) => {
    const b = (c.body ?? {}) as Row;
    const logged = timer ? stopTimer({}).entry : null;
    timer = { user_id: me.id, ticket_id: numOrNull(b.ticket_id), client_id: numOrNull(b.client_id), work_type_id: numOrNull(b.work_type_id) ?? 1, notes: b.notes ?? null, started_at: nowIso() };
    return { timer: timerView(), logged_entry_id: logged?.id ?? null };
  });
  on("POST", "/time/timer/stop", (c) => stopTimer((c.body ?? {}) as Row));
  get("/time/timesheet", (c) => {
    const q = c.query;
    const who = q.get("user_id") === "me" || !q.get("user_id") ? me.id : Number(q.get("user_id"));
    const [y, m, d] = (q.get("week") ?? localDay(nowIso())).split("-").map(Number);
    const start = new Date(y!, m! - 1, d!);
    const end = new Date(y!, m! - 1, d! + 7);
    const cid = q.get("client_id");
    const items = timeEntries.map(timeRow)
      .filter((e) => e.user_id === who && Date.parse(e.started_at) >= start.getTime() && Date.parse(e.started_at) < end.getTime() && (!cid || String(e.client_id) === cid))
      .sort((a, b) => a.started_at.localeCompare(b.started_at))
      .map((e) => ({ ...e, day: localDay(e.started_at) }));
    return { items, total: items.length };
  });
  resource("/work-types", workTypes, { what: "work type", archivable: true, defaultSort: "name" });

  // SLA policies and calendars (read-only here; administrators change them under Administration).
  get("/sla/policies", (c) => list(slaPolicies.map((p) => ({
    id: p.id, name: p.name, description: p.description, calendar_id: 1, calendar_name: "Office hours (Mountain)",
    ...Object.fromEntries(PRIORITY_ORDER.flatMap((k) => [[`response_${k}`, p.response[k]], [`resolve_${k}`, p.resolve[k]]])),
    pause_on_hold: p.pause_on_hold, escalate_to: p.escalate_to, is_default: p.is_default,
    clients: clients.filter((x) => x.sla_policy_id === p.id).length, open_tickets: tickets.filter((t) => t.sla_policy_id === p.id && isOpen(t)).length,
  })), c));
  get("/sla/calendars", (c) => list([{
    id: 1, name: "Office hours (Mountain)", timezone: "America/Denver",
    hours: Object.fromEntries(["mon", "tue", "wed", "thu", "fri"].map((d) => [d, [["07:00", "18:00"]]])), holidays: [`${new Date().getFullYear()}-12-25`, `${new Date().getFullYear() + 1}-01-01`], policies: 2,
  }], c));

  // Projects.
  get("/projects", (c) => {
    const status = c.query.get("status");
    let rows = projects.map(projectRow);
    if (status === "open") rows = rows.filter((p) => !["completed", "canceled"].includes(p.status));
    else if (status) rows = rows.filter((p) => status.split(",").includes(p.status));
    return list(rows, without(c, "status"), { search: ["name", "description"], filters: ["manager_id"], defaultSort: "due_on" });
  });
  get("/projects/:id", (c) => {
    const p = find(projects, c.params.id!, "project");
    return { ...projectRow(p), ticket_list: tickets.filter((t) => t.project_id === p.id).map(ticketRow) };
  });
  on("POST", "/projects", (c) => {
    const b = writable(c.body);
    required(b, "client_id", "client");
    required(b, "name");
    const p: Row = { status: "planned", description: "", manager_id: null, starts_on: null, due_on: null, budget_hours: null, budget_amount: null, quote_id: null, completed_at: null, ...b, id: newId(), client_id: Number(b.client_id), created_at: nowIso(), updated_at: nowIso() };
    p.starts_on = asDate(p.starts_on);
    p.due_on = asDate(p.due_on);
    projects.push(p);
    return projectRow(p);
  });
  on("PATCH", "/projects/:id", (c) => {
    const p = find(projects, c.params.id!, "project");
    const b = writable(c.body, ["client_id"]);
    if ("starts_on" in b) b.starts_on = asDate(b.starts_on);
    if ("due_on" in b) b.due_on = asDate(b.due_on);
    if (b.status === "completed" && p.status !== "completed") b.completed_at = nowIso();
    Object.assign(p, b, { updated_at: nowIso() });
    return projectRow(p);
  });
  on("DELETE", "/projects/:id", (c) => {
    const p = find(projects, c.params.id!, "project");
    projects.splice(projects.indexOf(p), 1);
    for (const t of tickets) if (t.project_id === p.id) t.project_id = null;
    return { ok: true, action: "delete" };
  });

  // Contacts and vendors.
  resource("/contacts", contacts, {
    what: "contact", archivable: true, defaultSort: "name", search: ["name", "email", "phone", "mobile", "title", "department"], filters: ["netbox_site_id"], view: contactView,
    requiredFields: ["client_id", "name"],
    accept: (b, existing) => {
      const { custom_fields: _cf, ...rest } = b;
      const clientId = Number(existing?.client_id ?? rest.client_id);
      if (rest.is_primary) for (const c of contacts) if (c.client_id === clientId && c !== existing) c.is_primary = false;
      return rest;
    },
  });
  on("POST", "/contacts/:id/portal-invite", () => { throw unavailable("Sending email"); });
  resource("/vendors", vendors, {
    what: "vendor", archivable: true, owner: true, defaultSort: "name", search: ["name", "description", "contact_name", "email", "account_number", "code"],
    view: (v) => ({ ...v, client_name: clientName(v.client_id) }),
  });

  // Folders, documents, files.
  resource("/folders", folders, {
    what: "folder", owner: true, defaultSort: "name", filters: ["kind"],
    where: (rows, q) => {
      const parent = q.get("parent_id");
      return parent == null ? rows : rows.filter((f) => (parent === "0" ? f.parent_id == null : String(f.parent_id) === parent));
    },
    view: (f) => ({
      ...f, client_name: clientName(f.client_id), folder_count: folders.filter((x) => x.parent_id === f.id).length,
      item_count: f.kind === "document" ? documents.filter((d) => d.folder_id === f.id && !d.archived_at).length : files.filter((x) => x.folder_id === f.id).length,
    }),
    defaults: () => ({ kind: "document", parent_id: null, client_id: null }),
  });
  get("/documents", (c) => {
    const q = c.query;
    let rows = byOwner(byArchived(documents, q), q);
    const folder = q.get("folder_id");
    if (folder) rows = rows.filter((d) => (folder === "none" ? d.folder_id == null : String(d.folder_id) === folder));
    const tpl = q.get("is_template");
    if (tpl) rows = rows.filter((d) => d.is_template === (tpl === "1"));
    const text = (q.get("q") ?? "").trim().toLowerCase();
    if (text) rows = rows.filter((d) => `${d.title}\n${d.content}`.toLowerCase().includes(text));
    return list(rows.map((d) => docView(d, false)), without(c, "client_id", "q", "folder_id", "is_template", "archived"), { defaultSort: "title" });
  });
  get("/documents/:id", (c) => docView(find(documents, c.params.id!, "document"), true));
  on("POST", "/documents", (c) => {
    const b = writable(c.body);
    required(b, "title");
    const d = { content: "", folder_id: null, is_template: false, portal_visible: false, client_id: null, ...b, id: newId(), created_by: me.id, updated_by: me.id, archived_at: null, created_at: nowIso(), updated_at: nowIso() };
    documents.push(d);
    return docView(d, true);
  });
  on("PATCH", "/documents/:id", (c) => {
    const d = find(documents, c.params.id!, "document");
    const b = writable(c.body, ["client_id"]);
    if (("title" in b && b.title !== d.title) || ("content" in b && b.content !== d.content)) {
      docVersions.push({ id: newId(), document_id: d.id, title: d.title, content: d.content, size: String(d.content).length, created_by: d.updated_by, created_at: d.updated_at });
    }
    Object.assign(d, b, { updated_by: me.id, updated_at: nowIso() });
    return docView(d, true);
  });
  on("DELETE", "/documents/:id", (c) => {
    const d = find(documents, c.params.id!, "document");
    if (c.query.get("permanent") === "1") {
      documents.splice(documents.indexOf(d), 1);
      return { ok: true, action: "delete" };
    }
    d.archived_at = nowIso();
    return { ok: true, action: "archive" };
  });
  on("POST", "/documents/:id/restore", (c) => {
    const d = find(documents, c.params.id!, "document");
    d.archived_at = null;
    return docView(d, true);
  });
  const versionView = (v: Row, full: boolean) => {
    const { content, ...rest } = v;
    return { ...rest, created_by_name: userName(v.created_by), ...(full ? { content } : {}) };
  };
  get("/documents/:id/versions", (c) => {
    const rows = docVersions.filter((v) => String(v.document_id) === c.params.id).sort((a, b) => b.created_at.localeCompare(a.created_at)).map((v) => versionView(v, false));
    return { items: rows, total: rows.length };
  });
  get("/documents/:id/versions/:versionId", (c) => {
    const v = docVersions.find((x) => String(x.document_id) === c.params.id && String(x.id) === c.params.versionId);
    if (!v) throw new DemoError(404, "version not found", "not_found");
    return versionView(v, true);
  });
  on("POST", "/documents/:id/versions/:versionId/restore", (c) => {
    const d = find(documents, c.params.id!, "document");
    const v = docVersions.find((x) => x.document_id === d.id && String(x.id) === c.params.versionId);
    if (!v) throw new DemoError(404, "version not found", "not_found");
    docVersions.push({ id: newId(), document_id: d.id, title: d.title, content: d.content, size: String(d.content).length, created_by: d.updated_by, created_at: d.updated_at });
    Object.assign(d, { title: v.title, content: v.content, updated_by: me.id, updated_at: nowIso() });
    return docView(d, true);
  });

  get("/files", (c) => {
    const q = c.query;
    let rows = files;
    const folder = q.get("folder_id");
    if (folder) rows = rows.filter((f) => (folder === "none" ? f.folder_id == null : String(f.folder_id) === folder));
    const type = q.get("entity_type");
    if (type) rows = rows.filter((f) => (type === "none" ? f.entity_type == null : f.entity_type === type));
    const entity = q.get("entity_id");
    if (entity) rows = rows.filter((f) => String(f.entity_id) === entity);
    return list(rows.map(fileView), without(c, "folder_id", "entity_type", "entity_id"), { search: ["name", "description"], defaultSort: "-created_at" });
  });
  on("POST", "/files", () => { throw unavailable("Uploading files"); });
  get("/files/:id", (c) => fileView(find(files, c.params.id!, "file")));
  on("PATCH", "/files/:id", (c) => {
    const f = find(files, c.params.id!, "file");
    const b = (c.body ?? {}) as Row;
    for (const k of ["name", "description", "folder_id", "internal"]) if (k in b) f[k] = b[k] === "" ? null : b[k];
    return fileView(f);
  });
  on("DELETE", "/files/:id", (c) => {
    const f = find(files, c.params.id!, "file");
    files.splice(files.indexOf(f), 1);
    return { ok: true, action: "delete" };
  });

  // Credentials: the demo has no secrets to show.
  on("POST", "/credentials/import/preview", (c) => importPreview(c));
  on("POST", "/credentials/import", (c) => importCredentials(c));
  resource("/credentials", credentials, {
    what: "credential", archivable: true, defaultSort: "name", search: ["name", "description", "uri"], filters: ["device_id", "contact_id", "vendor_id"],
    requiredFields: ["client_id", "name"], view: credentialView, accept: acceptCredential,
    where: (rows, q) => {
      const imp = q.get("important");
      return imp ? rows.filter((r) => r.important === (imp === "1")) : rows;
    },
  });
  on("POST", "/credentials/:id/reveal", () => { throw unavailable("Showing stored passwords"); });
  get("/credentials/:id/otp", () => { throw unavailable("One-time codes"); });

  // Domains, certificates, expirations.
  resource("/domains", domains, { what: "domain", archivable: true, defaultSort: "name", search: ["name", "description", "notes"], filters: ["registrar_id"], view: domainView, requiredFields: ["client_id", "name"] });
  on("POST", "/domains/:id/refresh", () => { throw unavailable("Looking up DNS and registration records"); });
  on("POST", "/certificates/fetch", () => { throw unavailable("Reading a certificate from a host"); });
  on("POST", "/certificates/:id/refresh", () => { throw unavailable("Reading a certificate from a host"); });
  resource("/certificates", certificates, { what: "certificate", archivable: true, defaultSort: "name", search: ["name", "domain", "description", "subject", "issued_by"], filters: ["domain_id"], view: certificateView, requiredFields: ["client_id", "name"] });
  get("/expirations", (c) => {
    const days = Number(c.query.get("days") ?? 45);
    const cid = c.query.get("client_id");
    const limit = Date.now() + days * 86400_000;
    const rows = [
      ...domains.filter((d) => !d.archived_at).map((d) => ({ kind: "domain", id: d.id, name: d.name, client_id: d.client_id, expires_at: d.expires_at })),
      ...certificates.filter((x) => !x.archived_at).map((x) => ({ kind: "certificate", id: x.id, name: x.name, client_id: x.client_id, expires_at: x.expires_at })),
      ...software.filter((s) => !s.archived_at && s.expires_at).map((s) => ({ kind: "software", id: s.id, name: s.name, client_id: s.client_id, expires_at: s.expires_at })),
    ].filter((r) => r.expires_at && Date.parse(r.expires_at) < limit && (!cid || String(r.client_id) === cid))
      .sort((a, b) => a.expires_at.localeCompare(b.expires_at))
      .map((r) => {
        const daysLeft = Math.floor((Date.parse(r.expires_at) - Date.now()) / 86400_000);
        return { ...r, client_name: clientName(r.client_id), days_left: daysLeft, expired: daysLeft < 0 };
      });
    return { items: rows, total: rows.length };
  });

  // Licenses.
  resource("/software", software, {
    what: "software", archivable: true, defaultSort: "name", search: ["name", "version", "description", "type", "license_type"], filters: ["vendor_id", "type", "license_type"],
    requiredFields: ["client_id", "name"], view: softwareView,
    accept: (b, existing) => {
      const { key, ...rest } = b;
      if (key !== undefined) rest.has_key = key != null && key !== "";
      else if (!existing) rest.has_key = false;
      for (const k of ["purchase_date", "expires_at"]) if (k in rest) rest[k] = asDate(rest[k]);
      return rest;
    },
  });
  on("POST", "/software/:id/reveal", () => { throw unavailable("Showing license keys"); });
  get("/software/:id/assignments", (c) => {
    const rows = assignments.filter((a) => String(a.software_id) === c.params.id).map(assignmentView);
    return { items: rows, total: rows.length };
  });
  on("POST", "/software/:id/assignments", (c) => {
    const s = find(software, c.params.id!, "software");
    const contactId = numOrNull(c.body?.contact_id);
    const deviceId = numOrNull(c.body?.device_id);
    if (!contactId === !deviceId) throw new DemoError(400, "send exactly one of contact_id or device_id", "validation");
    if (assignments.some((a) => a.software_id === s.id && a.contact_id === contactId && a.device_id === deviceId)) throw new DemoError(409, "Already assigned.", "duplicate");
    const a = { id: newId(), software_id: s.id, contact_id: contactId, device_id: deviceId, created_at: nowIso() };
    assignments.push(a);
    return assignmentView(a);
  });
  on("DELETE", "/software/:id/assignments/:assignmentId", (c) => {
    const a = assignments.find((x) => String(x.software_id) === c.params.id && String(x.id) === c.params.assignmentId);
    if (!a) throw new DemoError(404, "assignment not found", "not_found");
    assignments.splice(assignments.indexOf(a), 1);
    return { ok: true, action: "delete" };
  });

  // Canned replies.
  get("/canned-replies/placeholders", () => ({ items: placeholders, total: placeholders.length }));
  get("/canned-replies/categories", () => {
    const cats = [...new Set(cannedReplies.filter((r) => !r.archived_at && r.category).map((r) => String(r.category)))].sort();
    return { items: cats, total: cats.length };
  });
  on("POST", "/canned-replies/:id/render", (c) => {
    const r = find(cannedReplies, c.params.id!, "canned reply");
    if (r.archived_at) throw new DemoError(400, "This canned reply is archived.", "validation");
    return renderCanned(r, find(tickets, c.body?.ticket_id, "ticket"));
  });
  resource("/canned-replies", cannedReplies, {
    what: "canned reply", archivable: true, owner: true, defaultSort: "name", search: ["name", "category", "body"], filters: ["category"], view: cannedView,
    requiredFields: ["name", "body"],
    where: (rows, q) => {
      const scope = q.get("scope");
      // Another technician's personal replies are never offered.
      const visible = rows.filter((r) => r.user_id == null || r.user_id === me.id);
      return scope === "shared" ? visible.filter((r) => r.user_id == null) : scope === "personal" ? visible.filter((r) => r.user_id != null) : visible;
    },
    accept: (b, existing) => {
      const { shared, ...rest } = b;
      if (shared !== undefined) rest.user_id = shared ? null : me.id;
      else if (!existing) rest.user_id = me.id;
      if (!existing) Object.assign(rest, { use_count: 0, last_used_at: null, created_by: me.id });
      return rest;
    },
  });
}

/** Contact and work type lookups for billing.ts. */
export const contactOf = (id: number | null | undefined) => contacts.find((c) => c.id === id) ?? null;
export const ticketById = ticketOf;
