// The demo's fake API: a small route table that answers `/api/v1/...` in the browser, in the server's response shapes.
// Fixture modules register their routes with `on()`; `install.ts` sends every API request through `dispatch()`.

export type Ctx = {
  method: string;
  path: string;
  params: Record<string, string>;
  query: URLSearchParams;
  body: any;
};
export type Handler = (ctx: Ctx) => unknown;

/** An error answer in the server's shape: `{ error, code, fields }` with a status. */
export class DemoError {
  constructor(public status: number, public error: string, public code?: string, public fields?: Record<string, unknown>) {}
}

/** For anything that needs a live device, a live server, or money and mail: a plain note instead of a failure. */
export const unavailable = (what = "This") =>
  new DemoError(409, `${what} is not available in the demo.`, "demo_unavailable");

/** For writes the demo does not keep. */
export const notSaved = () => new DemoError(409, "Changes are not saved in the demo.", "demo_read_only");

type Route = { method: string; re: RegExp; keys: string[]; handler: Handler };
const routes: Route[] = [];

/**
 * Registers a route. `pattern` is a path under `/api/v1` with `:name` segments ("/rmm/devices/:id"). A trailing slash
 * in the request is ignored, so "/clients" also answers "/clients/". `method` may be "*" for any method.
 */
export function on(method: string, pattern: string, handler: Handler) {
  const keys: string[] = [];
  const src = pattern.replace(/\/$/, "").replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/:(\w+)/g, (_, k: string) => {
    keys.push(k);
    return "([^/]+)";
  });
  routes.push({ method: method.toUpperCase(), re: new RegExp(`^${src}/?$`), keys, handler });
}

export const get = (pattern: string, handler: Handler) => on("GET", pattern, handler);

/** Answers a request: the first matching route wins, in the order the fixture modules registered them. */
export function dispatch(method: string, path: string, query: URLSearchParams, body: unknown): unknown {
  for (const r of routes) {
    if (r.method !== "*" && r.method !== method) continue;
    const m = r.re.exec(path);
    if (!m) continue;
    const params: Record<string, string> = {};
    r.keys.forEach((k, i) => (params[k] = decodeURIComponent(m[i + 1]!)));
    return r.handler({ method, path, params, query, body });
  }
  if (method === "GET") {
    // Anything without a fixture reads as empty, so a page shows its empty state rather than an error.
    console.info(`[demo] no fixture for GET ${path}; answering an empty list.`);
    return { items: [], total: 0 };
  }
  throw notSaved();
}

// ---------------------------------------------------------------- helpers for fixtures

const loadedAt = Date.now();
/** A timestamp `seconds` from when the demo loaded (negative: in the past), so the data always looks current. */
export const iso = (seconds: number) => new Date(loadedAt + seconds * 1000).toISOString();
export const minutesAgo = (n: number) => iso(-n * 60);
export const hoursAgo = (n: number) => iso(-n * 3600);
export const daysAgo = (n: number) => iso(-n * 86400);
/** A date (YYYY-MM-DD) `days` from today. */
export const day = (days: number) => new Date(loadedAt + days * 86400_000).toISOString().slice(0, 10);

export const num = (v: string | null | undefined) => (v == null || v === "" ? null : Number(v));

type Row = Record<string, any>;

/**
 * A list answer the way `crud.Resource` gives it: filtered by `client_id`, by `q` across `search` fields, and by any
 * other query parameter named in `filters` (exact match, comma lists allowed), sorted by `sort` ("-field" for
 * descending), then paged with `limit` and `offset`.
 */
export function list(rows: Row[], ctx: Ctx, opts: { search?: string[]; filters?: string[]; defaultSort?: string } = {}) {
  const q = ctx.query;
  let out = rows;
  const clientId = q.get("client_id");
  if (clientId) out = out.filter((r) => !("client_id" in r) || String(r.client_id) === clientId);
  const text = (q.get("q") ?? "").trim().toLowerCase();
  if (text) {
    const fields = opts.search ?? ["name", "title", "subject"];
    out = out.filter((r) => fields.some((f) => String(r[f] ?? "").toLowerCase().includes(text)));
  }
  for (const f of opts.filters ?? []) {
    const v = q.get(f);
    if (!v) continue;
    const wanted = v.split(",");
    out = out.filter((r) => wanted.includes(String(r[f])));
  }
  const sort = q.get("sort") || opts.defaultSort;
  if (sort) {
    const desc = sort.startsWith("-");
    const key = desc ? sort.slice(1) : sort;
    out = [...out].sort((a, b) => {
      const x = a[key];
      const y = b[key];
      const c = typeof x === "number" && typeof y === "number" ? x - y : String(x ?? "").localeCompare(String(y ?? ""), undefined, { numeric: true });
      return desc ? -c : c;
    });
  }
  const total = out.length;
  const offset = Number(q.get("offset") || 0);
  const limit = Number(q.get("limit") || 0);
  return { items: limit ? out.slice(offset, offset + limit) : out.slice(offset), total };
}

/** The record with this id, or a 404 in the server's words. */
export function find<T extends Row>(rows: T[], id: string | number, what = "record"): T {
  const r = rows.find((x) => String(x.id) === String(id));
  if (!r) throw new DemoError(404, `${what} not found`, "not_found");
  return r;
}

let nextId = 9000;
/** A fresh id for a record created during the visit. */
export const newId = () => ++nextId;
