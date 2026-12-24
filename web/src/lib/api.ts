// Single entry point for server calls. Adds the CSRF header and turns error bodies into ApiError.

import { idleHeader } from "./activity";
import { noteBuild } from "./build";
import { noteAnswer } from "./serverAway";
import { noteServerTime } from "./serverTime";

export class ApiError extends Error {
  status: number;
  code?: string;
  fields?: Record<string, unknown>;
  /** The whole error body, for answers that carry more than a message (a 409 that lists what still uses a record). */
  body?: Record<string, unknown>;
  constructor(status: number, message: string, code?: string, fields?: Record<string, unknown>, body?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.code = code;
    this.fields = fields;
    this.body = body;
  }
}

/**
 * Whether a page has only its error to show: nothing was loaded, or the record is gone or no longer allowed. A failed refresh
 * leaves what is on screen, with anything typed there; a banner says when the server does not answer.
 */
export const noPage = (error: unknown, data: unknown): boolean =>
  !!error && (data == null || (error instanceof ApiError && (error.status === 403 || error.status === 404)));

export type List<T> = { items: T[]; total: number };
export type Query = Record<string, string | number | boolean | null | undefined>;

/** `raw` sends bytes as they are (`application/octet-stream`), for chunked uploads. `setupCode` goes along with the
 * first-run page's requests. */
type Options = { method?: string; body?: unknown; query?: Query; signal?: AbortSignal; form?: FormData; raw?: Blob; setupCode?: string };

export function qs(query?: Query): string {
  if (!query) return "";
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === "") continue;
    p.set(k, String(v));
  }
  const s = p.toString();
  return s ? "?" + s : "";
}

/**
 * Paths are often built from route parameters (`/public/invoices/${key}/sync`), and the router decodes "%2F". A
 * parameter such as "../../rmm/devices/5/isolate?" would otherwise turn the page's own request into a different one,
 * sent with the technician's session and the CSRF header. A path must therefore stay a plain path: no dot segments
 * (also encoded), no backslashes, and no query or fragment (those go in `query`).
 */
function unsafePath(path: string): boolean {
  if (/[?#\\]/.test(path)) return true;
  return path.split("/").some((seg) => {
    let s = seg;
    try {
      s = decodeURIComponent(seg);
    } catch {
      return true;
    }
    return s === "." || s === ".." || /[/\\]/.test(s);
  });
}

export async function api<T = unknown>(path: string, opts: Options = {}): Promise<T> {
  if (unsafePath(path)) throw new ApiError(400, "This link is not valid.");
  const headers: Record<string, string> = { "X-Requested-With": "kajigger", Accept: "application/json", ...idleHeader() };
  if (opts.setupCode) headers["X-Setup-Code"] = opts.setupCode;
  let body: BodyInit | undefined;
  if (opts.form) {
    body = opts.form;
  } else if (opts.raw) {
    headers["Content-Type"] = "application/octet-stream";
    body = opts.raw;
  } else if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  let res: Response;
  const sentAt = Date.now();
  try {
    res = await fetch("/api/v1" + path + qs(opts.query), {
      method: opts.method ?? (body ? "POST" : "GET"),
      headers,
      body,
      signal: opts.signal,
      credentials: "same-origin",
    });
  } catch (e) {
    if ((e as Error).name === "AbortError") throw e;
    noteAnswer(false);
    throw new ApiError(0, "Cannot reach the server. Check your connection and try again.");
  }
  noteBuild(res);
  noteServerTime(res, sentAt, Date.now());
  const text = await res.text();
  let data: any = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  // A proxy in front of the server answers for it while it is down, without a body of ours.
  noteAnswer(!([502, 503, 504].includes(res.status) && !data?.error));
  if (!res.ok) {
    if (res.status === 401 && data?.code === "unauthorized") {
      window.dispatchEvent(new Event("kj:unauthorized"));
    }
    if (res.status === 503 && data?.code === "maintenance") {
      window.dispatchEvent(new Event("kj:maintenance")); // the banner picks it up
    }
    throw new ApiError(res.status, data?.error ?? `Request failed (${res.status})`, data?.code, data?.fields, data && typeof data === "object" ? data : undefined);
  }
  return data as T;
}

api.get = <T = unknown>(path: string, query?: Query, signal?: AbortSignal) => api<T>(path, { query, signal });
api.post = <T = unknown>(path: string, body?: unknown) => api<T>(path, { method: "POST", body: body ?? {} });
api.patch = <T = unknown>(path: string, body: unknown) => api<T>(path, { method: "PATCH", body });
api.put = <T = unknown>(path: string, body: unknown) => api<T>(path, { method: "PUT", body });
api.del = <T = unknown>(path: string, query?: Query) => api<T>(path, { method: "DELETE", query });
api.upload = <T = unknown>(path: string, form: FormData) => api<T>(path, { method: "POST", form });
/** PUT of raw bytes (one chunk of an upload), with the CSRF header like every other write. */
api.putRaw = <T = unknown>(path: string, data: Blob, query?: Query, signal?: AbortSignal) => api<T>(path, { method: "PUT", raw: data, query, signal });

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.fields && Object.keys(e.fields).length) {
      const parts = Object.entries(e.fields).map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : String(v)}`);
      return `${e.message} (${parts.join("; ")})`;
    }
    return e.message;
  }
  return e instanceof Error ? e.message : "Something went wrong";
}
