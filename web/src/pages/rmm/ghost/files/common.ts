// What the Files panel's parts share: the agent's item shapes, what a change expects, and the transfer and change
// helpers (agent protocol 11.4).
import { api, ApiError } from "@/lib/api";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { ghostCall, type CallResult, type CallStatus, type Operation, type Workspace } from "../api";

export type FileLink = { type: "junction" | "symlink" | "mount" | "other"; target: string | null; follow: string | null; why_not: string | null };
export type FileItem = {
  name: string; path: string; kind: "file" | "folder" | "link"; folder: boolean; size: number | null; modified: string | null; created: string | null;
  attributes: string[]; cloud_only: boolean; protected: string | null; link: FileLink | null;
  /** A user's profile: only on folders in the one Windows keeps the profiles in, from agents that can remove them. */
  profile?: Profile | null;
};
/** Whose a profile folder is. `leftover`: Windows has no record of it. `why`: what speaks against removing it now. */
export type Profile = { sid: string | null; account: string | null; last_used: string | null; leftover: boolean; why: string | null };
/** `files.summary`: what a folder holds, and whether it may be deleted or copied whole. */
export type Summary = {
  path: string; kind: "folder"; modified: string | null; files: number; folders: number; links: number; bytes: number; cloud_only: number;
  protected: { path: string; why: string }[]; protected_count: number; kept_inside: { path: string; why: string }[]; kept_inside_count: number;
  kept: string | null; system: string | null; truncated: string | null;
};
/** A change that runs a while on the device (`files.jobs`). */
export type FileJob = {
  op_id: string; operation: string; path: string; phase: string; current: string; total_items: number; done_items: number;
  total_bytes: number; done_bytes: number; seconds: number; canceling: boolean;
};

/** `files.drives`. */
export type Drive = { name: string; path: string; kind: string; ready: boolean; label?: string | null; file_system?: string | null; size?: number | null; free?: number | null; error?: string };
export type Drives = { drives: Drive[]; refused: { name: string; why: string }[] };
export const driveName = (d: Drive) => (d.label ? `${d.label} (${d.name.replace(/\\$/, "")})` : d.name);
export const driveFacts = (d: Drive) =>
  [d.kind === "fixed" ? "Local disk" : d.kind === "removable" ? "Removable" : d.kind === "cdrom" ? "Optical drive" : d.kind, d.file_system].filter(Boolean).join(" · ");

/** The agent's limit, both ways. */
export const MAX_BYTES = 256 * 1024 * 1024;

export const linkWords: Record<FileLink["type"], string> = { junction: "Junction", symlink: "Symbolic link", mount: "Mount point", other: "Link" };

/** What the technician saw of an item: the agent changes it only if this still holds. */
export function expectOf(it: { kind: FileItem["kind"]; size: number | null; modified: string | null }) {
  return { kind: it.kind, ...(it.kind === "file" ? { size: it.size ?? 0 } : {}), modified: it.modified };
}

/** What a folder deleted with everything in it must still hold: the counts the technician confirmed. */
export function treeExpect(s: Summary) {
  return { kind: "folder", files: s.files, folders: s.folders, links: s.links, bytes: s.bytes };
}

export function seen(it: { name: string; kind: FileItem["kind"]; size: number | null; modified: string | null }) {
  const what = it.kind === "file" ? `a file of ${fmtBytes(it.size ?? 0)}` : it.kind === "folder" ? "a folder" : "a link";
  return `${it.name} is still ${what}, modified ${fmtDateTime(it.modified) || "at an unknown time"}.`;
}

export const joinPath = (folder: string, name: string) => `${folder.replace(/\\$/, "")}\\${name}`;
export const folderOf = (path: string) => {
  const i = path.replace(/\\$/, "").lastIndexOf("\\");
  return i <= 2 ? path.slice(0, 3) : path.slice(0, i);
};
export { within } from "../space/which";

/** Why Windows would not take this name for a new item, or null (agent path.rs `check_new_name`, which decides). */
export function nameProblem(name: string): string | null {
  if (/[\\/:*?"<>|]/.test(name)) return 'A name cannot hold \\ / : * ? " < > or |.';
  if (/[. ]$/.test(name)) return "A name cannot end with a dot or a space.";
  if (/^(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9¹²³]) *(\.|$)/i.test(name)) return `${name} is a device name in Windows and cannot be used.`;
  if (name.length > 255) return "A name cannot be longer than 255 characters.";
  return null;
}

export const counted = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

/**
 * The agent answers at most four reads of a device at once and refuses the rest. Reads that come in numbers (the folders
 * of a scan, what several folders hold) wait their turn here, two at a time in each `lane`.
 */
const lanes = new Map<string, { busy: number; waiting: (() => void)[] }>();
export async function inTurn<T>(lane: string, read: () => Promise<T>, signal?: AbortSignal): Promise<T> {
  const l = lanes.get(lane) ?? { busy: 0, waiting: [] };
  lanes.set(lane, l);
  // A read that ends hands its place to the next one, so `busy` counts it already.
  if (l.busy >= 2) await new Promise<void>((go) => l.waiting.push(go));
  else l.busy++;
  try {
    signal?.throwIfAborted();
    return await read();
  } finally {
    const next = l.waiting.shift();
    if (next) next();
    else l.busy--;
  }
}

/** Asks again for a while when the device refuses a read because it is still answering others: four at a time are its limit. */
export async function patiently<T>(read: () => Promise<CallResult<T>>): Promise<CallResult<T>> {
  for (let left = 5; ; left--) {
    const res = await read();
    if (left === 0 || res.status !== "refused" || !/still answering earlier requests/.test(res.error ?? "")) return res;
    await new Promise((go) => setTimeout(go, 1000));
  }
}

export async function sha256Hex(bytes: Uint8Array) {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ---------------------------------------------------------------- transfers

type DownloadStart = { status: string; error: string | null; transfer_id?: string; name?: string; size?: number; modified?: string | null; href?: string };

/** Errors from a transfer route that answered with JSON. */
async function transferError(res: Response): Promise<ApiError> {
  let data: { error?: string; code?: string } | null = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return new ApiError(res.status, data?.error ?? `The transfer failed (${res.status})`, data?.code);
}

function checkedHref(href: string | undefined, ws: Workspace) {
  if (!href || !href.startsWith(`/api/v1/rmm/ghost/${ws.id}/files/`)) throw new ApiError(500, "The server's answer was not understood.");
  return href;
}

/** A file's bytes from the device, streamed through the server. `view`: for the text editor (audited as opened). */
export async function fetchFile(ws: Workspace, path: string, progress: (done: number, size: number) => void, purpose: "download" | "view" = "download") {
  const start = await api.post<DownloadStart>(`/rmm/ghost/${ws.id}/files/downloads`, { path, ...(purpose === "view" ? { purpose } : {}) });
  if (start.status !== "ok") throw new ApiError(409, start.error ?? `The device answered ${start.status}`, start.status);
  const size = start.size ?? 0;
  progress(0, size);
  const res = await fetch(checkedHref(start.href, ws), { credentials: "same-origin" });
  if (!res.ok) throw await transferError(res);
  const parts: Uint8Array[] = [];
  let done = 0;
  if (res.body) {
    const reader = res.body.getReader();
    for (;;) {
      const { done: end, value } = await reader.read();
      if (end) break;
      parts.push(value);
      done += value.byteLength;
      progress(done, size);
    }
  } else {
    const b = new Uint8Array(await res.arrayBuffer());
    parts.push(b);
    done = b.byteLength;
  }
  if (done !== size) throw new ApiError(502, `The download stopped after ${fmtBytes(done)} of ${fmtBytes(size)}.`);
  return { name: start.name ?? "download", size, modified: start.modified ?? null, parts };
}

/** Streams a file from the device through the server, then saves it in the browser. */
export async function downloadFile(ws: Workspace, path: string, progress: (done: number, size: number) => void) {
  const file = await fetchFile(ws, path, progress);
  const url = URL.createObjectURL(new Blob(file.parts as BlobPart[], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = file.name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

type UploadStart = { status: string; error: string | null; transfer_id?: string; href?: string };

/**
 * Sends a file to the device's staging folder, then has it moved into place as a recorded change. `edit`: the text
 * editor saving a file it opened (`expect` names the content it replaces by its SHA-256). `create`: a new, empty file.
 */
export async function uploadFile(ws: Workspace, path: string, file: Blob, expect: Record<string, unknown>, purpose: "upload" | "edit" | "create" = "upload"): Promise<CallResult> {
  if (file.size > MAX_BYTES) throw new ApiError(413, "Files larger than 256 MiB cannot be uploaded through Ghost Shell.");
  const start = await api.post<UploadStart>(`/rmm/ghost/${ws.id}/files/uploads`, { path, size: file.size, expect, ...(purpose === "upload" ? {} : { purpose }) });
  if (start.status !== "ok") throw new ApiError(409, start.error ?? `The device answered ${start.status}`, start.status);
  let res: Response;
  try {
    res = await fetch(checkedHref(start.href, ws), {
      method: "PUT", body: file, credentials: "same-origin", headers: { "X-Requested-With": "kajigger", "Content-Type": "application/octet-stream" },
    });
  } catch {
    throw new ApiError(0, "The upload was cut off. Nothing was changed on the device.");
  }
  if (!res.ok) throw await transferError(res);
  return (await res.json()) as CallResult;
}

// ---------------------------------------------------------------- changes that run a while

const finished = new Set<CallStatus>(["ok", "stale", "refused", "failed", "outcome_unknown"]);

/**
 * The final answer of a change. The server stops waiting after a minute or so and answers `running`; the device's
 * answer is stored when it arrives, so this reads the workspace's record until it is there (or `stop()` says so).
 */
export async function finalResult(wsId: number, res: CallResult, stop: () => boolean = () => false): Promise<CallResult> {
  if (res.status !== "running" || !res.op_id) return res;
  const until = Date.now() + 6 * 3600_000;
  while (Date.now() < until && !stop()) {
    await new Promise((r) => setTimeout(r, 2000));
    let ops: { items: Operation[] };
    try {
      ops = await api.get<{ items: Operation[] }>(`/rmm/ghost/${wsId}/operations`);
    } catch (e) {
      // The connection or the server is away for a moment. The device goes on, and its answer can still be read then.
      if (e instanceof ApiError && [0, 502, 503, 504].includes(e.status)) continue;
      throw e;
    }
    const op = ops.items.find((o) => o.op_id === res.op_id);
    if (op && finished.has(op.status as CallStatus)) return { status: op.status as CallStatus, error: op.error, result: op.result, op_id: op.op_id };
  }
  return res;
}

/** Runs a change and waits for its final answer, however long it takes. */
export async function runChange(wsId: number, operation: string, params: unknown, expect: unknown, stop?: () => boolean) {
  return finalResult(wsId, await ghostCall(wsId, operation, params, expect), stop);
}
