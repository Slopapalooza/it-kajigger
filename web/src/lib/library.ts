// File library: the shapes of docs/api/rmm.md ("File library", "IT folder"), the chunked upload, and the helpers the
// library pages, the policy editor, script variables, and the device page share.
import { useQuery } from "@tanstack/react-query";
import { api, ApiError, type List } from "./api";

export type LibrarySignature = {
  status: "valid" | "unsigned" | "invalid" | "untrusted"; signer: string | null; device_id: number | null; device_name: string | null; reported_at: string | null;
};
export type LibraryVirusTotal = {
  state: "pending" | "found" | "not_found" | "unavailable"; reason: string | null; malicious: number; suspicious: number; harmless: number;
  undetected: number; fetched_at: string | null; link: string | null; flagged: boolean;
};
export type LibraryVersion = {
  id: number; version: number; size: number; sha256: string; original_name: string; note: string; created_at: string; uploaded_by_name: string | null;
  current: boolean; signature: LibrarySignature | null; virustotal: LibraryVirusTotal | null; zip: { entries: number; unpacked_size: number } | null;
};
export type LibraryUnpack = "none" | "library" | "folder";
export type LibraryFile = {
  id: number; name: string; file_name: string; description: string; all_clients: boolean; clients: { id: number; name: string }[]; hidden: boolean;
  is_zip: boolean; unpack: LibraryUnpack; unpack_path: string | null; current_version: LibraryVersion | null; version_count: number; used_by_count: number;
  devices: { present: number; pending: number; failed: number };
  created_at: string; created_by_name: string | null; updated_at: string; updated_by_name: string | null;
};
export type LibraryUse = { kind: "policy" | "script" | "task"; id: number; name: string; detail: string | null };
export type LibraryFileDetail = LibraryFile & { versions: LibraryVersion[]; used_by: LibraryUse[] };

/** A device that should have a file, or reported it (`GET /rmm/library/{id}/devices`). */
export type LibraryDevice = {
  device_id: number; device_name: string; client_id: number; client_name: string; online: boolean; state: string | null; version_id: number | null;
  version: number | null; error: string | null; path: string | null; sources: string[] | null; checked_at: string | null; last_used_at: string | null;
  agent_supported: boolean; kept_by_policy?: boolean;
};

/** What a device's agent last reported about its IT folder and library files (`GET /rmm/devices/{id}/library`). */
export type DeviceLibrary = {
  supported: boolean;
  folder: { configured: string; path: string; state: "ok" | "problem" | string; detail: string; writable_by_others: string[] | null } | null;
  /** Each file with the library's name for it, and whether the device has the current version. */
  files: {
    file_id: number; version_id: number | null; name: string; file_name?: string; version: number | null; current?: boolean; path: string | null;
    state: string; error: string | null; sources: string[] | null; checked_at: string | null; last_used_at: string | null;
  }[];
  foreign: string[] | null;
  reported_at: string | null;
  /** The IT folder the device's client should have, as set on the server. */
  configured_folder?: string;
};

export type ItFolder = { path: string; default: string; clients: { client_id: number; client_name: string; path: string }[] };

/** The first agent release that keeps library files. */
export const LIBRARY_AGENT = "0.1.38";
/** The largest file the server takes. */
export const MAX_LIBRARY_BYTES = 4 * 1024 ** 3;
export const DEFAULT_IT_FOLDER = "%ProgramData%\\ITKJ";

/** The library, for pickers (scripts' file variables, the policy editor). Shares the "list" prefix so saves refresh it. */
export function useLibraryFiles(enabled = true) {
  return useQuery({
    queryKey: ["list", "/rmm/library", "picker"],
    queryFn: () => api.get<List<LibraryFile>>("/rmm/library", { limit: 500, sort: "name" }),
    staleTime: 30_000,
    enabled,
  });
}

/**
 * A random UUID for a new policy entry. Built from getRandomValues, which also works where the app is served over
 * plain http (crypto.randomUUID needs a secure context).
 */
export function uuid(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  b[6] = (b[6]! & 0x0f) | 0x40;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export const shortSha = (sha: string | null | undefined) => (sha ? sha.slice(0, 12) : "");

/** "All clients", or the chosen clients' names. */
export function scopeLabel(f: Pick<LibraryFile, "all_clients" | "clients">, max = 3): string {
  if (f.all_clients) return "All clients";
  if (!f.clients.length) return "No clients";
  const names = f.clients.map((c) => c.name);
  return names.length <= max ? names.join(", ") : `${names.slice(0, max).join(", ")} and ${names.length - max} more`;
}

/** Where the file is on a device, relative to the IT folder (or the folder an archive is unpacked into). */
export function devicePath(f: Pick<LibraryFile, "file_name" | "unpack" | "unpack_path">): string {
  if (f.unpack === "folder" && f.unpack_path) return f.unpack_path;
  return `<IT folder>\\Library\\${f.file_name}`;
}

/** Whether an error is the server's answer with this code. The match ignores case and underscores ("InUse", "in_use"). */
export function errorIs(e: unknown, code: string): boolean {
  const norm = (s: string) => s.replace(/_/g, "").toLowerCase();
  return e instanceof ApiError && !!e.code && norm(e.code) === norm(code);
}

/** A value an error answer carries besides its message, at the top of the body or among its fields. */
export function errorData<T = unknown>(e: unknown, key: string): T | undefined {
  if (!(e instanceof ApiError)) return undefined;
  return (e.body?.[key] ?? e.fields?.[key]) as T | undefined;
}

// ---------------------------------------------------------------- names and paths, checked as the server does

const NAME_CHARS = /^[\p{L}\p{N} ._\-()+,]+$/u;
const RESERVED = /^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³])(\..*)?$/i;

/** Why a file name on the device is refused, or null. The server checks again. */
export function fileNameProblem(name: string): string | null {
  if (!name) return "Enter the name it gets on devices.";
  if (name.length > 120) return "Use at most 120 characters.";
  if (!NAME_CHARS.test(name)) return "Use letters, digits, spaces, and . _ - ( ) + , only.";
  if (name !== name.trim()) return "Remove the space at the start or end.";
  if (name.endsWith(".")) return "The name cannot end in a dot.";
  if (RESERVED.test(name)) return `Windows reserves ${name.split(".")[0]!.toUpperCase()} for devices. Choose another name.`;
  return null;
}

/** A picked file's name made acceptable as the name on the device: other characters become "_". */
export function cleanFileName(name: string): string {
  let out = name.replace(/[^\p{L}\p{N} ._\-()+,]/gu, "_").trim().replace(/[. ]+$/, "");
  if (out.length > 120) {
    const dot = out.lastIndexOf(".");
    const ext = dot > 0 && out.length - dot <= 10 ? out.slice(dot) : "";
    out = out.slice(0, 120 - ext.length).trimEnd() + ext;
  }
  return RESERVED.test(out) ? `_${out}` : out;
}

/** The base of a file name without its extension ("AcmeSetup.exe" -> "AcmeSetup"). */
export const withoutExtension = (name: string) => name.replace(/\.[^.]+$/, "") || name;

export const isZipName = (name: string) => /\.zip$/i.test(name);

/** Why a folder path is refused, for the mistakes worth catching while typing. The server checks every rule. */
export function folderPathProblem(path: string): string | null {
  const p = path.trim();
  if (!p) return "Enter a folder.";
  if (p.length > 200) return "Use at most 200 characters.";
  if (p.startsWith("\\\\")) return "Use a folder on a local drive, not a network path.";
  if (!/^([A-Za-z]:\\|%(SystemDrive|ProgramData|ProgramFiles)%(\\|$))/i.test(p)) {
    return "Start with a drive (C:\\) or with %ProgramData%, %ProgramFiles%, or %SystemDrive%.";
  }
  if (/^[A-Za-z]:\\?$/.test(p) || /^%SystemDrive%\\?$/i.test(p)) return "Use a folder, not the root of a drive.";
  if (/(^|\\)\.\.(\\|$)/.test(p)) return "Write the folder out in full, without \"..\".";
  if (/[<>"|?*]/.test(p.slice(2))) return "A folder name cannot contain < > \" | ? or *.";
  return null;
}

export const SHA256 = /^[0-9a-f]{64}$/i;

// ---------------------------------------------------------------- chunked upload

/** An upload in progress on the server (`POST /rmm/library/uploads`). */
export type UploadSession = { id: string; size: number; received: number; chunkSize: number };

const CHUNK_FALLBACK = 8 * 1024 * 1024;
const RETRIES = 3;

const sleep = (ms: number, signal: AbortSignal) =>
  new Promise<void>((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    signal.addEventListener("abort", () => { clearTimeout(t); reject(new DOMException("The upload was canceled.", "AbortError")); }, { once: true });
  });

export const isAbort = (e: unknown) => (e instanceof DOMException || e instanceof Error) && e.name === "AbortError";

/** Starts an upload. `expectedSha256` (a vendor's published hash) makes the server refuse content that differs. */
export async function startUpload(file: File, expectedSha256?: string): Promise<UploadSession> {
  const res = await api.post<{ id: string | number; chunk_size: number; received: number; size: number }>("/rmm/library/uploads", {
    name: file.name, size: file.size, ...(expectedSha256 ? { expected_sha256: expectedSha256.toLowerCase() } : {}),
  });
  return { id: String(res.id), size: file.size, received: Number(res.received) || 0, chunkSize: Number(res.chunk_size) > 0 ? Number(res.chunk_size) : CHUNK_FALLBACK };
}

/**
 * Sends the rest of the file, from where the server is. A failed chunk is tried again a few times, each time after
 * reading where the server is (`received`); a refusal (a 4xx other than a wrong offset) stops at once.
 */
export async function sendChunks(file: File, session: UploadSession, onProgress: (received: number) => void, signal: AbortSignal): Promise<void> {
  const path = `/rmm/library/uploads/${encodeURIComponent(session.id)}`;
  let failures = 0;
  while (session.received < file.size) {
    if (signal.aborted) throw new DOMException("The upload was canceled.", "AbortError");
    const from = session.received;
    const to = Math.min(file.size, from + session.chunkSize);
    try {
      const res = await api.putRaw<{ received: number }>(path, file.slice(from, to), { offset: from }, signal);
      const received = Number(res?.received);
      session.received = Number.isFinite(received) && received > from ? received : to;
      failures = 0;
    } catch (e) {
      if (isAbort(e)) throw e;
      const at = errorData<number>(e, "received");
      if (errorIs(e, "WrongOffset") && typeof at === "number" && at !== from) {
        session.received = at;
        onProgress(at);
        continue;
      }
      const refused = e instanceof ApiError && e.status >= 400 && e.status < 500 && e.status !== 408 && e.status !== 409 && e.status !== 429;
      if (refused || ++failures > RETRIES) throw e;
      await sleep(1000 * 2 ** (failures - 1), signal);
      try {
        const st = await api.get<{ received: number }>(path, undefined, signal);
        if (Number.isFinite(Number(st.received))) session.received = Number(st.received);
      } catch (re) {
        if (isAbort(re)) throw re;
      }
    }
    onProgress(session.received);
  }
}

/** Reads where an upload is, to resume it. Null when the server no longer has it. */
export async function uploadStatus(id: string): Promise<{ received: number } | null> {
  try {
    return await api.get<{ received: number }>(`/rmm/library/uploads/${encodeURIComponent(id)}`);
  } catch (e) {
    if (e instanceof ApiError && (e.status === 404 || e.status === 410)) return null;
    throw e;
  }
}

/** Cancels an upload. Best effort: an upload the server already dropped needs nothing. */
export async function cancelUpload(id: string): Promise<void> {
  try {
    await api.del(`/rmm/library/uploads/${encodeURIComponent(id)}`);
  } catch {
    // nothing to do: an unfinished upload is deleted 24 hours after its last chunk anyway
  }
}
