// The file library and the IT folder: four sample files (a support tool for every client, a printer driver for
// Bluewater Logistics, a settings file for Summit Ridge Accounting, and an imaging bridge that Harborview Dental's
// clinical workstations unpack), their versions, where devices have them, and uploads that take chunks and make files.
// The policies that keep files are in rmm.ts (Files section); the script and task that name one are in misc.ts.

import { AGENT_VERSION, clientName, devices, type DemoDevice } from "./base";
import { DemoError, daysAgo, get, hoursAgo, iso, minutesAgo, newId, on, type Ctx } from "../server";

const MiB = 1024 * 1024;
const LIBRARY_AGENT = "0.1.38";
const DEFAULT_FOLDER = "%ProgramData%\\ITKJ";

/** A stable 64-character hex string from a seed (FNV-1a, stretched), so the hashes are the same on every visit. */
function hex64(seed: string): string {
  let out = "";
  let h = 2166136261;
  for (let round = 0; out.length < 64; round++) {
    for (const ch of `${seed}|${round}`) {
      h ^= ch.charCodeAt(0);
      h = Math.imul(h, 16777619) >>> 0;
    }
    out += h.toString(16).padStart(8, "0");
  }
  return out.slice(0, 64);
}

// ---------------------------------------------------------------- the IT folder

const itFolder = { path: DEFAULT_FOLDER, clients: new Map<number, string>([[3, "C:\\IT"]]) };
const folderFor = (clientId: number) => itFolder.clients.get(clientId) ?? itFolder.path;
/** The folder as the agent expands it. */
const expand = (p: string) => p.replace(/^%ProgramData%/i, "C:\\ProgramData").replace(/^%ProgramFiles%/i, "C:\\Program Files").replace(/^%SystemDrive%/i, "C:");

function checkFolder(raw: unknown, what: string): string {
  const p = String(raw ?? "").trim();
  if (p.startsWith("\\\\")) throw new DemoError(400, `${what} must be on a local drive, not a network path`, "bad_request");
  if (!/^([A-Za-z]:\\|%(SystemDrive|ProgramData|ProgramFiles)%(\\|$))/i.test(p)) {
    throw new DemoError(400, `${what} must start with a drive (C:\\) or with %ProgramData%, %ProgramFiles%, or %SystemDrive%`, "bad_request");
  }
  if (/^[A-Za-z]:\\?$/.test(p)) throw new DemoError(400, `${what} cannot be the root of a drive`, "bad_request");
  if (/^(C:\\Users|C:\\Windows|%ProgramFiles%\\ITKJ|%ProgramData%\\ITKJ\\Endpoint Agent)(\\|$)/i.test(p)) {
    throw new DemoError(400, `${what} cannot be in ${p.split("\\").slice(0, 2).join("\\")}`, "bad_request");
  }
  return p.replace(/\\+$/, "");
}

// ---------------------------------------------------------------- files and versions

type VT = { state: string; reason: string | null; malicious: number; suspicious: number; harmless: number; undetected: number; fetched_at: string | null; link: string | null; flagged: boolean };
type Version = {
  id: number; file_id: number; version: number; size: number; sha256: string; original_name: string; note: string; created_at: string; uploaded_by_name: string;
  signature: { status: string; signer: string | null; device_id: number | null; device_name: string | null; reported_at: string | null } | null;
  vt: VT | null; vtReadyAt?: number; zip: { entries: number; unpacked_size: number } | null;
};
type FileRec = {
  id: number; name: string; file_name: string; description: string; all_clients: boolean; client_ids: number[]; hidden: boolean;
  unpack: "none" | "library" | "folder"; unpack_path: string | null; current: number;
  created_at: string; created_by_name: string; updated_at: string; updated_by_name: string;
};
type Use = { kind: "policy" | "script" | "task"; id: number; name: string; detail: string };

const vtFound = (sha: string, at: string, malicious = 0, suspicious = 0): VT => ({
  state: "found", reason: null, malicious, suspicious, harmless: 0, undetected: 70 - malicious - suspicious, fetched_at: at,
  link: `https://www.virustotal.com/gui/file/${sha}`, flagged: malicious + suspicious > 0,
});
const vtNotFound = (sha: string, at: string): VT => ({ state: "not_found", reason: null, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, fetched_at: at, link: `https://www.virustotal.com/gui/file/${sha}`, flagged: false });

const signed = (signer: string, device: string, at: string) => {
  const d = devices.find((x) => x.hostname === device)!;
  return { status: "valid", signer, device_id: d.id, device_name: d.hostname, reported_at: at };
};
const BRIGHTLINE_SIGNER = "CN=Brightline IT, O=Brightline IT, L=Denver, S=Colorado, C=US";
const QUAYSIDE_SIGNER = "CN=Quayside Label Systems Inc., O=Quayside Label Systems Inc., L=Portland, S=Oregon, C=US";

function version(fileId: number, n: number, size: number, original: string, ageDays: number, by: string, extra: Partial<Version> = {}): Version {
  const sha = hex64(`library|${fileId}|${n}`);
  return {
    id: fileId * 100 + n, file_id: fileId, version: n, size, sha256: sha, original_name: original, note: "", created_at: daysAgo(ageDays), uploaded_by_name: by,
    signature: null, vt: vtFound(sha, daysAgo(ageDays)), zip: null, ...extra,
  };
}

const files: FileRec[] = [
  {
    id: 1, name: "Brightline support toolkit", file_name: "bl-toolkit.exe", description: "Our diagnostics and cleanup tools, kept on every device for scripts and remote sessions.",
    all_clients: true, client_ids: [], hidden: false, unpack: "none", unpack_path: null, current: 103,
    created_at: daysAgo(140), created_by_name: "Alex Morgan", updated_at: daysAgo(12), updated_by_name: "Priya Shah",
  },
  {
    id: 2, name: "Label printer driver", file_name: "LabelPrinterDriver.msi", description: "Driver for the dispatch office's label printers.",
    all_clients: false, client_ids: [3], hidden: false, unpack: "none", unpack_path: null, current: 202,
    created_at: daysAgo(64), created_by_name: "Marcus Lee", updated_at: daysAgo(9), updated_by_name: "Marcus Lee",
  },
  {
    id: 3, name: "Ledger settings (Summit Ridge)", file_name: "ledger-settings-sra.xml", description: "Settings for the firm's accounting suite, with its license key.",
    all_clients: false, client_ids: [1], hidden: true, unpack: "none", unpack_path: null, current: 301,
    created_at: daysAgo(30), created_by_name: "Jordan Ellis", updated_at: daysAgo(30), updated_by_name: "Jordan Ellis",
  },
  {
    id: 4, name: "Imaging bridge", file_name: "ImagingBridge", description: "Chairside imaging bridge for the clinical workstations. The service runs it from the library.",
    all_clients: false, client_ids: [2], hidden: false, unpack: "library", unpack_path: null, current: 402,
    created_at: daysAgo(90), created_by_name: "Marcus Lee", updated_at: daysAgo(21), updated_by_name: "Marcus Lee",
  },
  // The images of the "Acme standard workstation" configuration (configurations.ts), which places them itself.
  {
    id: 5, name: "Acme wallpaper", file_name: "acme-wallpaper.jpg", description: "Desktop background for standard workstations.",
    all_clients: true, client_ids: [], hidden: false, unpack: "none", unpack_path: null, current: 501,
    created_at: daysAgo(15), created_by_name: "Priya Shah", updated_at: daysAgo(15), updated_by_name: "Priya Shah",
  },
  {
    id: 6, name: "Acme lock screen", file_name: "acme-lock.jpg", description: "Lock screen image for standard workstations.",
    all_clients: true, client_ids: [], hidden: false, unpack: "none", unpack_path: null, current: 601,
    created_at: daysAgo(15), created_by_name: "Priya Shah", updated_at: daysAgo(15), updated_by_name: "Priya Shah",
  },
];

const versions: Version[] = [
  version(1, 3, Math.round(18.4 * MiB), "bl-toolkit-2.6.0.exe", 12, "Priya Shah", { note: "2.6.0: faster disk report", signature: signed(BRIGHTLINE_SIGNER, "SRA-WS-101", daysAgo(12)) }),
  version(1, 2, Math.round(18.1 * MiB), "bl-toolkit-2.5.2.exe", 47, "Priya Shah", { note: "2.5.2", signature: signed(BRIGHTLINE_SIGNER, "HVD-WS-101", daysAgo(47)) }),
  version(1, 1, Math.round(17.6 * MiB), "bl-toolkit-2.5.0.exe", 140, "Alex Morgan", { signature: signed(BRIGHTLINE_SIGNER, "BWL-WS-101", daysAgo(139)) }),
  version(2, 2, Math.round(31.2 * MiB), "QLS_Driver_7.4.1.msi", 9, "Marcus Lee", { note: "7.4.1 from the vendor's site", signature: signed(QUAYSIDE_SIGNER, "BWL-WS-101", daysAgo(9)) }),
  version(2, 1, Math.round(30.7 * MiB), "QLS_Driver_7.3.msi", 64, "Marcus Lee", { signature: signed(QUAYSIDE_SIGNER, "BWL-LT-201", daysAgo(63)) }),
  version(3, 1, 6_412, "ledger-settings.xml", 30, "Jordan Ellis", { signature: { status: "unsigned", signer: null, device_id: null, device_name: "SRA-WS-101", reported_at: daysAgo(29) } }),
  version(4, 2, Math.round(41.8 * MiB), "ImagingBridge-5.1.zip", 21, "Marcus Lee", { note: "5.1: works with the new sensors", zip: { entries: 38, unpacked_size: Math.round(96.3 * MiB) } }),
  version(4, 1, Math.round(40.9 * MiB), "ImagingBridge-5.0.zip", 90, "Marcus Lee", { zip: { entries: 36, unpacked_size: Math.round(94.1 * MiB) } }),
  version(5, 1, Math.round(1.8 * MiB), "acme-wallpaper.jpg", 15, "Priya Shah"),
  version(6, 1, Math.round(2.1 * MiB), "acme-lock.jpg", 15, "Priya Shah"),
];
// The driver's older version: one engine calls it suspicious (Make current asks first). The settings file is unknown.
versions.find((v) => v.id === 201)!.vt = vtFound(versions.find((v) => v.id === 201)!.sha256, daysAgo(63), 0, 1);
versions.find((v) => v.id === 301)!.vt = vtNotFound(versions.find((v) => v.id === 301)!.sha256, daysAgo(30));

/** Policies, scripts, and tasks that name each file (rmm.ts and misc.ts hold them). */
const uses: Record<number, Use[]> = {
  1: [{ kind: "policy", id: 1, name: "Brightline baseline", detail: "Files" }],
  2: [
    { kind: "script", id: 8, name: "Install a package from the library", detail: "Variable INSTALLER (default)" },
    { kind: "task", id: 4, name: "Label printer driver for dispatch", detail: "Variable INSTALLER" },
  ],
  4: [{ kind: "policy", id: 4, name: "Clinical workstations", detail: "Files" }],
};

// ---------------------------------------------------------------- where devices have them

type Placed = {
  file_id: number; device_id: number; version_id: number | null; state: "present" | "waiting" | "downloading" | "failed"; error: string | null;
  sources: string[]; checked_at: string | null; last_used_at: string | null;
};
const tooOld = (d: DemoDevice) => d.agent_version !== AGENT_VERSION;
const placed: Placed[] = [];
const place = (fileId: number, d: DemoDevice, p: Partial<Placed>) => placed.push({
  file_id: fileId, device_id: d.id, version_id: files.find((f) => f.id === fileId)!.current, state: "present", error: null, sources: ["policy"],
  checked_at: minutesAgo(10 + (d.id * 7) % 50), last_used_at: null, ...p,
});
for (const d of devices) {
  if (tooOld(d)) continue; // its agent cannot keep library files; the toolkit's list shows "agent too old"
  if (d.trait === "lowdisk") place(1, d, { state: "failed", version_id: null, error: "Not enough free space on C:. The agent keeps at least 2 GiB free.", checked_at: hoursAgo(2) });
  else if (d.trait === "busy") place(1, d, { version_id: 102, last_used_at: daysAgo(3) });
  else place(1, d, { last_used_at: d.id % 3 === 0 ? daysAgo(1 + (d.id % 5)) : null });
  const ws = d.role === "workstation";
  if (d.client_id === 3 && ws) place(2, d, { sources: ["job"], last_used_at: daysAgo(9) });
  if (d.client_id === 2 && ws) place(4, d, d.trait === "patchfail" ? { state: "waiting", version_id: 401, checked_at: minutesAgo(4) } : {});
  if (d.hostname === "SRA-WS-101") place(3, d, { sources: ["job"], last_used_at: daysAgo(29) });
}

/** The policy keeps it there: the toolkit on every device, the imaging bridge on Harborview's workstations. */
const keptByPolicy = (fileId: number, d: DemoDevice) => fileId === 1 || (fileId === 4 && d.client_id === 2 && d.role === "workstation");

const available = (f: FileRec, clientId: number) => f.all_clients || f.client_ids.includes(clientId);

function devicePath(f: FileRec, d: DemoDevice): string {
  if (f.unpack === "folder" && f.unpack_path) return expand(f.unpack_path);
  return `${expand(folderFor(d.client_id))}\\Library\\${f.file_name}`;
}

/** The summary the device list and counts use: an older version, waiting, or downloading count as pending. */
function summary(p: Placed | undefined, f: FileRec): "present" | "pending" | "failed" {
  if (!p) return "pending";
  if (p.state === "failed") return "failed";
  return p.state === "present" && p.version_id === f.current ? "present" : "pending";
}

function deviceRows(f: FileRec) {
  return devices
    .filter((d) => placed.some((p) => p.file_id === f.id && p.device_id === d.id) || (available(f, d.client_id) && keptByPolicy(f.id, d)))
    .map((d) => {
      const p = placed.find((x) => x.file_id === f.id && x.device_id === d.id);
      const v = versions.find((x) => x.id === p?.version_id);
      return {
        device_id: d.id, device_name: d.display_name || d.hostname, client_id: d.client_id, client_name: d.client_name, online: d.online,
        state: summary(p, f), version_id: p?.version_id ?? null, version: v?.version ?? null, error: p?.error ?? null,
        path: p && p.state !== "failed" && p.checked_at ? devicePath(f, d) : null, sources: p?.sources ?? ["policy"], checked_at: p?.checked_at ?? null,
        last_used_at: p?.last_used_at ?? null, agent_supported: !tooOld(d), kept_by_policy: keptByPolicy(f.id, d),
      };
    });
}

// ---------------------------------------------------------------- answers in the server's shape

function shapeVersion(v: Version, f: FileRec) {
  // A new version's lookup answers a few seconds after the upload, as VirusTotal does.
  if (v.vt?.state === "pending" && v.vtReadyAt && Date.now() >= v.vtReadyAt) v.vt = vtNotFound(v.sha256, iso(0));
  const { vt, vtReadyAt: _ready, ...rest } = v;
  return { ...rest, current: v.id === f.current, is_zip: !!v.zip, virustotal: vt };
}

function shapeFile(f: FileRec, detail = false) {
  const own = versions.filter((v) => v.file_id === f.id).sort((a, b) => b.version - a.version);
  const cur = own.find((v) => v.id === f.current);
  const rows = deviceRows(f);
  const { client_ids, current: _cur, ...rest } = f;
  return {
    ...rest,
    clients: client_ids.map((id) => ({ id, name: clientName(id) ?? `Client ${id}` })).sort((a, b) => a.name.localeCompare(b.name)),
    is_zip: !!cur?.zip, current_version: cur ? shapeVersion(cur, f) : null, version_count: own.length, used_by_count: (uses[f.id] ?? []).length,
    devices: {
      present: rows.filter((r) => r.state === "present").length,
      pending: rows.filter((r) => r.state === "pending" && r.agent_supported).length,
      failed: rows.filter((r) => r.state === "failed").length,
    },
    ...(detail ? { versions: own.map((v) => shapeVersion(v, f)), used_by: uses[f.id] ?? [] } : {}),
  };
}

const findFile = (id: string | undefined) => {
  const f = files.find((x) => String(x.id) === id);
  if (!f) throw new DemoError(404, "library file not found", "not_found");
  return f;
};
const findVersion = (f: FileRec, vid: string | undefined) => {
  const v = versions.find((x) => x.file_id === f.id && String(x.id) === vid);
  if (!v) throw new DemoError(404, "version not found", "not_found");
  return v;
};

function page<T>(items: T[], ctx: Ctx, defaultLimit = 100) {
  const offset = Number(ctx.query.get("offset") || 0);
  const limit = Number(ctx.query.get("limit") || defaultLimit);
  return { items: items.slice(offset, offset + limit), total: items.length };
}

const NAME_CHARS = /^[\p{L}\p{N} ._\-()+,]+$/u;
function checkFileName(name: unknown, self: number | null): string {
  const n = String(name ?? "");
  if (!n || n.length > 120 || !NAME_CHARS.test(n) || n !== n.trim() || n.endsWith(".")) {
    throw new DemoError(400, "file_name: use letters, digits, spaces, and . _ - ( ) + , only, at most 120 characters, not ending in a dot", "bad_request");
  }
  if (files.some((f) => f.id !== self && f.file_name.toLowerCase() === n.toLowerCase())) throw new DemoError(400, `another library file is already called ${n} on devices`, "bad_request");
  return n;
}

function applyFields(f: FileRec, b: Record<string, any>, zip: boolean) {
  if (b.name !== undefined) {
    if (!String(b.name).trim()) throw new DemoError(400, "name is required", "bad_request");
    f.name = String(b.name).trim();
  }
  if (b.file_name !== undefined) f.file_name = checkFileName(b.file_name, f.id);
  if (b.description !== undefined) f.description = String(b.description ?? "");
  if (b.all_clients !== undefined) f.all_clients = !!b.all_clients;
  if (b.client_ids !== undefined) f.client_ids = (b.client_ids as unknown[]).map(Number);
  if (!f.all_clients && f.client_ids.length === 0) throw new DemoError(400, "choose at least one client, or make the file available to all clients", "bad_request");
  if (b.hidden !== undefined) f.hidden = !!b.hidden;
  if (b.unpack !== undefined) {
    if (b.unpack !== "none" && !zip) throw new DemoError(400, "only a zip archive can be unpacked", "bad_request");
    f.unpack = b.unpack;
    f.unpack_path = f.unpack === "folder" ? checkFolder(b.unpack_path, "The folder") : null;
  }
}

// ---------------------------------------------------------------- uploads

type Upload = { id: string; name: string; size: number; received: number; expected: string | null };
const uploads = new Map<string, Upload>();
const CHUNK = 8 * MiB;

function takeUpload(id: unknown): Upload {
  const u = uploads.get(String(id ?? ""));
  if (!u) throw new DemoError(404, "upload not found: start it again", "not_found");
  if (u.received !== u.size) throw new DemoError(409, `the upload is not complete (${u.received} of ${u.size} bytes)`, "UploadIncomplete", { received: u.received });
  uploads.delete(u.id);
  return u;
}

function newVersion(f: FileRec, u: Upload, note: string): Version {
  const n = Math.max(0, ...versions.filter((v) => v.file_id === f.id).map((v) => v.version)) + 1;
  const sha = u.expected ?? hex64(`upload|${u.id}|${u.name}|${u.size}`);
  const zip = /\.zip$/i.test(u.name);
  const v: Version = {
    id: newId(), file_id: f.id, version: n, size: u.size, sha256: sha, original_name: u.name, note, created_at: iso(0), uploaded_by_name: "Alex Morgan",
    signature: null, zip: zip ? { entries: 12 + (u.size % 40), unpacked_size: Math.round(u.size * 2.3) } : null,
    vt: { state: "pending", reason: null, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, fetched_at: null, link: `https://www.virustotal.com/gui/file/${sha}`, flagged: false },
    vtReadyAt: Date.now() + 4000,
  };
  versions.push(v);
  // The newest five are kept, and the current one always.
  const own = versions.filter((x) => x.file_id === f.id).sort((a, b) => b.version - a.version);
  for (const old of own.slice(5)) if (old.id !== f.current && old.id !== v.id) versions.splice(versions.indexOf(old), 1);
  return v;
}

/** Entries of a zip version: what the imaging bridge holds, or a plausible list for an uploaded archive. */
function entries(f: FileRec, v: Version) {
  const count = v.zip?.entries ?? 0;
  const base = f.id === 4
    ? ["ImagingBridge.exe", "ImagingBridge.exe.config", "bridge.ini", "README.txt", "drivers\\sensor.inf", "drivers\\sensor.sys", "drivers\\sensor.cat"]
    : [`${f.file_name.replace(/\.zip$/i, "")}.exe`, "settings.ini", "README.txt"];
  const out = base.slice(0, count).map((path, i) => ({ path, size: 2_000 + ((i * 7919) % 900_000) }));
  for (let i = out.length; i < count; i++) out.push({ path: `lib\\module${String(i - base.length + 1).padStart(2, "0")}.dll`, size: 40_000 + ((i * 104_729) % 2_400_000) });
  return out;
}

// ---------------------------------------------------------------- routes

export function register() {
  get("/rmm/library", (c) => {
    const clientId = Number(c.query.get("client_id") || 0);
    const q = (c.query.get("q") ?? "").trim().toLowerCase();
    let rows = files.filter((f) => !clientId || available(f, clientId));
    if (q) {
      rows = rows.filter((f) => [f.name, f.file_name, f.description].some((s) => s.toLowerCase().includes(q))
        || versions.some((v) => v.file_id === f.id && v.sha256.startsWith(q)));
    }
    const shaped = rows.map((f) => shapeFile(f));
    const sort = c.query.get("sort") || "name";
    const desc = sort.startsWith("-");
    const key = desc ? sort.slice(1) : sort;
    const val = (r: ReturnType<typeof shapeFile>) => (key === "size" ? r.current_version?.size ?? 0 : String((r as Record<string, unknown>)[key] ?? "").toLowerCase());
    shaped.sort((a, b) => {
      const x = val(a);
      const y = val(b);
      const cmp = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y));
      return desc ? -cmp : cmp;
    });
    return page(shaped, c);
  });
  get("/rmm/library/uploads/:uid", (c) => {
    const u = uploads.get(c.params.uid!);
    if (!u) throw new DemoError(404, "upload not found", "not_found");
    return { id: u.id, received: u.received, size: u.size, expires_at: iso(86400) };
  });
  on("POST", "/rmm/library/uploads", (c) => {
    const b = (c.body ?? {}) as { name?: string; size?: number; expected_sha256?: string };
    const size = Number(b.size);
    if (!b.name || !Number.isFinite(size) || size < 0) throw new DemoError(400, "name and size are required", "bad_request");
    if (size > 4 * 1024 * MiB) throw new DemoError(413, "the file library takes files up to 4 GiB", "TooLarge");
    const u: Upload = { id: `demo-${newId()}`, name: b.name, size, received: 0, expected: b.expected_sha256 ? String(b.expected_sha256).toLowerCase() : null };
    uploads.set(u.id, u);
    return { id: u.id, chunk_size: CHUNK, received: 0, size, expires_at: iso(86400) };
  });
  on("PUT", "/rmm/library/uploads/:uid", (c) => {
    const u = uploads.get(c.params.uid!);
    if (!u) throw new DemoError(404, "upload not found", "not_found");
    const offset = Number(c.query.get("offset"));
    if (offset !== u.received) throw new DemoError(409, "the chunk does not continue the upload", "WrongOffset", { received: u.received });
    const n = c.body instanceof Blob ? c.body.size : 0;
    if (n > CHUNK) throw new DemoError(400, "a chunk is at most 8 MiB", "bad_request");
    if (u.received + n > u.size) throw new DemoError(400, "the upload is larger than announced", "bad_request");
    u.received += n;
    return { received: u.received };
  });
  on("DELETE", "/rmm/library/uploads/:uid", (c) => {
    uploads.delete(c.params.uid!);
    return { ok: true };
  });
  on("POST", "/rmm/library", (c) => {
    const b = (c.body ?? {}) as Record<string, any>;
    if (!String(b.name ?? "").trim()) throw new DemoError(400, "name is required", "bad_request");
    const pending = uploads.get(String(b.upload_id ?? ""));
    if (!pending) throw new DemoError(404, "upload not found: start it again", "not_found");
    const zip = /\.zip$/i.test(pending.name);
    const f: FileRec = {
      id: newId(), name: "", file_name: "", description: "", all_clients: true, client_ids: [], hidden: false, unpack: "none", unpack_path: null, current: 0,
      created_at: iso(0), created_by_name: "Alex Morgan", updated_at: iso(0), updated_by_name: "Alex Morgan",
    };
    applyFields(f, { ...b, file_name: b.file_name || pending.name.replace(/[^\p{L}\p{N} ._\-()+,]/gu, "_") }, zip);
    const v = newVersion(f, takeUpload(b.upload_id), String(b.note ?? ""));
    f.current = v.id;
    files.push(f);
    return shapeFile(f, true);
  });
  get("/rmm/library/:id", (c) => shapeFile(findFile(c.params.id), true));
  on("PATCH", "/rmm/library/:id", (c) => {
    const f = findFile(c.params.id);
    const next = { ...f, client_ids: [...f.client_ids] };
    applyFields(next, (c.body ?? {}) as Record<string, any>, !!versions.find((v) => v.id === f.current)?.zip);
    Object.assign(f, next, { updated_at: iso(0), updated_by_name: "Alex Morgan" });
    return shapeFile(f, true);
  });
  on("DELETE", "/rmm/library/:id", (c) => {
    const f = findFile(c.params.id);
    const used = uses[f.id] ?? [];
    if (used.length) throw new DemoError(409, `${f.name} is in use: remove it from these first`, "InUse", { used_by: used });
    files.splice(files.indexOf(f), 1);
    return { ok: true };
  });
  on("POST", "/rmm/library/:id/versions", (c) => {
    const f = findFile(c.params.id);
    const b = (c.body ?? {}) as { upload_id?: string; note?: string; make_current?: boolean };
    const pending = uploads.get(String(b.upload_id ?? ""));
    if (!pending) throw new DemoError(404, "upload not found: start it again", "not_found");
    if (f.unpack !== "none" && !/\.zip$/i.test(pending.name)) throw new DemoError(400, "devices unpack this file, so a new version must be a zip archive", "bad_request");
    const v = newVersion(f, takeUpload(b.upload_id), String(b.note ?? ""));
    if (b.make_current !== false) f.current = v.id;
    f.updated_at = iso(0);
    f.updated_by_name = "Alex Morgan";
    return shapeVersion(v, f);
  });
  on("POST", "/rmm/library/:id/versions/:vid/current", (c) => {
    const f = findFile(c.params.id);
    const v = findVersion(f, c.params.vid);
    if (v.vt?.flagged && (c.body as { confirm_flagged?: boolean } | null)?.confirm_flagged !== true) {
      throw new DemoError(409, `VirusTotal flags version ${v.version}`, "Flagged", { virustotal: v.vt });
    }
    f.current = v.id;
    f.updated_at = iso(0);
    f.updated_by_name = "Alex Morgan";
    return shapeVersion(v, f);
  });
  on("DELETE", "/rmm/library/:id/versions/:vid", (c) => {
    const f = findFile(c.params.id);
    const v = findVersion(f, c.params.vid);
    if (v.id === f.current) throw new DemoError(400, "the current version cannot be deleted", "bad_request");
    versions.splice(versions.indexOf(v), 1);
    return { ok: true };
  });
  get("/rmm/library/:id/versions/:vid/entries", (c) => {
    const f = findFile(c.params.id);
    const v = findVersion(f, c.params.vid);
    if (!v.zip) throw new DemoError(400, "this version is not a zip archive", "bad_request");
    return page(entries(f, v), c, 200);
  });
  on("POST", "/rmm/library/:id/versions/:vid/virustotal", (c) => {
    const f = findFile(c.params.id);
    const v = findVersion(f, c.params.vid);
    v.vt = v.vt?.state === "found" ? { ...v.vt, fetched_at: iso(0) } : vtNotFound(v.sha256, iso(0));
    v.vtReadyAt = undefined;
    return v.vt;
  });
  get("/rmm/library/:id/devices", (c) => {
    const f = findFile(c.params.id);
    const clientId = Number(c.query.get("client_id") || 0);
    const state = c.query.get("state");
    const rows = deviceRows(f).filter((r) => (!clientId || r.client_id === clientId) && (!state || r.state === state));
    rows.sort((a, b) => a.client_name.localeCompare(b.client_name) || a.device_name.localeCompare(b.device_name));
    return page(rows, c, 200);
  });
  on("POST", "/rmm/library/:id/send", (c) => {
    const f = findFile(c.params.id);
    const ids = (((c.body ?? {}) as { device_ids?: unknown[] }).device_ids ?? []).map(Number);
    if (!ids.length) throw new DemoError(400, "choose at least one device", "bad_request");
    const skipped: { device_id: number; device_name: string | null; reason: string }[] = [];
    let queued = 0;
    for (const id of ids) {
      const d = devices.find((x) => x.id === id);
      if (!d) skipped.push({ device_id: id, device_name: null, reason: "not found, or not one of your clients' devices" });
      else if (!available(f, d.client_id)) skipped.push({ device_id: id, device_name: d.hostname, reason: `${f.name} is not available to ${d.client_name}` });
      else if (tooOld(d)) skipped.push({ device_id: id, device_name: d.hostname, reason: `the agent is older than ${LIBRARY_AGENT}` });
      else {
        queued++;
        if (!placed.some((p) => p.file_id === f.id && p.device_id === d.id)) place(f.id, d, { state: d.online ? "downloading" : "waiting", sources: ["job"], checked_at: null });
      }
    }
    return { queued, skipped };
  });

  get("/rmm/it-folder", () => ({
    path: itFolder.path, default: DEFAULT_FOLDER,
    clients: [...itFolder.clients].map(([id, path]) => ({ client_id: id, client_name: clientName(id) ?? `Client ${id}`, path })).sort((a, b) => a.client_name.localeCompare(b.client_name)),
  }));
  on("PUT", "/rmm/it-folder", (c) => {
    const raw = String((c.body as { path?: string } | null)?.path ?? "").trim();
    itFolder.path = raw ? checkFolder(raw, "The IT folder") : DEFAULT_FOLDER;
    return { path: itFolder.path, default: DEFAULT_FOLDER };
  });
  on("PUT", "/rmm/clients/:id/it-folder", (c) => {
    const id = Number(c.params.id);
    const raw = String((c.body as { path?: string | null } | null)?.path ?? "").trim();
    if (raw) itFolder.clients.set(id, checkFolder(raw, "The IT folder"));
    else itFolder.clients.delete(id);
    return { client_id: id, path: raw ? itFolder.clients.get(id) : null };
  });

  get("/rmm/devices/:id/library", (c) => {
    const d = devices.find((x) => String(x.id) === c.params.id);
    if (!d) throw new DemoError(404, "device not found", "not_found");
    const configured = folderFor(d.client_id);
    if (tooOld(d)) return { supported: false, folder: null, files: [], foreign: [], reported_at: null, configured_folder: configured };
    const own = placed.filter((p) => p.device_id === d.id);
    return {
      supported: true,
      configured_folder: configured,
      reported_at: minutesAgo(5 + (d.id % 20)),
      folder: {
        configured, path: expand(configured), state: "ok", detail: "",
        // An administrator once gave a cache folder its own permissions; the agent reports it and leaves it alone.
        writable_by_others: d.hostname === "SRA-WS-103" ? ["Tools\\scanner-cache"] : [],
      },
      files: own.map((p) => {
        const f = files.find((x) => x.id === p.file_id)!;
        const v = versions.find((x) => x.id === p.version_id);
        return {
          file_id: f.id, name: f.name, file_name: f.file_name, version_id: p.version_id, version: v?.version ?? null, current: p.version_id === f.current,
          path: p.state === "failed" || !p.checked_at ? null : devicePath(f, d), state: p.state, error: p.error, sources: p.sources, checked_at: p.checked_at, last_used_at: p.last_used_at,
        };
      }),
      foreign: d.hostname === "HVD-WS-102" ? ["Library\\notes.txt"] : [],
    };
  });
}
