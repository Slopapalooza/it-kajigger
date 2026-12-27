// The Files panel in the demo (agent protocol 11.4): the pretend disk the terminal also uses (ghost-shell.ts), with the
// agent's rules. Links are listed with their target and never followed, credential stores are listed but never read,
// network paths are refused, and every change checks what the technician saw. Downloads stream a file's bytes;
// uploads (and the text editor's saves) are staged, hashed, and moved into place as recorded changes. Whole folders
// are counted, copied, moved, and deleted with progress the panel can follow and cancel, like on a device.

import type { DemoDevice } from "./base";
import { hostFor, sidOf, type Outcome } from "./ghost-host";
import { settleFree } from "./ghost-disk";
import { diskOf, type Disk, type Entry } from "./ghost-shell";
import { DemoError } from "../server";

const MAX_BYTES = 256 * 1024 * 1024;
const PAGE_MAX = 1000;
export const FILES_CHANGES = ["files.create_folder", "files.rename", "files.delete", "files.upload", "files.copy", "files.move", "files.empty", "files.remove_profile"];
export const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

export const ok = (result: unknown): Outcome => ({ status: "ok", error: null, result });
export const failed = (error: string): Outcome => ({ status: "failed", error, result: null });
export const refused = (error: string): Outcome => ({ status: "refused", error, result: null });

/** Times as the agent sends them: UTC with all seven decimal places Windows keeps. */
export const exact = (ms: number) => new Date(ms).toISOString().replace(/\.(\d{3})Z$/, ".$10000Z");

// ---------------------------------------------------------------- paths

const NETWORK = "network and device paths are not opened: the Files panel works on the device's local drives";

export type Path = { drive: string; parts: string[] };
export const show = (p: Path) => `${p.drive}:\\${p.parts.join("\\")}`;
export const keyOf = (p: Path) => show(p).toLowerCase();
export const parentOf = (p: Path): Path | null => (p.parts.length ? { drive: p.drive, parts: p.parts.slice(0, -1) } : null);

/** Parses a path the way the agent does, or says why it is refused. */
export function parse(text: unknown): Path | string {
  const s = String(text ?? "").replace(/\//g, "\\");
  if (s.startsWith("\\\\") || s.startsWith("\\??\\")) return NETWORK;
  const m = /^([A-Za-z]):(\\(.*))?$/.exec(s);
  if (!m) return "a path starts with a drive letter, such as C:\\";
  const parts = (m[3] ?? "").split("\\").filter(Boolean);
  for (const part of parts) {
    if (part === "." || part === "..") return "paths may not contain . or .. parts";
    if (/[:*?"<>|]/.test(part) || /[. ]$/.test(part)) return `"${part}" is not a name Windows allows`;
  }
  return { drive: m[1]!.toUpperCase(), parts };
}

/** What the agent never reads or changes (agent path.rs `protected`). */
export function protectedWhy(p: Path): string | null {
  const parts = p.parts.map((x) => x.toLowerCase());
  const pair = (a: string, b: string[]) => parts.some((x, i) => x === a && b.includes(parts[i + 1] ?? ""));
  if (p.drive === "C" && parts[0] === "programdata" && parts[1] === "itkj") return "the agent's own data, with its device key";
  if (pair("system32", ["config"]) || pair("syswow64", ["config"])) return "registry hives and their backups";
  if (pair("windows", ["repair"])) return "registry backups";
  if (parts.includes("ntds") || parts.at(-1) === "ntds.dit") return "the Active Directory database";
  if (pair("microsoft", ["protect"])) return "data protection keys";
  if (pair("microsoft", ["credentials", "vault"])) return "saved credentials";
  if (pair("microsoft", ["crypto"])) return "private keys";
  const name = parts.at(-1);
  if (name && (name.startsWith("ntuser.dat") || name.startsWith("usrclass.dat") || name === "ntuser.man")) return "a user's registry hive";
  if (name && parts.length === 1 && ["hiberfil.sys", "pagefile.sys", "swapfile.sys"].includes(name)) return "memory written to disk";
  return null;
}

const WINDOWS: Path = { drive: "C", parts: ["Windows"] };
const AGENT_PROGRAM: Path = { drive: "C", parts: ["Program Files", "ITKJ", "Endpoint Agent"] };
export const isWithin = (p: Path, f: Path) => p.drive === f.drive && p.parts.length >= f.parts.length && f.parts.every((x, i) => x.toLowerCase() === p.parts[i]!.toLowerCase());
const samePath = (a: Path, b: Path) => a.parts.length === b.parts.length && isWithin(a, b);
export const child = (p: Path, name: string): Path => ({ drive: p.drive, parts: [...p.parts, name] });

/** Folders never deleted, moved, or renamed (agent path.rs `kept`). */
export function keptWhy(p: Path): string | null {
  if (!p.parts.length) return "a drive's root folder";
  if (samePath(p, WINDOWS)) return "the Windows folder";
  if (samePath(p, child(WINDOWS, "Temp"))) return "Windows' temporary folder";
  if (samePath(p, AGENT_PROGRAM)) return "the agent's own program folder";
  const parts = p.parts.map((x) => x.toLowerCase());
  if (parts.length === 1) {
    const why: Record<string, string> = {
      "program files": "where programs are installed", "program files (x86)": "where programs are installed", programdata: "programs' shared data",
      users: "the folder of the user profiles", "system volume information": "Windows' restore points and volume data", "$recycle.bin": "the recycle bin",
      recovery: "what Windows starts and recovers from", boot: "what Windows starts and recovers from", efi: "what Windows starts and recovers from", windows: "a Windows folder",
    };
    if (why[parts[0]!]) return why[parts[0]!]!;
  }
  if (parts.length === 2 && parts[0] === "users") return "a user profile folder";
  return null;
}

/** Trees where whole folders are never deleted or moved (agent path.rs `system_tree`). */
export function systemWhy(p: Path): string | null {
  if (isWithin(p, WINDOWS)) {
    const temp = child(WINDOWS, "Temp");
    return isWithin(p, temp) && p.parts.length > temp.parts.length ? null : "inside the Windows folder";
  }
  return isWithin(p, AGENT_PROGRAM) ? "inside the agent's own program folder" : null;
}

// ---------------------------------------------------------------- the disk

export type Ctx = { d: DemoDevice; disk: Disk };
export const ctxOf = (d: DemoDevice): Ctx => ({ d, disk: diskOf(hostFor(d)) });
export const volumes = (d: DemoDevice) => d.metrics?.volumes ?? [];
const kindOf = (e: Entry) => (e.link ? "link" : e.dir ? "folder" : "file") as "link" | "folder" | "file";
const facts = (e: Entry) => ({ kind: kindOf(e), size: kindOf(e) === "file" ? e.size ?? 0 : 0, modified: exact(e.at ?? 0) });

/** The folder a path names, walking from the drive's root without passing through a link. */
export function folder(c: Ctx, p: Path): { path: string; entries: Entry[] } | Outcome {
  if (!volumes(c.d).some((v) => v.name.toUpperCase() === `${p.drive}:`)) return failed(`${p.drive}:\\ is not a drive on this device`);
  let at: Path = { drive: p.drive, parts: [] };
  for (const part of p.parts) {
    const dir = c.disk.get(keyOf(at));
    const e = dir?.entries.find((x) => x.name.toLowerCase() === part.toLowerCase());
    const here = { drive: p.drive, parts: [...at.parts, e?.name ?? part] };
    if (!e) return failed(`${show(here)}: not found`);
    if (e.link) return refused(`${show(here)} is a link, and links are not followed; open its target, ${e.link.target}, instead`);
    if (!e.dir) return failed(`${show(here)}: not a folder`);
    if (e.denied) return failed(`${show(here)}: access is denied`);
    at = here;
  }
  const key = keyOf(at);
  if (!c.disk.has(key)) c.disk.set(key, { path: show(at), entries: [] });
  return c.disk.get(key)!;
}
export const isOutcome = (x: unknown): x is Outcome => !!x && typeof x === "object" && "status" in x;

/** The item a path names, in its folder. */
function item(c: Ctx, p: Path): { dir: { path: string; entries: Entry[] }; e: Entry | null; path: Path } | Outcome {
  const parent = parentOf(p);
  if (!parent) return failed("a drive itself cannot be changed or read as a file");
  const dir = folder(c, parent);
  if (isOutcome(dir)) return dir;
  const e = dir.entries.find((x) => x.name.toLowerCase() === p.parts.at(-1)!.toLowerCase()) ?? null;
  return { dir, e, path: e ? { drive: p.drive, parts: [...parent.parts, e.name] } : p };
}

function linkJson(e: Entry) {
  if (!e.link) return null;
  return { type: e.link.type, target: e.link.target, follow: e.link.target, why_not: null };
}

export function entryJson(p: Path, e: Entry) {
  const at = e.at ?? 0;
  return {
    name: e.name, path: show(p), kind: kindOf(e), folder: !!e.dir, size: kindOf(e) === "file" ? e.size ?? 0 : null, modified: exact(at),
    created: exact(at - 86400_000 * (3 + (e.name.length % 40))), attributes: e.attrs ?? (e.dir ? [] : ["archive"]), cloud_only: !!e.cloud,
    protected: protectedWhy(p), link: linkJson(e),
  };
}

// ---------------------------------------------------------------- content

/** A file's bytes: its own (seeded text, an upload, a save), or a stand-in of the right size. */
/** What an earlier removal left: `sam.removed-1a2b3c4d`. */
const REMOVED = /.\.removed-[0-9a-f]{8}$/i;

/** Whose a folder in C:\Users is, if it is a user's profile (agent profile.rs `look`). Its registry file's time stands in for the last use. */
export function profileOf(c: Ctx, p: Path, e: Entry) {
  if (p.drive !== "C" || p.parts.length !== 2 || p.parts[0]!.toLowerCase() !== "users" || !e.dir || e.link || /^(public|default)$/i.test(e.name)) return null;
  const inside = c.disk.get(keyOf(p))?.entries ?? [];
  const hive = inside.find((x) => x.name === "NTUSER.DAT");
  if (REMOVED.test(e.name) || !hive) {
    const looks = REMOVED.test(e.name) || inside.some((x) => x.name === "AppData");
    return looks ? { sid: null, account: null, last_used: null, leftover: true, why: null } : null;
  }
  const h = hostFor(c.d);
  const local = e.name === "Administrator";
  const user = e.name.replace(new RegExp(`\\.${h.code}$`, "i"), "");
  return {
    sid: local ? `${sidOf(c.d.hostname, "").replace(/\d+$/, "")}500` : sidOf(h.code, user), account: `${local ? c.d.hostname : h.code}\\${user}`, last_used: exact(hive.at ?? 0), leftover: false,
    why: e.name.toLowerCase() === (h.user ?? "Administrator").toLowerCase() ? "the user is signed in, or something runs as them" : null,
  };
}

function contentOf(_c: Ctx, p: Path, e: Entry): Uint8Array {
  if (e.data) return e.data;
  const size = e.size ?? 0;
  const out = new Uint8Array(size);
  const line = new TextEncoder().encode(`This file stands in for ${show(p)} in the IT-Kajigger demo.\r\n`);
  out.set(line.subarray(0, Math.min(line.length, size)));
  for (let filled = Math.min(line.length, size); filled < size; filled *= 2) out.copyWithin(filled, 0, Math.min(filled, size - filled));
  return out;
}

const hashes = new Map<string, string>();
async function sha256(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hashOf(c: Ctx, p: Path, e: Entry) {
  const key = `${c.d.id}|${keyOf(p)}|${e.size}|${e.at}`;
  if (!hashes.has(key)) hashes.set(key, await sha256(contentOf(c, p, e)));
  return hashes.get(key)!;
}

/** Why a file's content is not read, if it is not. */
function unreadable(p: Path, e: Entry): Outcome | null {
  const why = protectedWhy(p);
  if (why) return refused(`${show(p)} is protected (${why}): it is listed, never read or changed`);
  if (e.link) return refused(`${show(p)} is a link, and links are not followed; open its target, ${e.link.target}, instead`);
  if (e.dir) return failed(`${show(p)}: a folder, not a file`);
  if (e.cloud) return refused(`${show(p)} is only in the cloud: reading it would download it to the device`);
  return null;
}

// ---------------------------------------------------------------- reads

function drives(c: Ctx) {
  const vols = volumes(c.d).map((v) => ({
    name: `${v.name}\\`, path: `${v.name}\\`, kind: "fixed", ready: true, label: v.label, file_system: v.fs, size: v.total, free: v.free,
  }));
  // A mapped drive, as the agent words it (agent files/win.rs `classify_device`).
  const refusedDrives = c.d.role === "workstation" ? [{ name: "S:\\", why: "a network drive" }] : [];
  return { drives: vols, refused: refusedDrives };
}

function properties(c: Ctx, p: Path, e: Entry) {
  const base = entryJson(p, e);
  const user = c.d.last_user?.split("\\").pop();
  const owner = /^c:\\users\\/i.test(show(p)) && user && show(p).toLowerCase().includes(`\\${user.toLowerCase()}`) ? c.d.last_user
    : /^c:\\windows/i.test(show(p)) ? "NT SERVICE\\TrustedInstaller" : "BUILTIN\\Administrators";
  const v: Record<string, unknown> = {
    path: base.path, name: base.name, kind: base.kind, size: base.size, created: base.created, modified: base.modified, accessed: exact(Date.now() - 3600_000),
    attributes: base.attributes, cloud_only: base.cloud_only, links: 1, owner, protected: base.protected, link: base.link, version: null, signature: null, content: null,
  };
  if (e.link || e.dir) return v;
  const blocked = unreadable(p, e);
  if (blocked) {
    v.content = base.protected ? `${base.protected}: listed, never read` : blocked.error;
    return v;
  }
  const ext = e.name.split(".").pop()!.toLowerCase();
  if (!["exe", "dll", "sys", "msi", "ps1", "cat"].includes(ext)) return v;
  const lower = e.name.toLowerCase();
  if (lower.startsWith("itkj")) {
    v.version = {
      file_version: c.d.agent_version, product_version: c.d.agent_version, company: "IT-Kajigger", product: "IT-Kajigger",
      description: lower.includes("tray") ? "ITKJ tray helper" : lower.includes("remote") ? "ITKJ Remote" : "ITKJ Endpoint Agent", original_name: e.name,
      copyright: "AGPL-3.0",
    };
    v.signature = { state: "valid", source: "embedded", subject: "IT-Kajigger", issuer: "IT-Kajigger Code Signing CA", thumbprint: "4f1c0a9d7e2b8355c61a0f94e2d7b3a8c5e60d12", timestamp: exact((e.at ?? 0) - 3600_000), revocation: "not_checked" };
  } else if (/^c:\\windows/i.test(show(p))) {
    v.version = { file_version: "10.0.26100.1", product_version: "10.0.26100.1", company: "Microsoft Corporation", product: "Microsoft Windows Operating System", description: e.name.replace(/\.[^.]+$/, ""), original_name: e.name };
    v.signature = { state: "valid", source: e.name.length % 2 ? "catalog" : "embedded", subject: "Microsoft Windows", issuer: "Microsoft Windows Production PCA 2011", thumbprint: "71f53a26bb1625e466727183409a30d03d7923df", timestamp: exact(e.at ?? 0), revocation: "not_checked" };
  } else {
    v.signature = { state: "unsigned" };
  }
  return v;
}

/** files.* reads, answered from the pretend disk. */
export async function filesRead(d: DemoDevice, op: string, params: Record<string, any>, wsId = 0): Promise<Outcome> {
  const c = ctxOf(d);
  if (op === "files.drives") return ok(drives(c));
  if (op === "files.jobs") return ok({ jobs: jobsOf(wsId) });
  if (op === "files.cancel") {
    const job = jobs.get(String(params.op_id));
    if (job && job.ws === wsId) job.cancel = true;
    return ok({ op_id: params.op_id, canceled: !!job && job.ws === wsId });
  }
  const p = parse(params.path);
  if (typeof p === "string") return refused(p);
  if (op === "files.list") {
    const dir = folder(c, p);
    if (isOutcome(dir)) return dir;
    const q = String(params.q ?? "").toLowerCase();
    const sort = String(params.sort ?? "name");
    const sign = params.desc ? -1 : 1;
    const ext = (e: Entry) => (e.dir ? "" : e.name.includes(".") ? e.name.split(".").pop()!.toLowerCase() : "");
    const items = dir.entries
      .filter((e) => !q || e.name.toLowerCase().includes(q))
      .sort((a, b) => {
        if (!!a.dir !== !!b.dir) return a.dir ? -1 : 1;
        const by = sort === "size" ? (a.size ?? 0) - (b.size ?? 0) : sort === "modified" ? (a.at ?? 0) - (b.at ?? 0)
          : sort === "type" ? ext(a).localeCompare(ext(b)) || a.name.localeCompare(b.name) : a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
        return sign * by;
      });
    const offset = Math.max(0, Number(params.offset ?? 0));
    const limit = Math.min(PAGE_MAX, Math.max(1, Number(params.limit ?? 200)));
    const parent = parentOf(p);
    return ok({
      path: show(p), parent: parent ? show(parent) : null, protected: protectedWhy(p),
      items: items.slice(offset, offset + limit).map((e) => {
        const at = child(p, e.name);
        const profile = profileOf(c, at, e);
        return { ...entryJson(at, e), ...(profile ? { profile } : {}) };
      }), total: items.length, offset, truncated: false,
    });
  }
  if (op === "files.summary") {
    const dir = folder(c, p);
    if (isOutcome(dir)) return dir;
    const n = countTree(c, p);
    await wait(250 + Math.min(2500, (n.tally.files + n.tally.folders) * 2));
    const e = item(c, p);
    return ok({
      path: show(p), kind: "folder", modified: !isOutcome(e) && e.e ? exact(e.e.at ?? 0) : null, ...n.tally, cloud_only: n.cloud,
      protected: n.protectedItems, protected_count: n.protectedCount, kept_inside: n.keptItems, kept_inside_count: n.keptCount,
      kept: keptWhy(p), system: systemWhy(p), truncated: null,
    });
  }
  const found = item(c, p);
  if (isOutcome(found)) {
    // A drive's own properties.
    if (op === "files.properties" && !p.parts.length) return ok({ path: show(p), name: show(p), kind: "folder", size: null, attributes: [], links: 1, owner: "NT SERVICE\\TrustedInstaller", protected: null, link: null, version: null, signature: null, content: null, cloud_only: false });
    return found;
  }
  if (!found.e) return failed(`${show(p)}: not found`);
  if (op === "files.properties") return ok(properties(c, found.path, found.e));
  if (op === "files.hash") {
    const blocked = unreadable(found.path, found.e);
    if (blocked) return blocked;
    await new Promise((r) => setTimeout(r, 400 + Math.min(2500, (found.e!.size ?? 0) / 20_000)));
    return ok({ path: show(found.path), sha256: await hashOf(c, found.path, found.e), size: found.e.size ?? 0, modified: exact(found.e.at ?? 0) });
  }
  return failed(`The agent does not know the operation ${op}.`);
}

/** What the server itself checks (ghost_files.go `checkLocalPath`); the rest is the agent's to refuse. */
export function serverPathCheck(path: unknown) {
  const s = String(path ?? "").replace(/\//g, "\\");
  if (!s.trim()) throw new DemoError(400, "a path is needed");
  if (s.startsWith("\\\\") || s.startsWith("\\??\\")) throw new DemoError(400, NETWORK, "PathRefused");
  if (!/^[A-Za-z]:\\/.test(s)) throw new DemoError(400, "a path starts with a drive letter, such as C:\\");
}

/** What the server refuses before a files.* call reaches the device. */
export function filesRefusal(op: string, params: Record<string, any>) {
  if (op === "files.download" || op === "files.upload") throw new DemoError(400, "downloads and uploads go through the file transfer routes");
  if (op === "files.drives" || op === "files.jobs") return;
  if (op === "files.cancel") {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(String(params.op_id ?? ""))) throw new DemoError(400, "say which change to cancel (op_id)");
    return;
  }
  const validName = (n: unknown) => !!String(n ?? "").trim() && !/[\\/:]/.test(String(n));
  if (op === "files.copy" || op === "files.move") {
    if (params.to == null) throw new DemoError(400, "say which folder it goes to (to)");
    serverPathCheck(params.to);
    if (!validName(params.name)) throw new DemoError(400, "a name is needed, without \\, /, or :");
  }
  serverPathCheck(params.path);
  if (op === "files.remove_profile" && params.sid != null && !/^S-1(-\d{1,15}){1,16}$/.test(String(params.sid))) throw new DemoError(400, "sid is the user's SID as the folder's profile shows it, or null");
  if (op === "files.create_folder" && /^[A-Za-z]:[\\/]*$/.test(String(params.path))) throw new DemoError(400, "the path must name the new folder");
  if (op === "files.rename" && !validName(params.new_name)) throw new DemoError(400, "a new name is needed, without \\, /, or :");
}

// ---------------------------------------------------------------- changes

/** The agent's check of `expect`: the stale answer names what is there now. */
function staleness(expect: Record<string, any> | null, e: Entry | null, sha?: string): Outcome | null {
  if (!expect) return null;
  if (!e) {
    const moved = expect.exists === true || !!expect.kind || expect.size != null || !!expect.modified;
    return moved ? { status: "stale", error: null, result: { actual: { exists: false } } } : null;
  }
  const a = facts(e);
  const moved = expect.exists === false || (expect.kind && expect.kind !== a.kind) || (expect.size != null && expect.size !== a.size) ||
    (expect.modified && expect.modified !== a.modified) || (expect.sha256 && sha && expect.sha256 !== sha);
  return moved ? { status: "stale", error: null, result: { actual: { exists: true, ...a, ...(sha ? { sha256: sha } : {}) } } } : null;
}

/** Renames the folders under one that was renamed. */
function moveTree(disk: Disk, from: string, to: string) {
  const lower = from.toLowerCase();
  for (const [key, v] of [...disk]) {
    if (key === lower || key.startsWith(`${lower}\\`)) {
      disk.delete(key);
      const path = to + v.path.slice(from.length);
      disk.set(path.toLowerCase(), { path, entries: v.entries });
    }
  }
}

export const IN_USE = "in use: another program has it open and does not share it";
type Staged = { ws: number; path: string; bytes: Uint8Array; sha256: string; at: number };
const staged = new Map<string, Staged>();

// ---------------------------------------------------------------- whole folders, jobs

export type Tally = { files: number; folders: number; links: number; bytes: number };
export type Named = { path: string; why: string }[];
type Count = { tally: Tally; cloud: number; protectedItems: Named; protectedCount: number; keptItems: Named; keptCount: number };

/** What a folder holds, without entering links (agent tree.rs `count`). */
function countTree(c: Ctx, p: Path): Count {
  const out: Count = { tally: { files: 0, folders: 0, links: 0, bytes: 0 }, cloud: 0, protectedItems: [], protectedCount: 0, keptItems: [], keptCount: 0 };
  const walk = (at: Path) => {
    for (const e of c.disk.get(keyOf(at))?.entries ?? []) {
      const q = child(at, e.name);
      const pw = protectedWhy(q);
      if (pw) { out.protectedCount++; if (out.protectedItems.length < 50) out.protectedItems.push({ path: show(q), why: pw }); }
      if (e.link) { out.tally.links++; continue; }
      if (e.dir) {
        const kw = keptWhy(q);
        if (kw) { out.keptCount++; if (out.keptItems.length < 50) out.keptItems.push({ path: show(q), why: kw }); }
        out.tally.folders++;
        walk(q);
        continue;
      }
      out.tally.files++;
      out.tally.bytes += e.size ?? 0;
      if (e.cloud) out.cloud++;
    }
  };
  walk(p);
  return out;
}
const items = (t: Tally) => t.files + t.folders + t.links;
const first = (list: Named, count: number) => list[0] ? `${list[0].path} (${list[0].why})${count > 1 ? ` and ${count - 1} more` : ""}` : "";

export type Job = {
  ws: number; op_id: string; operation: string; path: string; phase: string; current: string; total_items: number; done_items: number;
  total_bytes: number; done_bytes: number; started: number; cancel: boolean;
};
export const jobs = new Map<string, Job>();
function jobsOf(ws: number) {
  return [...jobs.values()].filter((j) => j.ws === ws).map(({ ws: _ws, started, cancel, ...rest }) => ({ ...rest, seconds: Math.floor((Date.now() - started) / 1000), canceling: cancel }));
}
/** Moves a job's counters along for `ms`; whether it was canceled meanwhile. */
async function progress(job: Job | null, phase: string, total: Tally, ms: number, from = 0) {
  if (!job) return false;
  Object.assign(job, { phase, total_items: items(total) + 1, total_bytes: total.bytes, done_items: 0, done_bytes: 0 });
  const steps = Math.max(1, Math.round(ms / 200));
  for (let i = 1 + from; i <= steps; i++) {
    await wait(200);
    if (job.cancel) return true;
    job.done_items = Math.floor((items(total) * i) / steps);
    job.done_bytes = Math.floor((total.bytes * i) / steps);
  }
  return false;
}
/** How long the pretend device takes: about 400 MB a second for content, a little per item. */
const copyTime = (t: Tally) => Math.min(9000, Math.max(400, t.bytes / 400_000 + items(t) * 3));
const deleteTime = (t: Tally) => Math.min(6000, Math.max(300, items(t) * 4));

/** Copies the folder `from` into the (new) folder key `to`; links and cloud-only files are left out. */
function cloneTree(c: Ctx, from: Path, to: Path, out: { tally: Tally; skipped: Named; skippedCount: number }) {
  const entries: Entry[] = [];
  for (const e of c.disk.get(keyOf(from))?.entries ?? []) {
    const q = child(from, e.name);
    const skip = (why: string) => { out.skippedCount++; if (out.skipped.length < 50) out.skipped.push({ path: show(q), why }); };
    if (e.link) { skip("a link: links are not copied"); continue; }
    if (e.dir) {
      cloneTree(c, q, child(to, e.name), out);
      entries.push({ name: e.name, dir: true, at: e.at, attrs: e.attrs });
      out.tally.folders++;
      continue;
    }
    if (e.cloud) { skip("only in the cloud: copying it would download it"); continue; }
    entries.push({ ...e, attrs: e.attrs?.filter((a) => a !== "cloud_only" && a !== "pinned") });
    out.tally.files++;
    out.tally.bytes += e.size ?? 0;
  }
  c.disk.set(keyOf(to), { path: show(to), entries });
}

/** Removes a folder key and every key below it. */
function dropTree(disk: Disk, p: Path) {
  const lower = keyOf(p);
  for (const key of [...disk.keys()]) if (key === lower || key.startsWith(`${lower}\\`)) disk.delete(key);
}

function freeOn(c: Ctx, drive: string) {
  return c.d.metrics?.volumes?.find((v) => v.name.toUpperCase() === `${drive}:`)?.free ?? Infinity;
}
const sizeText = (n: number) => {
  const units = ["bytes", "KB", "MB", "GB", "TB"];
  let v = n;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) { v /= 1024; u++; }
  return u === 0 ? `${n} bytes` : `${v.toFixed(1)} ${units[u]}`;
};

export type Run = { wsId: number; opId: string };

/** files.* changes on the pretend disk. The space they free or take shows in the drive's free space. */
export async function filesChange(d: DemoDevice, op: string, params: Record<string, any>, expect: Record<string, any> | null, run?: Run): Promise<Outcome> {
  const res = await changeFiles(d, op, params, expect, run);
  settleFree(d, ctxOf(d).disk);
  return res;
}

/** The change itself, after the check that the disk is still as the technician saw it. */
async function changeFiles(d: DemoDevice, op: string, params: Record<string, any>, expect: Record<string, any> | null, run?: Run): Promise<Outcome> {
  const c = ctxOf(d);
  const p = parse(params.path);
  if (typeof p === "string") return refused(p);
  const why = protectedWhy(p);
  if (why) return refused(`${show(p)} is protected (${why}): it is listed, never read or changed`);
  const found = item(c, p);
  if (isOutcome(found)) return found;
  const { dir, e } = found;
  if (op === "files.upload") {
    const s = staged.get(String(params.transfer_id ?? ""));
    staged.delete(String(params.transfer_id ?? ""));
    if (!s || Date.now() - s.at > 10 * 60_000) return failed("the upload is not staged on the device (it expired, or the agent restarted); upload it again");
    if (s.bytes.length !== Number(params.size) || s.sha256 !== params.sha256) return failed("the staged upload is not the one this change names");
    if (e && (e.link || e.dir)) return e.link ? refused(`${show(found.path)} is a link, and links are not followed`) : { status: "stale", error: null, result: { actual: { exists: true, ...facts(e) } } };
    const sha = expect?.sha256 && e ? await hashOf(c, found.path, e) : undefined;
    const stale = staleness(expect, e, sha);
    if (stale) return stale;
    const name = e?.name ?? p.parts.at(-1)!;
    const next: Entry = { name, size: s.bytes.length, at: Date.now(), data: s.bytes, attrs: ["archive"] };
    if (e) dir.entries.splice(dir.entries.indexOf(e), 1, next);
    else dir.entries.push(next);
    return ok({ path: show({ drive: p.drive, parts: [...p.parts.slice(0, -1), name] }), size: s.bytes.length, sha256: s.sha256, replaced: !!e, kept_old: null });
  }
  if (op === "files.create_folder") {
    if (e) return failed(`${show(p)}: an item with that name already exists`);
    const name = p.parts.at(-1)!;
    if (/[. ]$/.test(name)) return failed("a name may not end with a dot or a space");
    dir.entries.push({ name, dir: true, at: Date.now() });
    c.disk.set(keyOf(p), { path: show(p), entries: [] });
    return ok({ path: show(p), kind: "folder" });
  }
  if (!e) return staleness(expect, null) ?? failed(`${show(p)}: not found`);
  const kept = keptWhy(found.path);
  const notKept = () => refused(`${show(found.path)} is ${kept}: it is never deleted, moved, or renamed`);
  const job: Job | null = run && (op === "files.copy" || op === "files.move" || op === "files.remove_profile" || (op === "files.delete" && params.recursive))
    ? { ws: run.wsId, op_id: run.opId, operation: op, path: show(found.path), phase: "counting", current: show(found.path), total_items: 0, done_items: 0, total_bytes: 0, done_bytes: 0, started: Date.now(), cancel: false }
    : null;
  if (job) jobs.set(job.op_id, job);
  try {
    if (op === "files.delete" && params.recursive) {
      if (kept) return notKept();
      const sys = systemWhy(found.path);
      if (sys) return refused(`${show(found.path)} is ${sys}: whole folders there are not deleted; delete single files instead`);
      if (!e.dir || e.link) return { status: "stale", error: null, result: { actual: { exists: true, ...facts(e) } } };
      if ([expect?.files, expect?.folders, expect?.links, expect?.bytes].some((v) => v == null)) return failed("deleting a folder with what it holds needs the counts that were confirmed; nothing was changed");
      const n = countTree(c, found.path);
      if (n.protectedCount) return refused(`${show(found.path)} holds protected items, which are never deleted: ${first(n.protectedItems, n.protectedCount)}; nothing was deleted`);
      if (n.keptCount) return refused(`${show(found.path)} holds folders that are kept where they are: ${first(n.keptItems, n.keptCount)}; nothing was deleted`);
      const t = n.tally;
      if (t.files !== expect!.files || t.folders !== expect!.folders || t.links !== expect!.links || t.bytes !== expect!.bytes) {
        return { status: "stale", error: null, result: { actual: { exists: true, kind: "folder", modified: exact(e.at ?? 0), ...t } } };
      }
      if (await progress(job, "deleting", t, deleteTime(t))) {
        return { status: "failed", error: "canceled: part of the folder had been deleted; the rest is still there", result: { path: show(found.path), complete: false, canceled: true } };
      }
      dir.entries.splice(dir.entries.indexOf(e), 1);
      dropTree(c.disk, found.path);
      return ok({ path: show(found.path), kind: "folder", deleted: { ...t, folders: t.folders + 1 }, failed: [], failed_count: 0, left: [], left_count: 0, complete: true, canceled: false });
    }
    if (op === "files.remove_profile") {
      const prof = profileOf(c, found.path, e);
      if (!prof) return refused(`${show(found.path)} is not a user's profile`);
      if (prof.why) return refused(`${show(found.path)} is not removed: ${prof.why}`);
      if (prof.sid !== (params.sid ?? null) || prof.last_used !== (params.last_used ?? null)) {
        return { status: "stale", error: null, result: { actual: { exists: true, kind: "folder", profile: prof } } };
      }
      const t = countTree(c, found.path).tally;
      if (job) job.phase = "removing the profile";
      await wait(900);
      const result = {
        path: show(found.path), sid: prof.sid, account: prof.account, deleted: { ...t, folders: t.folders + 1 }, failed: [], failed_count: 0, left: [], left_count: 0,
        left_behind: null as string | null, canceled: false,
      };
      if (await progress(job, "deleting", t, Math.max(1600, deleteTime(t)))) {
        const name = REMOVED.test(e.name) ? e.name : `${e.name}.removed-${Math.random().toString(16).slice(2, 10).padEnd(8, "0")}`;
        const rest = child(parentOf(found.path)!, name);
        moveTree(c.disk, show(found.path), show(rest));
        e.name = name;
        return {
          status: "failed", error: `the profile is removed from Windows, but deleting its files was canceled; what is left is in ${show(rest)}`,
          result: { ...result, deleted: { files: 0, folders: 0, links: 0, bytes: 0 }, left_behind: show(rest), canceled: true },
        };
      }
      dir.entries.splice(dir.entries.indexOf(e), 1);
      dropTree(c.disk, found.path);
      return ok(result);
    }
    const stale = staleness(expect, e);
    if (stale) return stale;
    if (op === "files.rename") {
      if (kept) return notKept();
      const name = String(params.new_name ?? "").trim();
      if (dir.entries.some((x) => x !== e && x.name.toLowerCase() === name.toLowerCase())) return failed(`an item named ${name} already exists in that folder; nothing was changed`);
      const to: Path = { drive: p.drive, parts: [...p.parts.slice(0, -1), name] };
      if (protectedWhy(to)) return refused(`${show(to)} is protected (${protectedWhy(to)}): it is listed, never read or changed`);
      if (e.dir && !e.link) moveTree(c.disk, show(found.path), show(to));
      e.name = name;
      return ok({ path: show(to), old_path: show(found.path), kind: kindOf(e) });
    }
    if (op === "files.delete") {
      if (kept) return notKept();
      if (e.busy) return failed(`${show(found.path)}: ${IN_USE}`);
      if (e.dir && !e.link && (c.disk.get(keyOf(found.path))?.entries.length ?? 0) > 0) return failed(`${show(found.path)} is not empty; only empty folders are deleted, so nothing was changed`);
      dir.entries.splice(dir.entries.indexOf(e), 1);
      if (e.dir && !e.link) c.disk.delete(keyOf(found.path));
      return ok({ path: show(found.path), kind: kindOf(e) });
    }
    if (op === "files.copy" || op === "files.move") {
      const move = op === "files.move";
      const verb = move ? "moved" : "copied";
      const to = parse(params.to);
      if (typeof to === "string") return refused(to);
      const name = String(params.name ?? "").trim();
      if (!name || /[\\/:*?"<>|]/.test(name) || /[. ]$/.test(name)) return failed(`"${name}" is not a name Windows allows`);
      const dest = child(to, name);
      if (protectedWhy(to) || protectedWhy(dest)) return refused(`${show(dest)} is protected (${protectedWhy(dest) ?? protectedWhy(to)}): it is listed, never read or changed`);
      if (isWithin(to, found.path)) return refused(`${show(to)} is inside ${show(found.path)}: a folder is not copied or moved into itself`);
      if (move && kept) return notKept();
      if (move && e.dir && !e.link && systemWhy(found.path)) return refused(`${show(found.path)} is ${systemWhy(found.path)}: whole folders there are not moved`);
      if (!move && e.link) return refused(`${show(found.path)} is a link, and links are not copied; copy its target, ${e.link.target}, instead`);
      if (!move && !e.dir && e.cloud) return refused(`${show(found.path)} is only in the cloud: reading it would download it with the user's account`);
      const target = folder(c, to);
      if (isOutcome(target)) return target;
      if (target.entries.some((x) => x.name.toLowerCase() === name.toLowerCase())) return failed(`an item named ${name} already exists in ${show(to)}; nothing was ${verb}`);
      // Within a drive, a move is a rename into the other folder.
      if (move && to.drive === p.drive) {
        if (job) await progress(job, "moving", { files: 1, folders: 0, links: 0, bytes: 0 }, 300);
        dir.entries.splice(dir.entries.indexOf(e), 1);
        if (e.dir && !e.link) moveTree(c.disk, show(found.path), show(dest));
        target.entries.push(Object.assign(e, { name }));
        return ok({ path: show(dest), from: show(found.path), kind: kindOf(e), across_drives: false, complete: true });
      }
      if (e.link) return refused(`${show(found.path)} is a link: a link is moved only within its drive`);
      // A copy (or a move to another drive): counted, checked for room, copied, then named.
      const n = e.dir ? countTree(c, found.path) : null;
      if (n?.protectedCount) return refused(`${show(found.path)} holds protected items, which are never copied: ${first(n.protectedItems, n.protectedCount)}; nothing was ${verb}`);
      const total: Tally = n ? n.tally : { files: 1, folders: 0, links: 0, bytes: e.size ?? 0 };
      const needed = total.bytes + total.bytes / 100 + 64 * 1024 ** 2;
      if (needed > freeOn(c, to.drive)) return refused(`${to.drive}: has ${sizeText(freeOn(c, to.drive))} free, and this needs about ${sizeText(needed)}; nothing was ${verb}`);
      if (await progress(job, "copying", total, copyTime(total))) return failed(`canceled; nothing was ${verb} (what had been copied was removed again)`);
      const out = { tally: { files: 0, folders: 0, links: 0, bytes: 0 }, skipped: [] as Named, skippedCount: 0 };
      if (e.dir) {
        cloneTree(c, found.path, dest, out);
        target.entries.push({ name, dir: true, at: e.at, attrs: e.attrs });
        out.tally.folders++;
      } else {
        target.entries.push({ ...e, name, attrs: e.attrs?.filter((a) => a !== "cloud_only" && a !== "pinned") });
        out.tally.files = 1;
        out.tally.bytes = e.size ?? 0;
      }
      const result: Record<string, unknown> = {
        path: show(dest), from: show(found.path), kind: kindOf(e), copied: out.tally, skipped: out.skipped, skipped_count: out.skippedCount, failed: [], failed_count: 0, complete: true,
      };
      if (!move) return ok(result);
      result.across_drives = true;
      if (out.skippedCount) {
        result.complete = false;
        return { status: "failed", error: `copied to ${show(dest)}, but ${out.skippedCount} items were not copied (${first(out.skipped, out.skippedCount)}), so the original was left in place`, result };
      }
      if (await progress(job, "deleting the original", total, deleteTime(total))) {
        result.complete = false;
        return { status: "failed", error: `copied to ${show(dest)}, but part of the original was left in place: canceled while the original was deleted`, result };
      }
      dir.entries.splice(dir.entries.indexOf(e), 1);
      if (e.dir) dropTree(c.disk, found.path);
      return ok({ ...result, left_behind: [], left_count: 0 });
    }
    return failed(`The agent does not know the operation ${op}.`);
  } finally {
    if (job) jobs.delete(job.op_id);
  }
}

export function describeFiles(op: string, params: Record<string, any>, expect: Record<string, any> | null): string {
  const path = String(params.path ?? "");
  const name = path.split("\\").pop();
  const parent = path.slice(0, path.lastIndexOf("\\")) || path;
  switch (op) {
    case "files.create_folder": return `Create folder ${path}`;
    case "files.rename": return `Rename ${path} to ${params.new_name}`;
    case "files.delete":
      if (params.recursive) return `Delete folder ${path} and everything in it (${expect?.files ?? "?"} files, ${expect?.folders ?? "?"} folders, ${expect?.links ?? "?"} links, ${expect?.bytes ?? "?"} bytes)`;
      return expect?.kind === "folder" || expect?.kind === "link" ? `Delete ${expect.kind} ${path}` : `Delete ${path}`;
    case "files.copy":
    case "files.move":
      return `${op === "files.move" ? "Move" : "Copy"}${expect?.kind === "folder" ? " folder" : ""} ${path} to ${String(params.to ?? "").replace(/\\$/, "")}\\${params.name}`;
    case "files.remove_profile":
      return params.sid ? `Remove the user profile ${path} (${params.sid}) and everything in it` : `Remove the leftover profile folder ${path} and everything in it`;
    case "files.upload": return `Upload ${name} to ${/^[A-Za-z]:$/.test(parent) ? `${parent}\\` : parent} (${params.size} bytes, SHA-256 ${params.sha256})`;
    default: return op;
  }
}

// ---------------------------------------------------------------- transfers

const tid = () => `tr-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
type Pending = { ws: number; path: string; name: string; size: number; at: number; bytes?: Uint8Array; expect?: Record<string, any>; purpose?: string };
const downloads = new Map<string, Pending>();
const uploads = new Map<string, Pending>();

/** POST .../files/downloads: the "agent" opens the file and keeps it for a minute. */
export function startDownload(d: DemoDevice, wsId: number, path: unknown, purpose?: unknown) {
  if (purpose != null && purpose !== "view" && purpose !== "download") throw new DemoError(400, 'purpose is "download" or "view"');
  serverPathCheck(path);
  const p = parse(path);
  if (typeof p === "string") return refused(p);
  const c = ctxOf(d);
  const found = item(c, p);
  if (isOutcome(found)) return found;
  if (!found.e) return failed(`${show(p)}: not found`);
  const blocked = unreadable(found.path, found.e);
  if (blocked) return blocked;
  const size = found.e.size ?? 0;
  if (size > MAX_BYTES) return refused(`${show(found.path)} is ${Math.round(size / 1024 ** 2).toLocaleString()} MiB; downloads are limited to 256 MiB`);
  const id = tid();
  downloads.set(id, { ws: wsId, path: show(found.path), name: found.e.name, size, at: Date.now(), bytes: contentOf(c, found.path, found.e), purpose: String(purpose ?? "download") });
  return {
    status: "ok", transfer_id: id, path: show(found.path), name: found.e.name, size, modified: exact(found.e.at ?? 0), expires_in: 60,
    href: `/api/v1/rmm/ghost/${wsId}/files/downloads/${id}`,
  };
}

/** GET .../files/downloads/:tid: the file's bytes, once. */
export async function takeDownload(wsId: number, id: string) {
  const t = downloads.get(id);
  downloads.delete(id);
  if (!t || t.ws !== wsId || Date.now() - t.at > 60_000) throw new DemoError(410, "this transfer is no longer open; start it again", "TransferGone");
  const bytes = t.bytes!;
  const response = new Response(bytes as BodyInit, {
    status: 200,
    headers: { "Content-Type": "application/octet-stream", "Content-Length": String(bytes.length), "Content-Disposition": `attachment; filename="${t.name.replace(/"/g, "_")}"`, "Cache-Control": "no-store" },
  });
  const sum = await sha256(bytes);
  const what = t.purpose === "view" ? `Opened ${t.path} in the text editor` : `Downloaded ${t.path}`;
  return { response, text: `${what} (${bytes.length} bytes, SHA-256 ${sum})` };
}

/** POST .../files/uploads: the "agent" creates a staging file. */
export function startUpload(wsId: number, body: Record<string, any>) {
  serverPathCheck(body.path);
  const p = parse(body.path);
  if (typeof p === "string") return refused(p);
  if (!p.parts.length) throw new DemoError(400, "the path must name the file to write");
  const size = Number(body.size);
  if (!Number.isFinite(size) || size < 0) throw new DemoError(400, "the upload's size is needed");
  if (size > MAX_BYTES) throw new DemoError(413, "uploads are limited to 256 MiB", "TooLarge");
  if (!body.expect || typeof body.expect !== "object" || !Object.keys(body.expect).length) {
    throw new DemoError(400, 'say what the target is expected to be: {"exists": false} for a new file, or the file it replaces');
  }
  const purpose = body.purpose ?? "upload";
  if (purpose !== "upload" && purpose !== "edit" && purpose !== "create") throw new DemoError(400, 'purpose is "upload", "edit", or "create"');
  if (purpose === "create" && (body.expect.exists !== false || size !== 0)) {
    throw new DemoError(400, 'a new file is empty and replaces nothing: size 0 and expect {"exists": false}');
  }
  if (purpose === "edit" && !/^[0-9a-f]{64}$/i.test(String(body.expect.sha256 ?? ""))) {
    throw new DemoError(400, "saving an edit needs the SHA-256 of the content it replaces (expect.sha256)");
  }
  const id = tid();
  uploads.set(id, { ws: wsId, path: show(p), name: p.parts.at(-1)!, size, at: Date.now(), expect: body.expect, purpose });
  return { status: "ok", transfer_id: id, chunk_bytes: 192 * 1024, href: `/api/v1/rmm/ghost/${wsId}/files/uploads/${id}` };
}

/** PUT .../files/uploads/:tid: the body is staged and hashed; the caller then records the move as a change. */
export async function stageUpload(wsId: number, id: string, body: unknown) {
  const t = uploads.get(id);
  uploads.delete(id);
  if (!t || t.ws !== wsId || Date.now() - t.at > 60_000) throw new DemoError(410, "this transfer is no longer open; start it again", "TransferGone");
  const bytes = body instanceof Blob ? new Uint8Array(await body.arrayBuffer()) : new Uint8Array();
  if (bytes.length !== t.size) throw new DemoError(409, `the browser sent ${bytes.length} of ${t.size} bytes`, "TransferFailed");
  const sum = await sha256(bytes);
  staged.set(id, { ws: wsId, path: t.path, bytes, sha256: sum, at: Date.now() });
  const params = { transfer_id: id, path: t.path, size: t.size, sha256: sum };
  const summary = t.purpose === "edit"
    ? `Save edits to ${t.path} (${t.size} bytes, SHA-256 ${sum}; was ${t.expect?.sha256})`
    : t.purpose === "create" ? `Create empty file ${t.path}` : describeFiles("files.upload", params, t.expect ?? null);
  return { params, expect: t.expect ?? null, summary };
}
