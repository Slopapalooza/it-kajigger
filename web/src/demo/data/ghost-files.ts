// The Files panel in the demo (agent protocol 11.4): the pretend disk the terminal also uses (ghost-shell.ts), with the
// agent's rules. Links are listed with their target and never followed, credential stores are listed but never read,
// network paths are refused, and every change checks the size and time the technician saw. Downloads stream a file's
// bytes; uploads are staged, hashed, and moved into place as recorded changes, like on a device.

import type { DemoDevice } from "./base";
import { hostFor, type Outcome } from "./ghost-host";
import { diskOf, knownText, type Disk, type Entry } from "./ghost-shell";
import { DemoError } from "../server";

const MAX_BYTES = 256 * 1024 * 1024;
const PAGE_MAX = 1000;
export const FILES_CHANGES = ["files.rename", "files.delete", "files.upload"];

const ok = (result: unknown): Outcome => ({ status: "ok", error: null, result });
const failed = (error: string): Outcome => ({ status: "failed", error, result: null });
const refused = (error: string): Outcome => ({ status: "refused", error, result: null });

/** Times as the agent sends them: UTC with all seven decimal places Windows keeps. */
const exact = (ms: number) => new Date(ms).toISOString().replace(/\.(\d{3})Z$/, ".$10000Z");

// ---------------------------------------------------------------- paths

const NETWORK = "network and device paths are not opened: the Files panel works on the device's local drives";

type Path = { drive: string; parts: string[] };
const show = (p: Path) => `${p.drive}:\\${p.parts.join("\\")}`;
const keyOf = (p: Path) => show(p).toLowerCase();
const parentOf = (p: Path): Path | null => (p.parts.length ? { drive: p.drive, parts: p.parts.slice(0, -1) } : null);

/** Parses a path the way the agent does, or says why it is refused. */
function parse(text: unknown): Path | string {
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

// ---------------------------------------------------------------- the disk

type Ctx = { d: DemoDevice; disk: Disk };
const ctxOf = (d: DemoDevice): Ctx => ({ d, disk: diskOf(hostFor(d)) });
const volumes = (d: DemoDevice) => d.metrics?.volumes ?? [];
const kindOf = (e: Entry) => (e.link ? "link" : e.dir ? "folder" : "file") as "link" | "folder" | "file";
const facts = (e: Entry) => ({ kind: kindOf(e), size: kindOf(e) === "file" ? e.size ?? 0 : 0, modified: exact(e.at ?? 0) });

/** The folder a path names, walking from the drive's root without passing through a link. */
function folder(c: Ctx, p: Path): { path: string; entries: Entry[] } | Outcome {
  if (!volumes(c.d).some((v) => v.name.toUpperCase() === `${p.drive}:`)) return failed(`${p.drive}:\\ is not a drive on this device`);
  let at: Path = { drive: p.drive, parts: [] };
  for (const part of p.parts) {
    const dir = c.disk.get(keyOf(at));
    const e = dir?.entries.find((x) => x.name.toLowerCase() === part.toLowerCase());
    const here = { drive: p.drive, parts: [...at.parts, e?.name ?? part] };
    if (!e) return failed(`${show(here)}: not found`);
    if (e.link) return refused(`${show(here)} is a link, and links are not followed; open its target, ${e.link.target}, instead`);
    if (!e.dir) return failed(`${show(here)}: not a folder`);
    at = here;
  }
  const key = keyOf(at);
  if (!c.disk.has(key)) c.disk.set(key, { path: show(at), entries: [] });
  return c.disk.get(key)!;
}
const isOutcome = (x: unknown): x is Outcome => !!x && typeof x === "object" && "status" in x;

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

function entryJson(p: Path, e: Entry) {
  const at = e.at ?? 0;
  return {
    name: e.name, path: show(p), kind: kindOf(e), folder: !!e.dir, size: kindOf(e) === "file" ? e.size ?? 0 : null, modified: exact(at),
    created: exact(at - 86400_000 * (3 + (e.name.length % 40))), attributes: e.attrs ?? (e.dir ? [] : ["archive"]), cloud_only: !!e.cloud,
    protected: protectedWhy(p), link: linkJson(e),
  };
}

// ---------------------------------------------------------------- content

/** A file's bytes: an upload's own, the few files the terminal can show, or a stand-in of the right size. */
function contentOf(c: Ctx, p: Path, e: Entry): Uint8Array {
  if (e.data) return e.data;
  const size = e.size ?? 0;
  const out = new Uint8Array(size);
  // A file the terminal can show has that text, padded with blank lines to the size the listing gives.
  const text = knownText(hostFor(c.d), show(p));
  if (text != null) {
    out.fill(0x0a);
    out.set(new TextEncoder().encode(text).subarray(0, size));
    return out;
  }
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
export async function filesRead(d: DemoDevice, op: string, params: Record<string, any>): Promise<Outcome> {
  const c = ctxOf(d);
  if (op === "files.drives") return ok(drives(c));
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
      items: items.slice(offset, offset + limit).map((e) => entryJson({ drive: p.drive, parts: [...p.parts, e.name] }, e)), total: items.length, offset, truncated: false,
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
function serverPathCheck(path: unknown) {
  const s = String(path ?? "").replace(/\//g, "\\");
  if (!s.trim()) throw new DemoError(400, "a path is needed");
  if (s.startsWith("\\\\") || s.startsWith("\\??\\")) throw new DemoError(400, NETWORK, "PathRefused");
  if (!/^[A-Za-z]:\\/.test(s)) throw new DemoError(400, "a path starts with a drive letter, such as C:\\");
}

/** What the server refuses before a files.* call reaches the device. */
export function filesRefusal(op: string, params: Record<string, any>) {
  if (op === "files.download" || op === "files.upload") throw new DemoError(400, "downloads and uploads go through the file transfer routes");
  if (op === "files.drives") return;
  serverPathCheck(params.path);
  if (op === "files.rename" && (!String(params.new_name ?? "").trim() || /[\\/:]/.test(String(params.new_name)))) throw new DemoError(400, "a new name is needed, without \\, /, or :");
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

type Staged = { ws: number; path: string; bytes: Uint8Array; sha256: string; at: number };
const staged = new Map<string, Staged>();

/** files.* changes on the pretend disk, after the check that it is still as the technician saw it. */
export function filesChange(d: DemoDevice, op: string, params: Record<string, any>, expect: Record<string, any> | null): Outcome {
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
    const stale = staleness(expect, e);
    if (stale) return stale;
    const name = e?.name ?? p.parts.at(-1)!;
    const next: Entry = { name, size: s.bytes.length, at: Date.now(), data: s.bytes, attrs: ["archive"] };
    if (e) dir.entries.splice(dir.entries.indexOf(e), 1, next);
    else dir.entries.push(next);
    return ok({ path: show({ drive: p.drive, parts: [...p.parts.slice(0, -1), name] }), size: s.bytes.length, sha256: s.sha256, replaced: !!e, kept_old: null });
  }
  if (!e) return staleness(expect, null) ?? failed(`${show(p)}: not found`);
  const stale = staleness(expect, e);
  if (stale) return stale;
  if (op === "files.rename") {
    const name = String(params.new_name ?? "").trim();
    if (dir.entries.some((x) => x !== e && x.name.toLowerCase() === name.toLowerCase())) return failed(`${show(found.path)}: an item with that name already exists`);
    const to: Path = { drive: p.drive, parts: [...p.parts.slice(0, -1), name] };
    if (protectedWhy(to)) return refused(`${show(to)} would be protected (${protectedWhy(to)}): such names are never written`);
    if (e.dir && !e.link) moveTree(c.disk, show(found.path), show(to));
    e.name = name;
    return ok({ path: show(to), old_path: show(found.path), kind: kindOf(e) });
  }
  if (op === "files.delete") {
    if (e.dir && !e.link && (c.disk.get(keyOf(found.path))?.entries.length ?? 0) > 0) return failed(`${show(found.path)} is not empty; only empty folders are deleted`);
    dir.entries.splice(dir.entries.indexOf(e), 1);
    if (e.dir && !e.link) c.disk.delete(keyOf(found.path));
    return ok({ path: show(found.path), kind: kindOf(e) });
  }
  return failed(`The agent does not know the operation ${op}.`);
}

export function describeFiles(op: string, params: Record<string, any>, expect: Record<string, any> | null): string {
  const path = String(params.path ?? "");
  const name = path.split("\\").pop();
  const parent = path.slice(0, path.lastIndexOf("\\")) || path;
  switch (op) {
    case "files.rename": return `Rename ${path} to ${params.new_name}`;
    case "files.delete": return expect?.kind === "folder" || expect?.kind === "link" ? `Delete ${expect.kind} ${path}` : `Delete ${path}`;
    case "files.upload": return `Upload ${name} to ${/^[A-Za-z]:$/.test(parent) ? `${parent}\\` : parent} (${params.size} bytes, SHA-256 ${params.sha256})`;
    default: return op;
  }
}

// ---------------------------------------------------------------- transfers

const tid = () => `tr-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
type Pending = { ws: number; path: string; name: string; size: number; at: number; bytes?: Uint8Array; expect?: Record<string, any> };
const downloads = new Map<string, Pending>();
const uploads = new Map<string, Pending>();

/** POST .../files/downloads: the "agent" opens the file and keeps it for a minute. */
export function startDownload(d: DemoDevice, wsId: number, path: unknown) {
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
  downloads.set(id, { ws: wsId, path: show(found.path), name: found.e.name, size, at: Date.now(), bytes: contentOf(c, found.path, found.e) });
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
  return { response, path: t.path, size: bytes.length, sha256: await sha256(bytes) };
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
  const id = tid();
  uploads.set(id, { ws: wsId, path: show(p), name: p.parts.at(-1)!, size, at: Date.now(), expect: body.expect });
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
  return { params: { transfer_id: id, path: t.path, size: t.size, sha256: sum }, expect: t.expect ?? null };
}
