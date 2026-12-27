// Disk space in the demo (agent protocol 11.4): a scan of the pretend disk that takes a few seconds, its results by
// folder, and emptying temporary folders and the recycle bin, with the agent's rules. The numbers are read from the
// disk as it is, so a change made in the Files panel shows in them at once, like on a device.

import type { DemoDevice } from "./base";
import { DemoError } from "../server";
import { onDisk, settleFree } from "./ghost-disk";
import {
  child, ctxOf, entryJson, exact, failed, folder, IN_USE, isOutcome, isWithin, jobs, keptWhy, keyOf, ok, parentOf, parse, profileOf, protectedWhy, refused, serverPathCheck,
  show, systemWhy, volumes, wait, type Ctx, type Job, type Named, type Path, type Run,
} from "./ghost-files";
import type { Outcome } from "./ghost-host";
import type { Entry } from "./ghost-shell";

type Usage = { allocated: number; size: number; files: number; folders: number; links: number };
type Scan = {
  id: string; root: Path; state: "running" | "done" | "canceled"; started: number; ms: number; ended: number | null;
  /** What a canceled scan had read. */
  read: Set<Entry> | null; asked: number; nightly?: boolean;
};
/** Each workspace's scan: one, forgotten half an hour after someone last asked for it. */
const scans = new Map<number, Scan>();
/** Finished scans each device has saved. Every fixed drive has one from last night, like on a device that was on. */
const saved = new Map<number, Scan[]>();
const IDLE = 30 * 60_000;
const HOUR = 3600_000;

export const isSpaceRead = (op: string) => op.startsWith("files.scan");
export const dropScan = (wsId: number) => void scans.delete(wsId);

const newId = () => `s-${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;

// ---------------------------------------------------------------- measuring

type Node = { path: Path; e: Entry; up: Node | null; usage: Usage; read: boolean };
type Measured = { root: Node; nodes: Node[]; at: Map<string, Node> };
const none = (): Usage => ({ allocated: 0, size: 0, files: 0, folders: 0, links: 0 });
const own = (e: Entry): Usage =>
  e.link ? { ...none(), links: 1 } : e.dir ? none() : { allocated: onDisk(e), size: e.size ?? 0, files: 1, folders: 0, links: 0 };

/** Everything in the scan's folder with what it takes up, as far as the scan has come. */
function measure(c: Ctx, s: Scan): Measured {
  const root: Node = { path: s.root, e: { name: "", dir: true }, up: null, usage: none(), read: true };
  const nodes: Node[] = [];
  // Level by level, so every folder of the first ones grows from the start.
  for (let i = -1; i < nodes.length; i++) {
    const n = i < 0 ? root : nodes[i]!;
    if (!n.e.dir || n.e.link || n.e.denied) continue;
    for (const e of c.disk.get(keyOf(n.path))?.entries ?? []) nodes.push({ path: child(n.path, e.name), e, up: n, usage: own(e), read: true });
  }
  const far = s.state === "running" ? (Date.now() - s.started) / s.ms : 1;
  const whole = nodes.reduce((a, n) => a + n.usage.allocated, 0) || 1;
  let sum = 0;
  nodes.forEach((n, i) => {
    sum += n.usage.allocated;
    n.read = s.state === "canceled" ? !!s.read?.has(n.e) : far >= 1 || (0.7 * sum) / whole + (0.3 * i) / nodes.length <= far;
  });
  const at = new Map([[keyOf(root.path), root]]);
  for (const n of nodes) {
    if (n.e.dir && !n.e.link) at.set(keyOf(n.path), n);
    if (!n.read) continue;
    const u = n.e.dir && !n.e.link ? { ...none(), folders: 1 } : own(n.e);
    for (let up = n.up; up; up = up.up) {
      // Another name of a file: it is there, and its space is counted in the other folder.
      if (!n.e.twin) { up.usage.allocated += u.allocated; up.usage.size += u.size; }
      up.usage.files += n.e.twin ? 0 : u.files;
      up.usage.folders += u.folders;
      up.usage.links += u.links;
    }
  }
  return { root, nodes, at };
}

/** The scans a device has saved, the latest first. */
function savedOn(d: DemoDevice): Scan[] {
  let all = saved.get(d.id);
  if (!all) {
    // At its own minute after three in the morning, by the technician's clock.
    const night = new Date();
    night.setHours(3, (d.id * 37) % 60, 0, 0);
    if (night.getTime() > Date.now() - HOUR) night.setDate(night.getDate() - 1);
    let start = night.getTime();
    all = volumes(d).map((v) => {
      const ms = 60_000 + (v.total - v.free) / 1.5e9 * 1000;
      const s: Scan = { id: "", root: { drive: v.name[0]!.toUpperCase(), parts: [] }, state: "done", started: start, ms, ended: start + ms, read: null, asked: 0, nightly: true };
      start += ms;
      return s;
    });
    saved.set(d.id, all);
  }
  return all.sort((a, b) => b.started - a.started);
}

/** Saves a scan in place of the older ones of its folder and of those in it. */
function save(d: DemoDevice, s: Scan) {
  const others = savedOn(d).filter((o) => !isWithin(o.root, s.root));
  const folders = others.filter((o) => o.root.parts.length);
  saved.set(d.id, [s, ...others.filter((o) => !s.root.parts.length || !o.root.parts.length || folders.indexOf(o) < 2)]);
}

/** The workspace's scan as it is now. */
function current(d: DemoDevice, wsId: number): Scan | null {
  const s = scans.get(wsId);
  if (!s) return null;
  if (Date.now() - s.asked > IDLE) {
    scans.delete(wsId);
    return null;
  }
  s.asked = Date.now();
  if (s.state === "running" && Date.now() - s.started >= s.ms) {
    Object.assign(s, { state: "done", ended: s.started + s.ms });
    save(d, s);
  }
  return s;
}

function scanJson(c: Ctx, s: Scan) {
  const m = measure(c, s);
  const read = m.nodes.filter((n) => n.read);
  const v = volumes(c.d).find((x) => x.name.toUpperCase() === `${s.root.drive}:`);
  const twins = read.filter((n) => n.e.twin);
  const cloud = read.filter((n) => n.e.cloud);
  const denied = read.filter((n) => n.e.denied);
  const last = read.at(-1);
  return {
    scan_id: s.id, path: show(s.root), state: s.state, error: null, started_at: exact(s.started), finished_at: s.ended ? exact(s.ended) : null,
    seconds: Math.floor(((s.ended ?? Date.now()) - s.started) / 1000), current: s.state === "running" ? show(last?.up?.path ?? s.root) : null,
    drive: v ? { size: v.total, free: v.free, file_system: v.fs } : null, usage: m.root.usage,
    hard_links: { files: twins.length, allocated: twins.reduce((n, x) => n + onDisk(x.e), 0) },
    cloud_only: { files: cloud.length, folders: 0, size: cloud.reduce((n, x) => n + (x.e.size ?? 0), 0) },
    unreadable: denied.slice(0, 50).map((n) => ({ path: show(n.path), why: "access is denied" })), unreadable_count: denied.length, truncated: null, settling: false, nightly: !!s.nightly,
  };
}

function savedJson(c: Ctx, s: Scan) {
  return { path: show(s.root), started_at: exact(s.started), finished_at: exact(s.ended!), nightly: !!s.nightly, truncated: null, usage: measure(c, s).root.usage };
}

/** An item as `files.list` has it, with what the scan knows. */
function rowJson(c: Ctx, n: Node) {
  const whole = !!n.e.dir && !n.e.link;
  const profile = profileOf(c, n.path, n.e);
  return {
    ...entryJson(n.path, n.e), ...(profile ? { profile } : {}), usage: whole && !n.read ? null : n.usage, counted_elsewhere: !!n.e.twin,
    kept: whole ? keptWhy(n.path) : null, system: whole ? systemWhy(n.path) : null,
  };
}

// ---------------------------------------------------------------- the operations

type Kind = "windows_temp" | "user_temp" | "recycle_bin";
/** The folders `files.empty` takes (agent path.rs `place`). */
function placeOf(p: Path): Kind | null {
  const parts = p.parts.map((x) => x.toLowerCase());
  if (p.drive === "C" && parts.join("\\") === "windows\\temp") return "windows_temp";
  if (p.drive === "C" && parts.length === 5 && parts[0] === "users" && parts.slice(2).join("\\") === "appdata\\local\\temp") return "user_temp";
  return parts.length === 1 && parts[0] === "$recycle.bin" ? "recycle_bin" : null;
}
const minHours = (k: Kind) => (k === "recycle_bin" ? 0 : 24);

/** What the server refuses before a call reaches the device (ghost_files.go `filesScanCall`). */
export function spaceRefusal(op: string, params: Record<string, any>) {
  if (["files.scan_list", "files.scan_largest", "files.scan_places", "files.scan_cancel"].includes(op) && !/^[A-Za-z0-9_-]{1,64}$/.test(String(params.scan_id ?? ""))) {
    throw new DemoError(400, "say which scan it is about (scan_id)");
  }
  if (op === "files.scan" || op === "files.scan_open" || op === "files.empty" || (["files.scan_list", "files.scan_largest"].includes(op) && params.path != null)) serverPathCheck(params.path);
  if (op !== "files.empty") return;
  const hours = params.older_than_hours;
  if (!Number.isInteger(hours) || hours < 0 || hours > 8760) throw new DemoError(400, "say how old an item must be to go, in whole hours from 0 to 8760 (older_than_hours)");
  if (Number.isNaN(Date.parse(String(params.seen_at ?? "")))) throw new DemoError(400, "say when the numbers were read (seen_at)");
}

const by: Record<string, (a: Node, b: Node) => number> = {
  allocated: (a, b) => a.usage.allocated - b.usage.allocated, size: (a, b) => a.usage.size - b.usage.size, files: (a, b) => a.usage.files - b.usage.files,
  modified: (a, b) => (a.e.at ?? 0) - (b.e.at ?? 0), name: (a, b) => a.e.name.localeCompare(b.e.name, undefined, { sensitivity: "base" }),
};

/** files.scan* on the pretend disk. */
export function spaceRead(d: DemoDevice, op: string, params: Record<string, any>, wsId: number): Outcome {
  const c = ctxOf(d);
  if (op === "files.scan") {
    const p = parse(params.path);
    if (typeof p === "string") return refused(p);
    const dir = folder(c, p);
    if (isOutcome(dir)) return dir;
    const s: Scan = {
      id: newId(), root: parse(dir.path) as Path, state: "running", started: Date.now(), ms: 0, ended: null,
      read: null, asked: Date.now(),
    };
    s.ms = 1500 + Math.min(6500, measure(c, s).nodes.length * 5);
    scans.set(wsId, s);
    return ok({ scan: scanJson(c, s) });
  }
  const s = current(d, wsId);
  if (op === "files.scan_status") return ok({ scan: s && scanJson(c, s), saved: savedOn(d).map((x) => savedJson(c, x)) });
  if (op === "files.scan_open") {
    const p = parse(params.path);
    if (typeof p === "string") return refused(p);
    if (s?.state === "running") return failed(`a scan of ${show(s.root)} is still running in this workspace; wait until it is done, or stop it`);
    const of = savedOn(d).find((x) => isWithin(p, x.root));
    if (!of) return failed(`the device has no saved scan of ${show(p)}`);
    if (s?.state === "done" && isWithin(p, s.root) && s.started >= of.started) return ok({ scan: scanJson(c, s) });
    const opened: Scan = { ...of, id: newId(), asked: Date.now() };
    scans.set(wsId, opened);
    return ok({ scan: scanJson(c, opened) });
  }
  if (!s || s.id !== params.scan_id) return { status: "failed", error: "the device no longer has this scan; scan again", result: { gone: true } };
  if (op === "files.scan_cancel") {
    const running = s.state === "running";
    if (running) Object.assign(s, { read: new Set(measure(c, s).nodes.filter((n) => n.read).map((n) => n.e)), state: "canceled", ended: Date.now() });
    return ok({ canceled: running });
  }
  const m = measure(c, s);
  if (op === "files.scan_places") return ok({ scan_id: s.id, seen_at: exact(s.started), places: placesIn(m) });
  const p = params.path == null ? s.root : parse(params.path);
  if (typeof p === "string") return refused(p);
  if (!isWithin(p, s.root)) return failed(`${show(p)} is not in this scan of ${show(s.root)}`);
  if (op === "files.scan_largest") {
    const files = m.nodes.filter((n) => n.read && !n.e.dir && !n.e.link && !n.e.twin && isWithin(n.path, p)).sort((a, b) => by.allocated!(b, a));
    return ok({ scan_id: s.id, path: show(p), items: files.slice(0, Math.min(500, Math.max(1, Number(params.limit ?? 100)))).map((n) => rowJson(c, n)), truncated: false });
  }
  if (op !== "files.scan_list") return failed(`The agent does not know the operation ${op}.`);
  const dir = folder(c, p);
  if (isOutcome(dir)) return dir;
  const here = m.at.get(keyOf(p));
  const sort = by[params.sort] ? String(params.sort) : "allocated";
  const sign = params.desc ?? sort !== "name" ? -1 : 1;
  // Folders without numbers come last, whatever the direction.
  const unknown = (n: Node) => Number(!["name", "modified"].includes(sort) && !!n.e.dir && !n.e.link && !n.read);
  const items = m.nodes.filter((n) => n.up === here).sort((a, b) => unknown(a) - unknown(b) || sign * by[sort]!(a, b) || by.name!(a, b));
  const offset = Math.max(0, Number(params.offset ?? 0));
  const limit = Math.min(1000, Math.max(1, Number(params.limit ?? 200)));
  const parent = here === m.root ? null : parentOf(p);
  return ok({
    scan_id: s.id, path: dir.path, parent: parent && show(parent), protected: protectedWhy(p), kept: keptWhy(p), system: systemWhy(p),
    usage: here?.read ? here.usage : null, items: items.slice(offset, offset + limit).map((n) => rowJson(c, n)), total: items.length, offset, truncated: false,
  });
}

function placesIn(m: Measured) {
  const out = [];
  for (const n of m.at.values()) {
    const kind = placeOf(n.path);
    const u = n.usage;
    // A recycle bin has a folder with a desktop.ini for every user, also when it is empty.
    if (!kind || !n.read || (kind === "recycle_bin" ? u.files <= u.folders : !(u.files + u.folders + u.links))) continue;
    out.push({ path: show(n.path), kind, user: kind === "user_temp" ? n.path.parts[1]! : null, usage: u, min_hours: minHours(kind) });
  }
  return out.sort((a, b) => b.usage.allocated - a.usage.allocated);
}

// ---------------------------------------------------------------- files.empty

/** What goes, folders after what they hold, and what stays and why (agent empty.rs). */
function planEmpty(c: Ctx, root: Path, kind: Kind, cutoff: number) {
  const goes: { dir: Entry[]; e: Entry; path: Path }[] = [];
  const busy: Named = [];
  const out = { goes, busy, newer: 0 };
  /** Whether everything in the folder goes. */
  const inside = (at: Path, all: boolean): boolean => {
    const dir = c.disk.get(keyOf(at))?.entries ?? [];
    let empty = true;
    for (const e of dir) {
      const path = child(at, e.name);
      const isFolder = !!e.dir && !e.link;
      const session = kind === "user_temp" && at.parts.length === root.parts.length && /^\d+$/.test(e.name);
      const old = all || (e.at ?? 0) < cutoff;
      const cleared = isFolder ? inside(path, all) : true;
      if (e.busy && old) busy.push({ path: show(path), why: IN_USE });
      else if (!old && !isFolder) out.newer++;
      else if (old && cleared && !(isFolder && session)) { goes.push({ dir, e, path }); continue; }
      empty = false;
    }
    return empty;
  };
  if (kind !== "recycle_bin") inside(root, false);
  else {
    // A folder for every user, which stays, with a record ($I) and the content ($R) for each item they deleted.
    for (const user of c.disk.get(keyOf(root))?.entries ?? []) {
      if (!user.dir) continue;
      const at = child(root, user.name);
      const dir = c.disk.get(keyOf(at))?.entries ?? [];
      for (const e of dir) {
        const record = dir.find((x) => x.name.toLowerCase() === `$i${e.name.slice(2).toLowerCase()}`);
        if (!/^\$[ir]/i.test(e.name)) continue;
        if (((record ?? e).at ?? 0) >= cutoff) { if (/^\$r/i.test(e.name)) out.newer++; continue; }
        if (e.dir) inside(child(at, e.name), true);
        goes.push({ dir, e, path: child(at, e.name) });
      }
    }
  }
  return out;
}

/** `files.empty`: deletes what is in a temporary folder or a recycle bin, except what is new or in use. */
export async function emptyPlace(d: DemoDevice, params: Record<string, any>, expect: Record<string, any> | null, run?: Run): Promise<Outcome> {
  const c = ctxOf(d);
  const p = parse(params.path);
  if (typeof p === "string") return refused(p);
  const kind = placeOf(p);
  if (!kind) return refused(`${show(p)} is not a folder that is emptied: only temporary folders and the recycle bin are`);
  const hours = Number(params.older_than_hours);
  if (hours < minHours(kind)) return refused(`items of the last ${minHours(kind)} hours stay in a temporary folder: a program that is installing or updating may still need them`);
  if (!expect) return failed("the change does not say what the technician saw; nothing was changed");
  const dir = folder(c, p);
  if (isOutcome(dir)) return dir;
  const plan = planEmpty(c, p, kind, Math.min(Date.parse(String(params.seen_at)), Date.now() - hours * HOUR));
  const deleted = { files: 0, folders: 0, links: 0, bytes: 0 };
  const job: Job | null = run ? {
    ws: run.wsId, op_id: run.opId, operation: "files.empty", path: dir.path, phase: "deleting", current: dir.path, total_items: plan.goes.length, done_items: 0,
    total_bytes: plan.goes.reduce((n, g) => n + (g.e.dir ? 0 : g.e.size ?? 0), 0), done_bytes: 0, started: Date.now(), cancel: false,
  } : null;
  if (job) jobs.set(job.op_id, job);
  const steps = Math.max(3, Math.min(20, Math.ceil(plan.goes.length / 8)));
  try {
    for (let i = 0; i < steps && !job?.cancel; i++) {
      for (const g of plan.goes.slice(Math.floor((plan.goes.length * i) / steps), Math.floor((plan.goes.length * (i + 1)) / steps))) {
        g.dir.splice(g.dir.indexOf(g.e), 1);
        if (g.e.dir) c.disk.delete(keyOf(g.path));
        deleted[g.e.link ? "links" : g.e.dir ? "folders" : "files"]++;
        if (!g.e.dir && !g.e.link) deleted.bytes += g.e.size ?? 0;
        if (job) Object.assign(job, { current: show(g.path), done_items: job.done_items + 1, done_bytes: deleted.bytes });
      }
      await wait(200);
    }
  } finally {
    if (job) jobs.delete(job.op_id);
    settleFree(d, c.disk);
  }
  const canceled = !!job?.cancel;
  const result = {
    path: dir.path, place: kind, deleted, newer_count: plan.newer, failed: plan.busy.slice(0, 50), failed_count: plan.busy.length, left: [], left_count: 0, canceled,
  };
  const n = deleted.files + deleted.folders + deleted.links;
  return canceled ? { status: "failed", error: `canceled: ${n} items had been deleted; the rest is still there`, result } : ok(result);
}

/** The change as the server words it (ghost_files.go). */
export function describeEmpty(params: Record<string, any>): string {
  const path = String(params.path ?? "");
  const bin = /^([a-z]:)\\\$recycle\.bin$/i.exec(path);
  const what = bin ? `the recycle bin on ${bin[1]!.toUpperCase()}, for every user` : path;
  const hours = Number(params.older_than_hours);
  return `Empty ${what}${hours ? `, except what ${bin ? "was deleted" : "changed"} in the last ${hours === 1 ? "hour" : `${hours} hours`}` : ""}`;
}
/** What the activity feed adds when items stayed that were not too new. */
export function emptyLeft(result: unknown): string {
  const r = result as { failed_count?: number; left_count?: number } | null;
  const n = (r?.failed_count ?? 0) + (r?.left_count ?? 0);
  return n ? `. Left because they are in use or protected: ${n}` : "";
}
