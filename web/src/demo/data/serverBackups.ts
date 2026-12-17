// Administration > Server backups in the demo: three months of nightly backups at 02:00 Mountain time kept by
// retention, backups from before the last updates, one by hand with a note, and the weekly test restore. Back up now,
// pin, delete, and the settings work in memory until the page is reloaded.
import { SERVER_VERSION, me } from "./base";
import { DemoError, get, on } from "../server";

const HOST_DIR = "/opt/it-kajigger";
const CONFIRM = "kajigger.brightline-it.example";
const TZ = "America/Denver";
const MB = 1 << 20;

// The most recent 02:00 in Denver (09:00 UTC in winter), so the schedule always looks current.
const lastDue = (() => {
  const d = new Date();
  d.setUTCHours(9, 0, 0, 0);
  if (d.getTime() > Date.now()) d.setUTCDate(d.getUTCDate() - 1);
  return d.getTime();
})();
const at = (daysBefore: number, minutes = 4) => new Date(lastDue - daysBefore * 86400_000 + minutes * 60_000).toISOString();
const stamp = (iso: string) => iso.replace(/[-:]/g, "").replace("T", "-").slice(0, 15);
const versionAt = (days: number) => (days < 1.3 ? SERVER_VERSION : days < 6.5 ? "0.1.17" : days < 9 ? "0.1.16" : "0.1.15");

type Test = { at: string; ok: boolean; seconds: number; tables?: number; error?: string };
type Backup = {
  name: string; path: string; created_at: string; from: string; to: string; size: number; kind: string; note?: string;
  pinned?: boolean; verified_at?: string; warnings?: number; test_restore?: Test; image?: string;
};

function backup(kind: string, created: string, from: string, extra: Partial<Backup> = {}): Backup {
  const suffix = kind === "update" ? `-to-${extra.to}` : `-${kind}`;
  const name = `${stamp(created)}-${from}${suffix}`;
  const days = (lastDue - Date.parse(created)) / 86400_000;
  return {
    name, path: `${HOST_DIR}/backups/${name}`, created_at: created, from, to: "", kind,
    size: Math.round((1290 - days * 1.6) * MB + (name.length % 7) * 3 * MB), verified_at: created,
    image: `ghcr.io/slopapalooza/it-kajigger:${from}@sha256:${"0123456789abcdef".repeat(4)}`, ...extra,
  };
}

const testOk: Test = { at: at(2, 9), ok: true, seconds: 48, tables: 214 };
const backups: Backup[] = [
  ...[0, 1, 2, 3, 4, 5, 6].map((d) => backup("scheduled", at(d), versionAt(d), {
    ...(d === 2 ? { test_restore: testOk } : {}), ...(d === 5 ? { warnings: 1 } : {}),
  })),
  backup("update", at(1.3, 0), "0.1.17", { to: SERVER_VERSION }),
  backup("manual", at(3.2, 0), "0.1.17", { note: "Before moving NetBox to the new host" }),
  backup("update", at(6.5, 0), "0.1.16", { to: "0.1.17" }),
  backup("update", at(9, 0), "0.1.15", { to: "0.1.16" }),
  ...[10, 17, 24].map((d) => backup("scheduled", at(d), versionAt(d))),
  backup("scheduled", at(41), "0.1.15", { test_restore: { at: at(41, 9), ok: true, seconds: 44, tables: 205 } }),
  backup("scheduled", at(72), "0.1.14", { pinned: true }),
].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));

const log = (start: string, lines: string[]) => lines.map((text, i) => ({ at: new Date(Date.parse(start) + i * 9000).toISOString(), text }));
const newest = backups[0]!;

type Job = {
  id: string; action: string; state: string; name?: string; note?: string; requested_by?: string; started_at: string; finished_at?: string;
  error?: string; log: { at: string; text: string }[];
};
const jobs: Job[] = [
  {
    id: "scheduled-1", action: "scheduled", state: "done", name: newest.name, started_at: at(0, 0), finished_at: newest.created_at,
    log: log(at(0, 0), [
      `Scheduled backup (due ${new Date(lastDue).toLocaleString("en-US", { timeZone: TZ, dateStyle: "medium", timeStyle: "short" })})`,
      "Database 184.2 MiB, data folder 1.1 GiB; 61.4 GiB free where backups go, 2.3 GiB needed",
      "Dumping the database",
      "Archiving the data folder",
      `Backup ${newest.name} written and verified (${(newest.size / (1 << 30)).toFixed(1)} GiB)`,
      `Deleted old backup ${stamp(at(7))}-0.1.16-scheduled`,
    ]),
  },
  {
    id: "test-1", action: "test_restore", state: "done", name: backups.find((b) => b.test_restore === testOk)!.name, started_at: at(2, 5), finished_at: at(2, 9),
    log: log(at(2, 5), [
      `Test restore of ${backups.find((b) => b.test_restore === testOk)!.name}`,
      "Checking the files of the backup",
      "38.7 GiB free in the database volume, 696.2 MiB needed",
      "Restoring the database into a scratch database",
      `Restored 214 tables (schema 0190_file_library.sql)`,
      "The backup restores (214 tables, 48 s)",
    ]),
  },
  {
    id: "manual-1", action: "backup", state: "done", requested_by: me.name, note: "Before moving NetBox to the new host",
    name: backups.find((b) => b.kind === "manual")!.name, started_at: at(3.2, -2), finished_at: at(3.2, 0),
    log: log(at(3.2, -2), [`Backup requested by ${me.name}`, "Dumping the database", "Archiving the data folder", "Backup written and verified (1.2 GiB)"]),
  },
];

const settings = { enabled: true, time: "02:00", keep_daily: 7, keep_weekly: 4, keep_monthly: 3 };
let keepUpdate = 5;
let seq = 1;

function status() {
  const last = backups.find((b) => b.kind === "scheduled");
  return {
    settings, keep_update: keepUpdate, time_zone: TZ, backups,
    status: {
      updated_at: newest.created_at, since: at(120), next_at: settings.enabled ? new Date(lastDue + 86400_000).toISOString() : undefined,
      last_scheduled: last ? { due: new Date(lastDue).toISOString(), at: last.created_at, ok: true, name: last.name, tries: 1 } : undefined,
      last_success: last?.created_at, last_test: testOk, last_test_of: jobs[1]!.name, jobs,
    },
    updater: { ok: true, problem: "", version: SERVER_VERSION, updated_at: new Date().toISOString(), host_dir: HOST_DIR, busy: "", backups_free: 61 * 1024 * MB },
    problem: null, request_waiting: false, updating: false,
    next_at: settings.enabled ? new Date(lastDue + 86400_000).toISOString() : undefined,
    restore_blocked: "", confirm_name: CONFIRM, current_version: SERVER_VERSION,
  };
}

// What a restore would take away: rows created since the backup, roughly as the demo data grows.
function preview(b: Backup) {
  const days = Math.max(0, (Date.now() - Date.parse(b.created_at)) / 86400_000);
  const n = (perDay: number) => Math.round(days * perDay);
  const lost = ([["tickets", 9], ["ticket replies", 31], ["time entries", 22], ["invoices", 1.2], ["documents", 0.6],
    ["devices", 0.4], ["audit log entries", 140]] as const).map(([label, per]) => ({ label, count: n(per) })).filter((l) => l.count > 0);
  return { backup: b, running: SERVER_VERSION, confirm: CONFIRM, blocked: "", older: b.from !== SERVER_VERSION, lost };
}

function byName(name: string) {
  const b = backups.find((x) => x.name === name);
  if (!b) throw new DemoError(404, "backup not found", "not_found");
  return b;
}

function job(action: string, name?: string, note?: string): Job {
  const now = new Date().toISOString();
  const j: Job = { id: `demo-${seq++}`, action, state: "done", name, note, requested_by: me.name, started_at: now, finished_at: now, log: [] };
  jobs.unshift(j);
  jobs.splice(10);
  return j;
}

export function register() {
  get("/system/backups", status);
  get("/system/backups/problem", () => ({ problem: null }));
  on("PUT", "/system/backups/config", (c) => {
    const b = c.body ?? {};
    if (typeof b.enabled === "boolean") settings.enabled = b.enabled;
    if (typeof b.time === "string" && /^\d{2}:\d{2}$/.test(b.time)) settings.time = b.time;
    for (const k of ["keep_daily", "keep_weekly", "keep_monthly"] as const) if (Number(b[k]) >= 1) settings[k] = Number(b[k]);
    if (Number(b.keep_update) >= 1) keepUpdate = Number(b.keep_update);
    return status();
  });
  on("POST", "/system/backups", (c) => {
    const created = new Date().toISOString();
    const b = backup("manual", created, SERVER_VERSION, { note: String(c.body?.note ?? "").trim() || undefined });
    backups.unshift(b);
    const j = job("backup", b.name, b.note);
    j.log = log(created, [`Backup requested by ${me.name}`, "Dumping the database", "Archiving the data folder", `Backup ${b.name} written and verified`]);
    return { id: j.id };
  });
  on("POST", "/system/backups/test-restore", (c) => {
    const b = c.body?.name ? byName(String(c.body.name)) : backups[0]!;
    b.test_restore = { at: new Date().toISOString(), ok: true, seconds: 46, tables: 214 };
    const j = job("test_restore", b.name);
    j.log = log(j.started_at, [`Test restore of ${b.name}`, "Restoring the database into a scratch database", "The backup restores (214 tables, 46 s)"]);
    return { id: j.id };
  });
  on("POST", "/system/backups/:name/pin", (c) => {
    const b = byName(c.params.name!);
    b.pinned = !!c.body?.pinned;
    return { id: job(b.pinned ? "pin" : "unpin", b.name).id };
  });
  get("/system/backups/:name/restore", (c) => preview(byName(c.params.name!)));
  on("POST", "/system/backups/:name/restore", (c) => {
    byName(c.params.name!);
    if (String(c.body?.confirm ?? "").trim().toLowerCase() !== CONFIRM) throw new DemoError(400, `Type ${CONFIRM} to confirm the restore.`, "bad_request");
    throw new DemoError(409, "The demo does not restore backups. On your server, the restore starts here and its progress shows on this page.", "conflict");
  });
  get("/system/restore-agents", () => ({ restore: null, items: [], readmit_days: 14, unknown_days: 30 }));
  on("DELETE", "/system/backups/:name", (c) => {
    const b = byName(c.params.name!);
    if (b.pinned) throw new DemoError(409, "This backup is pinned. Unpin it first.", "conflict");
    if (backups[0] === b) throw new DemoError(409, "This is the newest backup. It is kept until there is a newer one.", "conflict");
    backups.splice(backups.indexOf(b), 1);
    return { id: job("delete", b.name).id };
  });
}
