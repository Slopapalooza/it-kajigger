// Administration > Server health: a Docker install on a 4-CPU, 16 GB host whose disk is getting full, so the page
// shows a problem with its fixes. The figures move with the clock (every answer is "now"), and the last hour has a
// busy stretch that started about 25 minutes before the demo loaded.

import { fmtBytes } from "@/lib/format";
import { SERVER_VERSION } from "./base";
import { get } from "../server";

const GB = 1024 ** 3;
const MB = 1024 ** 2;
const SLOT = 15_000; // the server samples every 15 seconds
const loaded = Date.now();
const STARTED = loaded - (6 * 86400 + 4 * 3600 + 17 * 60) * 1000; // restarted by the last update
const HOST_UP_AT_LOAD = 23 * 86400 + 9 * 3600 + 41 * 60;
const MEM_TOTAL = 15.6 * GB;

/** Noise in [0, 1), the same for the same slot and salt on every load. */
function noise(slot: number, salt: number) {
  let h = (Math.imul(slot, 2654435761) ^ Math.imul(salt, 40503)) >>> 0;
  h = Math.imul(h ^ (h >>> 15), 2246822507) >>> 0;
  h = Math.imul(h ^ (h >>> 13), 3266489909) >>> 0;
  return ((h ^ (h >>> 16)) >>> 0) / 4294967296;
}

const round = (v: number) => Math.round(v * 10) / 10;

function sampleAt(slot: number) {
  const t = slot * SLOT;
  // Reports and a patch window's installs ran from 25 to 19 minutes before the demo loaded.
  const busy = t > loaded - 25 * 60_000 && t < loaded - 19 * 60_000;
  const cpu = 8 + noise(slot, 1) * 8 + (busy ? 30 + noise(slot, 2) * 15 : 0);
  const memory = 61.5 + Math.sin(slot / 40) * 1.2 + noise(slot, 3) * 0.8 + (busy ? 2.5 : 0);
  return { t: new Date(t).toISOString(), cpu: round(cpu), memory: round(memory), container_cpu: round(cpu * (0.3 + noise(slot, 4) * 0.1)) };
}

const disk = { roles: ["data", "update"], paths: ["/data", "/update"], total: 97.9 * GB, available: 8.6 * GB, used: 84.4 * GB };
const folders = [
  { name: "files", bytes: 41.3 * GB, files: 186_402 },
  { name: "library", bytes: 7.9 * GB, files: 214 },
  { name: "agents", bytes: 2.6 * GB, files: 61 },
  { name: "", bytes: 1.2 * MB, files: 3 },
];
const dbSize = 5.4 * GB;
const tables = [
  { name: "device_metrics", bytes: 1.9 * GB, rows: 24_310_000 },
  { name: "activities", bytes: 812 * MB, rows: 3_920_000 },
  { name: "jobs", bytes: 604 * MB, rows: 412_000 },
  { name: "device_software", bytes: 388 * MB, rows: 1_240_000 },
  { name: "audit_log", bytes: 296 * MB, rows: 880_000 },
  { name: "device_previews", bytes: 254 * MB, rows: 3_100 },
  { name: "device_patches", bytes: 171 * MB, rows: 640_000 },
  { name: "jit_events", bytes: 96 * MB, rows: 210_000 },
].map((t) => ({ ...t, bytes: Math.round(t.bytes) }));

function health() {
  const now = Date.now();
  const last = Math.floor(now / SLOT);
  const history = Array.from({ length: 240 }, (_, i) => sampleAt(last - 239 + i));
  const cur = history[history.length - 1]!;
  const recent = history.slice(-20); // five minutes
  const avg = recent.reduce((s, p) => s + p.cpu, 0) / recent.length;
  const memAvail = Math.round(MEM_TOTAL * (1 - cur.memory / 100));
  const usedPct = (disk.used * 100) / (disk.used + disk.available);
  const dataBytes = Math.round(folders.reduce((s, f) => s + f.bytes, 0));
  const need = Math.round(dbSize + dataBytes + GB);
  const upFor = (now - STARTED) / 1000;
  const load = (cpu: number) => round((cpu / 100) * 4 + 0.15);
  const ping = round(0.5 + noise(last, 7) * 0.3);
  return {
    status: "warning",
    checks: [
      { key: "disk:data+update", status: "warning", title: "Disk with the data folder and update folder is getting full",
        detail: `${fmtBytes(disk.available)} free of ${fmtBytes(disk.total)} (${usedPct.toFixed(0)}% used).` },
      { key: "update-backup", status: "warning", title: "Not enough free space for an update's backup",
        detail: `An update first backs up the database and the data folder: about ${fmtBytes(need)}, and ${fmtBytes(disk.available)} is free. Backups go to the Compose folder on the Docker host, usually this same disk.` },
      { key: "memory", status: "ok", title: "Docker host memory", detail: `${fmtBytes(memAvail)} available of ${fmtBytes(MEM_TOTAL)} (${cur.memory.toFixed(0)}% used).` },
      { key: "cpu", status: "ok", title: "Docker host CPU", detail: `${avg.toFixed(0)}% on average over the last 5 minutes.` },
      { key: "database", status: "ok", title: "Database", detail: `Answers in ${ping} ms. 14 of 100 connections in use.` },
    ],
    measured_at: new Date(now).toISOString(),
    server: {
      version: SERVER_VERSION, commit: "", go_version: "go1.26.1", os: "linux", arch: "amd64", hostname: "3f9c2a71d0be",
      started_at: new Date(STARTED).toISOString(), uptime_seconds: Math.floor(upFor), container: true, workers: true,
      memory_rss: Math.round((268 + noise(last, 5) * 12) * MB), go_memory: Math.round(142 * MB), goroutines: 204 + Math.floor(noise(last, 6) * 16),
    },
    host: {
      cpus: 4, cpu_percent: cur.cpu, load: [load(cur.cpu), load(avg), load(11)], uptime_seconds: Math.floor(HOST_UP_AT_LOAD + (now - loaded) / 1000),
      memory_total: Math.round(MEM_TOTAL), memory_available: memAvail, memory_percent: cur.memory, swap_total: 2 * GB, swap_used: 84 * MB,
    },
    container: { cgroup: 2, cpu_limit: null, cpu_percent: cur.container_cpu, memory_used: Math.round(412 * MB), memory_limit: null, memory_percent: null },
    disks: [{ ...disk, total: Math.round(disk.total), available: Math.round(disk.available), used: Math.round(disk.used), used_percent: usedPct, status: "warning" }],
    data_folder: {
      path: "/data", bytes: dataBytes, files: folders.reduce((s, f) => s + f.files, 0),
      items: folders.map((f) => ({ ...f, bytes: Math.round(f.bytes) })), measured_at: new Date(Math.max(loaded, now - 4 * 60_000)).toISOString(),
    },
    database: {
      version: "17.6", name: "kajigger", host: "postgres", local: false, size: Math.round(dbSize), connections: 14, max_connections: 100,
      ping_ms: ping, pool: { in_use: 2, idle: 6, max: 25, waits: 0 }, largest_tables: tables,
    },
    update_backup_need: need,
    history,
  };
}

export function register() {
  get("/system/health", health);
}
