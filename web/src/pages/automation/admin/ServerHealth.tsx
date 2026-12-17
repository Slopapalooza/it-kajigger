// Administration > Server health: the IT-Kajigger server's own CPU, memory, disks, data folder, and database
// (GET /system/health), the verdict first and the fix next to each problem. It refreshes every 15 seconds while
// open. Managed devices are not here. Administrators only.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { AlertOctagon, AlertTriangle, CheckCircle2, Cpu, Database, HardDrive, HeartPulse, MemoryStick, RefreshCw } from "lucide-react";
import { useMemo, useRef, type ReactNode } from "react";
import { Link } from "react-router";
import { Stat } from "@/components/bits";
import { Badge, Button, Card, cx, DL, ErrorNote, Loading, Meter, PageHeader, type Tone } from "@/components/ui";
import { api } from "@/lib/api";
import { fmtBytes, fmtDateTime, fmtDuration, timeAgo } from "@/lib/format";
import { useScope } from "@/lib/scope";
import { PercentChart, type Point } from "@/pages/rmm/charts";
import { AdminOnly } from "../shared";

type Status = "ok" | "warning" | "critical";
type Check = { key: string; status: Status; title: string; detail?: string };
type Disk = { roles: string[]; paths: string[]; total: number; available: number; used: number; used_percent: number; status: Status; error?: string };
type Sample = { t: string; cpu: number | null; memory: number | null; container_cpu?: number | null; container_memory?: number | null };
export type ServerHealth = {
  status: Status;
  checks: Check[];
  measured_at: string;
  server: {
    version: string; commit: string; go_version: string; os: string; arch: string; hostname: string; started_at: string; uptime_seconds: number;
    container: boolean; workers: boolean; memory_rss: number | null; go_memory: number; goroutines: number;
  };
  host: {
    cpus: number; cpu_percent: number | null; load: [number, number, number] | null; uptime_seconds: number | null;
    memory_total: number; memory_available: number; memory_percent: number | null; swap_total: number; swap_used: number; error?: string;
  };
  container: { cgroup: number; cpu_limit: number | null; cpu_percent: number | null; memory_used: number; memory_limit: number | null; memory_percent: number | null } | null;
  disks: Disk[];
  data_folder: { path: string; bytes: number; files: number; items: { name: string; bytes: number; files: number }[]; measured_at: string; error?: string } | null;
  database: {
    version: string; name: string; host: string; local: boolean; size: number | null; connections: number | null; max_connections: number | null; ping_ms: number | null;
    pool: { in_use: number; idle: number; max: number; waits: number }; largest_tables: { name: string; bytes: number; rows: number | null }[] | null; error?: string;
  };
  update_backup_need: number | null;
  history: Sample[];
};

const TONE: Record<Status, Tone> = { ok: "green", warning: "yellow", critical: "red" };
const RANK: Record<Status, number> = { ok: 0, warning: 1, critical: 2 };
const RETENTION = "/admin/settings?tab=retention";

const ROLE: Record<string, string> = { data: "Data folder", update: "Update folder", database: "Database" };
/** What the data folder's subfolders hold, and where each is cleaned up. */
const FOLDERS: Record<string, [string, string?]> = {
  files: ["Files and attachments", "/files"],
  agents: ["Agent and tool builds", "/admin/agent-updates"],
  library: ["File library", "/file-library"],
  "": ["Other files"],
};

const pct = (v: number | null | undefined) => (v === null || v === undefined ? "—" : `${v.toFixed(0)}%`);
const worstOf = (checks: Check[], match: (c: Check) => boolean): Status =>
  checks.filter(match).reduce<Status>((w, c) => (RANK[c.status] > RANK[w] ? c.status : w), "ok");
const fmtMs = (ms: number) => (ms < 10 ? `${ms.toFixed(1)} ms` : `${Math.round(ms)} ms`);

export default function ServerHealthRoute() {
  return <AdminOnly><ServerHealthPage /></AdminOnly>;
}

function ServerHealthPage() {
  const { data, error, isLoading, isFetching, refetch } = useQuery({
    queryKey: ["system-health"],
    queryFn: () => api.get<ServerHealth>("/system/health"),
    refetchInterval: 15_000,
    placeholderData: keepPreviousData,
  });
  const folderRef = useRef<HTMLDivElement>(null);
  if (isLoading) return <Loading />;
  if (!data) return <ErrorNote error={error} />;
  const s = data.server;
  return (
    <div className="space-y-4">
      <PageHeader
        icon={HeartPulse}
        title="Server health"
        subtitle={<>IT-Kajigger <strong>{s.version}</strong> · up {fmtDuration(s.uptime_seconds)} · measured {timeAgo(data.measured_at)}</>}
        actions={<Button icon={RefreshCw} loading={isFetching} onClick={() => void refetch()}>Refresh</Button>}
      />
      {error ? <ErrorNote error={error} /> : null}
      <Verdict data={data} onShowFolders={() => folderRef.current?.scrollIntoView({ behavior: "smooth", block: "start" })} />
      <Tiles data={data} />
      <History data={data} />
      <div className="grid items-start gap-4 xl:grid-cols-2">
        <div className="min-w-0 space-y-4">
          <Disks data={data} />
          <div ref={folderRef} className="scroll-mt-4"><DataFolder data={data} /></div>
          <DatabaseCard data={data} />
        </div>
        <div className="min-w-0 space-y-4">
          <ServerCard data={data} />
          <HostCard data={data} />
          {data.container && <ContainerCard data={data} />}
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- verdict

function Verdict({ data, onShowFolders }: { data: ServerHealth; onShowFolders: () => void }) {
  const problems = data.checks.filter((c) => c.status !== "ok");
  const fine = data.checks.filter((c) => c.status === "ok");
  if (!problems.length) {
    return (
      <div className="flex items-start gap-3 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3">
        <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-emerald-600" />
        <div className="min-w-0">
          <p className="font-semibold text-emerald-900">The server is healthy</p>
          <p className="text-[13px] text-emerald-800">Nothing needs attention: {fine.map((c) => c.title).join(", ")}.</p>
        </div>
      </div>
    );
  }
  const critical = data.status === "critical";
  const Icon = critical ? AlertOctagon : AlertTriangle;
  return (
    <div className={cx("rounded-xl border px-4 py-3", critical ? "border-red-200 bg-red-50" : "border-amber-200 bg-amber-50")}>
      <p className={cx("flex items-center gap-2 font-semibold", critical ? "text-red-800" : "text-amber-900")}>
        <Icon className={cx("size-5 shrink-0", critical ? "text-red-600" : "text-amber-600")} />
        {problems.length === 1 ? "One thing needs attention" : `${problems.length} things need attention`}
      </p>
      <ul className="mt-2 space-y-2">
        {problems.map((c) => (
          <li key={c.key} className="flex flex-wrap items-center justify-end gap-x-3 gap-y-2 rounded-lg bg-white/80 px-3 py-2">
            <div className="min-w-0 flex-1 basis-72">
              <p className="flex flex-wrap items-center gap-2 text-sm font-medium text-ink-900">
                <Badge tone={TONE[c.status]} dot>{c.status === "critical" ? "Critical" : "Warning"}</Badge>
                {c.title}
              </p>
              {c.detail && <p className="mt-0.5 text-[13px] text-ink-600">{c.detail}</p>}
            </div>
            <Fixes check={c} onShowFolders={onShowFolders} />
          </li>
        ))}
      </ul>
      {fine.length > 0 && <p className="mt-2 text-[12.5px] text-ink-600">Fine: {fine.map((c) => c.title).join(", ")}.</p>}
    </div>
  );
}

/** The way out of a problem, next to it. */
function Fixes({ check, onShowFolders }: { check: Check; onShowFolders: () => void }) {
  const scope = useScope();
  const link = (to: string, text: string) => (
    <Link key={to} to={scope.to(to)} className="rounded-md bg-white px-2.5 py-1 text-[13px] font-medium text-brand-700 ring-1 ring-ink-200 hover:bg-brand-50">{text}</Link>
  );
  const out: ReactNode[] = [];
  if (check.key.startsWith("disk:") && check.key.includes("data")) {
    out.push(<Button key="folders" size="sm" onClick={onShowFolders}>What uses the space</Button>);
    out.push(link(RETENTION, "Keep less history"));
  } else if (check.key.startsWith("disk:") && check.key.includes("database")) {
    out.push(link(RETENTION, "Keep less history"));
  } else if (check.key === "update-backup") {
    out.push(link("/admin/updates", "Server updates"));
  }
  return out.length ? <div className="flex flex-wrap items-center gap-1.5">{out}</div> : null;
}

// ---------------------------------------------------------------- tiles and history

function Tiles({ data }: { data: ServerHealth }) {
  const h = data.host;
  const db = data.database;
  const docker = data.server.container;
  const fullest = [...data.disks].filter((d) => !d.error).sort((a, b) => b.used_percent - a.used_percent)[0];
  const cpuStatus = worstOf(data.checks, (c) => c.key === "cpu" || c.key === "container-cpu");
  const memStatus = worstOf(data.checks, (c) => c.key === "memory" || c.key === "container-memory");
  const diskStatus = worstOf(data.checks, (c) => c.key.startsWith("disk:") || c.key === "update-backup");
  const dbStatus = worstOf(data.checks, (c) => c.key === "database");
  const toneOf = (st: Status): Tone => (st === "ok" ? "gray" : TONE[st]);
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
      <Stat
        label="CPU" icon={Cpu} tone={toneOf(cpuStatus)} value={pct(h.cpu_percent)}
        help={docker ? "The Docker host's CPUs in use over the last 15 seconds, Postgres and anything else on the machine included." : "In use over the last 15 seconds."}
        sub={<>
          <Meter value={h.cpu_percent ?? 0} className="mb-1.5" />
          {h.load ? <>Load {h.load.map((l) => l.toFixed(2)).join(" · ")} on {h.cpus} CPUs</> : <>{h.cpus} CPUs</>}
        </>}
      />
      <Stat
        label="Memory" icon={MemoryStick} tone={toneOf(memStatus)} value={pct(h.memory_percent)}
        help={docker ? "The Docker host's memory in use. The server's own container is under IT-Kajigger container." : undefined}
        sub={<>
          <Meter value={h.memory_percent ?? 0} className="mb-1.5" />
          {h.memory_total ? <>{fmtBytes(h.memory_available)} available of {fmtBytes(h.memory_total)}</> : h.error || "Not measured"}
        </>}
      />
      <Stat
        label="Disk" icon={HardDrive} tone={toneOf(diskStatus)} value={fullest ? fmtBytes(fullest.available) : "—"}
        help="Free space on the fullest disk the server writes to."
        sub={fullest ? <>
          <Meter value={fullest.used_percent} tone={TONE[fullest.status]} className="mb-1.5" />
          free of {fmtBytes(fullest.total)} · {fullest.roles.map((r) => ROLE[r] ?? r).join(", ")}
        </> : "Not measured"}
      />
      <Stat
        label="Database" icon={Database} tone={toneOf(dbStatus)} value={db.size !== null ? fmtBytes(db.size) : "—"}
        sub={db.error ? <span className="text-red-700">Not answering</span> : <>
          <Meter value={db.connections !== null && db.max_connections ? (db.connections * 100) / db.max_connections : 0} className="mb-1.5" />
          {db.connections ?? "—"} of {db.max_connections ?? "—"} connections{db.ping_ms !== null && <> · answers in {fmtMs(db.ping_ms)}</>}
        </>}
      />
    </div>
  );
}

function History({ data }: { data: ServerHealth }) {
  const docker = data.server.container;
  const series = useMemo(() => {
    const pick = (key: "cpu" | "memory" | "container_cpu" | "container_memory"): Point[] =>
      data.history.flatMap((p) => (typeof p[key] === "number" ? [{ t: Date.parse(p.t), v: p[key] as number }] : []));
    return { cpu: pick("cpu"), mem: pick("memory"), ccpu: pick("container_cpu"), cmem: pick("container_memory") };
  }, [data.history]);
  const charts: [string, Point[]][] = [
    [docker ? "Docker host CPU" : "CPU", series.cpu],
    [docker ? "Docker host memory" : "Memory", series.mem],
  ];
  if (series.ccpu.length) charts.push([data.container?.cpu_limit ? "Container CPU, of its limit" : "Container CPU, of the host's", series.ccpu]);
  if (series.cmem.length) charts.push(["Container memory, of its limit", series.cmem]);
  return (
    <Card title="Last hour" help="Read every 15 seconds and kept in the server's memory, so the history starts again when the server restarts.">
      <div className={cx("grid gap-x-6 gap-y-5", { 2: "lg:grid-cols-2", 3: "lg:grid-cols-3", 4: "lg:grid-cols-2 2xl:grid-cols-4" }[charts.length])}>
        {charts.map(([label, points]) => <PercentChart key={label} label={label} points={points} hours={1} />)}
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------- details

function Disks({ data }: { data: ServerHealth }) {
  const db = data.database;
  const dbMeasured = data.disks.some((d) => d.roles.includes("database"));
  let dbNote: ReactNode = null;
  if (!dbMeasured && !db.error) {
    dbNote = !db.local ? (
      <>Postgres runs {data.server.container ? <>in its own container (<code>{db.host}</code>)</> : <>on <code>{db.host}</code></>}, so its disk is not measured here.
        {data.server.container && <> In the standard Docker Compose install, its volume is on the same Docker host disk as the data folder's.</>}</>
    ) : (
      <>Postgres runs on this machine but does not say where it keeps its files (that needs a superuser), so its disk is not measured.</>
    );
  }
  return (
    <Card title="Disks" help="Each disk the server writes to, once: folders on the same disk share a row.">
      <ul className="space-y-4">
        {data.disks.map((d) => (
          <li key={d.paths.join("|")}>
            <div className="flex flex-wrap items-baseline justify-between gap-x-3 text-sm">
              <span className="font-medium text-ink-900">{d.roles.map((r) => ROLE[r] ?? r).join(", ")}</span>
              {d.error ? <span className="text-amber-700">Not measured</span> : (
                <span className="text-ink-700 tabular-nums"><strong className="font-semibold text-ink-900">{fmtBytes(d.available)}</strong> free of {fmtBytes(d.total)}</span>
              )}
            </div>
            {!d.error && <Meter value={d.used_percent} tone={TONE[d.status]} className="mt-1.5 h-2" />}
            <p className="mt-1 text-[12px] break-all text-ink-500">{d.paths.join(" · ")}{d.error && <> · {d.error}</>}</p>
          </li>
        ))}
      </ul>
      {(dbNote || data.update_backup_need !== null) && (
        <div className="mt-4 space-y-1.5 border-t border-ink-100 pt-3 text-[13px] text-ink-600">
          {dbNote && <p>{dbNote}</p>}
          {data.update_backup_need !== null && (
            <p>An update needs about <strong className="text-ink-800">{fmtBytes(data.update_backup_need)}</strong> free for its backup: the database, the data folder, and 1 GB.</p>
          )}
        </div>
      )}
    </Card>
  );
}

function DataFolder({ data }: { data: ServerHealth }) {
  const scope = useScope();
  const f = data.data_folder;
  const biggest = f?.items[0]?.bytes ?? 0;
  return (
    <Card
      title="Data folder"
      help="Uploaded files, agent builds, and the file library. Measured at most every 10 minutes."
      actions={f && !f.error ? <span className="text-[12px] text-ink-500">Measured {timeAgo(f.measured_at)}</span> : undefined}
    >
      {!f ? <p className="text-sm text-ink-500">Measuring…</p> : f.error ? <ErrorNote error={new Error(f.error)} /> : (
        <>
          <p className="mb-3 text-[13px] text-ink-600">
            <strong className="text-ink-900">{fmtBytes(f.bytes)}</strong> in {f.files.toLocaleString()} files · <code className="break-all">{f.path}</code>
          </p>
          {f.items.length === 0 ? <p className="text-sm text-ink-500">Empty.</p> : (
            <ul className="space-y-2.5">
              {f.items.map((it) => {
                const [label, to] = FOLDERS[it.name] ?? [it.name];
                return (
                  <li key={it.name || "(files)"}>
                    <div className="flex items-baseline justify-between gap-3 text-[13px]">
                      <span className="min-w-0 truncate">
                        {to ? <Link to={scope.to(to)} className="font-medium text-brand-700 hover:underline">{label}</Link> : <span className="font-medium text-ink-800">{label}</span>}
                        {it.name && FOLDERS[it.name] && <span className="ml-1.5 text-ink-400">{it.name}/</span>}
                      </span>
                      <span className="shrink-0 text-ink-700 tabular-nums">{fmtBytes(it.bytes)} <span className="text-ink-400">· {it.files.toLocaleString()} files</span></span>
                    </div>
                    <Meter value={biggest ? (it.bytes * 100) / biggest : 0} tone="blue" className="mt-1" />
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
    </Card>
  );
}

function DatabaseCard({ data }: { data: ServerHealth }) {
  const scope = useScope();
  const db = data.database;
  return (
    <Card title="Database" actions={<Link to={scope.to(RETENTION)} className="text-[13px] font-medium text-brand-700 hover:underline">Data retention</Link>}>
      {db.error && <ErrorNote error={new Error(db.error)} className="mb-3" />}
      <DL items={[
        ["Postgres", db.version || null],
        ["Database", <span key="db"><code>{db.name}</code> on <code>{db.host || "a local socket"}</code></span>],
        ["Size", db.size !== null ? fmtBytes(db.size) : null],
        ["Connections", db.connections !== null ? `${db.connections} of ${db.max_connections} (the whole Postgres server)` : null],
        ["This server's pool", `${db.pool.in_use} in use, ${db.pool.idle} idle, at most ${db.pool.max}${db.pool.waits ? ` · waited for a free one ${db.pool.waits.toLocaleString()} times` : ""}`],
        ["Answers in", db.ping_ms !== null ? fmtMs(db.ping_ms) : null],
      ]} />
      {db.largest_tables && db.largest_tables.length > 0 && (
        <div className="mt-4">
          <p className="mb-1.5 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">Largest tables</p>
          <table className="w-full text-[13px]">
            <tbody className="divide-y divide-ink-100">
              {db.largest_tables.map((t) => (
                <tr key={t.name}>
                  <td className="py-1 pr-3"><code className="text-ink-800">{t.name}</code></td>
                  <td className="py-1 pr-3 text-right text-ink-500 tabular-nums">{t.rows !== null ? `about ${t.rows.toLocaleString()} rows` : ""}</td>
                  <td className="py-1 text-right text-ink-800 tabular-nums">{fmtBytes(t.bytes)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function ServerCard({ data }: { data: ServerHealth }) {
  const s = data.server;
  return (
    <Card title="IT-Kajigger server">
      <DL items={[
        ["Version", <span key="v">{s.version}{s.commit && <span className="ml-1.5 text-ink-400">{s.commit.slice(0, 12)}</span>}</span>],
        ["Runs", s.container ? `In a Docker container (${s.os}/${s.arch})` : `Directly on ${s.os}/${s.arch}`],
        ["Started", <span key="st">{fmtDateTime(s.started_at)} <span className="text-ink-400">· up {fmtDuration(s.uptime_seconds)}</span></span>],
        ["Memory", <span key="m">{fmtBytes(s.memory_rss ?? s.go_memory)} <span className="text-ink-400">· {s.memory_rss !== null ? `Go runtime ${fmtBytes(s.go_memory)}` : "held by the Go runtime"}</span></span>],
        ["Background work", s.workers ? "On" : <Badge key="w" tone="yellow" dot>Off (KAJIGGER_WORKERS=off)</Badge>],
        ["Host name", s.hostname],
        ["Go", `${s.go_version} · ${s.goroutines.toLocaleString()} goroutines`],
      ]} />
    </Card>
  );
}

function HostCard({ data }: { data: ServerHealth }) {
  const h = data.host;
  const docker = data.server.container;
  return (
    <Card
      title={docker ? "Docker host" : "This machine"}
      help={docker ? "Docker does not separate these figures, so they are the whole machine's: Postgres and anything else running there included." : undefined}
    >
      {h.error && <p className="mb-3 text-[13px] text-amber-800">Not measured: {h.error}</p>}
      <DL items={[
        ["CPUs", `${h.cpus}${h.cpu_percent !== null ? ` · ${pct(h.cpu_percent)} in use` : ""}`],
        ["Load average", h.load ? `${h.load.map((l) => l.toFixed(2)).join(", ")} (1, 5, 15 minutes)` : null],
        ["Memory", h.memory_total ? `${fmtBytes(h.memory_available)} available of ${fmtBytes(h.memory_total)}` : null],
        ["Swap", h.swap_total ? `${fmtBytes(h.swap_used)} used of ${fmtBytes(h.swap_total)}` : data.server.os === "linux" ? "None" : null],
        ["Up", h.uptime_seconds !== null ? fmtDuration(h.uptime_seconds) : null],
      ]} />
    </Card>
  );
}

function ContainerCard({ data }: { data: ServerHealth }) {
  const c = data.container!;
  const cpus = (n: number) => `${Number(n.toFixed(2))} ${n === 1 ? "CPU" : "CPUs"}`;
  return (
    <Card title="IT-Kajigger container" help="What Docker gives this server's container. Postgres runs in a container of its own.">
      <DL items={[
        ["Memory", c.memory_limit !== null
          ? `${fmtBytes(c.memory_used)} used of its ${fmtBytes(c.memory_limit)} limit (${pct(c.memory_percent)})`
          : `${fmtBytes(c.memory_used)} used · no limit, it can use all of the host's memory`],
        ["CPU limit", c.cpu_limit !== null ? cpus(c.cpu_limit) : "None, it can use all of the host's CPUs"],
        ["CPU in use", c.cpu_percent !== null ? `${pct(c.cpu_percent)} ${c.cpu_limit !== null ? "of its limit" : "of the host's CPUs"}` : null],
        ["Control groups", `cgroup v${c.cgroup}`],
      ]} />
    </Card>
  );
}
