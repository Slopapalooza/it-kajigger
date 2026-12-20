// Administration > Server updates: the running version, new releases, one-click update with live progress,
// maintenance mode, the updater and its backups, and the update history, where each update opens with its steps and
// log (docs/self-update.md). Administrators only.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { CheckCircle2, Circle, CloudDownload, ExternalLink, History, Loader2, RefreshCw, Undo2, Wrench, XCircle } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Markdown } from "@/components/markdown";
import { Pager } from "@/components/table";
import { Badge, Button, Card, cx, DL, Drawer, EmptyState, ErrorNote, Field, Input, Loading, PageHeader, Select, Switch, useFeedback, type Tone } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtBytes, fmtDateTime, httpUrl, timeAgo } from "@/lib/format";
import { useInvalidate, useScope } from "@/lib/scope";
import { Link } from "react-router";
import { AdminOnly } from "../shared";
import { RestoreModal } from "./restore";

type Channel = "stable" | "beta" | "alpha";
type Step = { step: string; state: "running" | "done" | "failed" | "skipped"; started_at: string; finished_at?: string; message?: string };
type RunStatus = {
  state: string; error?: string; steps: Step[]; log: { at: string; text: string }[]; backup_dir?: string; backup_size?: number;
  source?: string; backup_version?: string; requested_from?: string;
};
export type UpdateRun = {
  id: string; kind?: "update" | "restore" | "rollback"; backup_name?: string; source?: string; backup_version?: string;
  from_version: string; to_version: string; state: string; notes_url: string; requested_by_name: string;
  started_at: string; install_at: string | null; finished_at: string | null; error: string; backup_dir: string;
  status?: RunStatus | null; agent_import?: { component: string; version: string; error?: string; skipped?: string; release_id?: number }[] | null;
};
type Backup = { name: string; path: string; created_at: string; from: string; to: string; size: number; kind?: string; run_id?: string };
export type Maintenance = { reason: string; started_at: string; started_by: string; ends_at: string; run_id?: string };
export type UpdateStatus = {
  version: string; commit: string; release_build: boolean; key_configured: boolean;
  config: { enabled: boolean; channel: Channel; repo: string; keep_backups: number };
  has_token: boolean; checked_at: string | null; check_error: string;
  latest?: { version: string; name: string; notes_url: string; notes: string; published_at: string; prerelease: boolean; min_from?: string; agent_builds: number; schema?: string };
  available: boolean; can_update: boolean; blocked_reason: string;
  updater: { ok: boolean; problem: string; version?: string; updated_at?: string; host_dir?: string; image?: string; backups?: Backup[] };
  run: UpdateRun | null; maintenance: Maintenance | null;
};

/** A History row's "What": the versions it moved between, or for a server set up from a backup on its first-run page,
 * the backup's version (the server kept its own). */
function historyLabel(r: UpdateRun) {
  if (r.kind === "restore" && r.source === "first_run") return r.backup_version ? `New server from a ${r.backup_version} backup` : "New server from a backup";
  if (r.kind === "restore") return `Restore ${r.from_version} → ${r.to_version}`;
  if (r.kind === "rollback") return `Roll back ${r.from_version} → ${r.to_version}`;
  return `${r.from_version} → ${r.to_version}`;
}

const TERMINAL = new Set(["succeeded", "failed", "rolled_back", "rollback_failed", "canceled"]);

const STATE: Record<string, [string, Tone]> = {
  requested: ["Waiting for the updater", "blue"],
  received: ["Preparing", "blue"],
  preparing: ["Preparing", "blue"],
  prepared: ["Ready to install", "blue"],
  installing: ["Installing", "yellow"],
  verifying: ["Checking the new version", "yellow"],
  rolling_back: ["Rolling back", "red"],
  succeeded: ["Updated", "green"],
  failed: ["Failed, nothing changed", "red"],
  rolled_back: ["Failed, rolled back", "red"],
  rollback_failed: ["Rollback failed", "red"],
  canceled: ["Canceled", "gray"],
};

const STEPS: [string, string][] = [
  ["verify", "Verify the release"],
  ["space", "Check free space"],
  ["download", "Download"],
  ["backup", "Back up"],
  ["install", "Install"],
  ["health", "Check the new version"],
  ["rollback", "Roll back"],
  ["cleanup", "Clean up"],
];

// A restore (or a roll back, which restores an update's backup) runs the same steps for other ends.
const RESTORE_STEPS: [string, string][] = [
  ["unpack", "Unpack the archive"],
  ["verify", "Check the backup"],
  ["space", "Check free space"],
  ["download", "Get the server image"],
  ["backup", "Back up the server as it is"],
  ["install", "Restore"],
  ["health", "Check the restored server"],
  ["rollback", "Put the server back"],
  ["cleanup", "Clean up"],
];

const RESTORE_STATE: Record<string, [string, Tone]> = {
  prepared: ["Ready to restore", "blue"],
  installing: ["Restoring", "yellow"],
  verifying: ["Checking the restored server", "yellow"],
  rolling_back: ["Putting the server back", "red"],
  succeeded: ["Restored", "green"],
  rolled_back: ["Failed, put back", "red"],
  rollback_failed: ["Putting back failed", "red"],
};

const isRestore = (run: UpdateRun) => !!run.kind && run.kind !== "update";

/** A run's state as a label and tone. */
function runState(run: UpdateRun): [string, Tone] {
  return (isRestore(run) && RESTORE_STATE[run.state]) || STATE[run.state] || [run.state, "gray"];
}

/** What a run did, in a few words: "Update 0.1.18 → 0.1.19", "Roll back 0.1.19 → 0.1.18", "Restore of …". */
export function runTitle(run: UpdateRun): string {
  if (run.kind === "rollback") return `Roll back ${run.from_version} → ${run.to_version}`;
  if (run.kind === "restore") return `Restore of the backup ${run.backup_name ?? ""}`.trim();
  return `Update ${run.from_version} → ${run.to_version}`;
}

export function useUpdateStatus(poll: boolean) {
  return useQuery({
    queryKey: ["system-update"],
    queryFn: () => api.get<UpdateStatus>("/system/update"),
    refetchInterval: (q) => {
      const run = q.state.data?.run;
      if (run && !TERMINAL.has(run.state)) return 2000;
      return poll ? 30_000 : false;
    },
    retry: true,
    retryDelay: 2000,
  });
}

export default function Updates() {
  return <AdminOnly><UpdatesPage /></AdminOnly>;
}

function UpdatesPage() {
  const { data, error, isLoading, refetch } = useUpdateStatus(true);
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const [busy, setBusy] = useState<"" | "check" | "start">("");
  const [actionError, setActionError] = useState<unknown>(null);
  // The version this page's code came from: after an update, the browser still runs the old interface.
  const loaded = useRef<string | null>(null);
  useEffect(() => {
    if (data && loaded.current === null) loaded.current = data.version;
  }, [data]);
  // The maintenance banner reads the sign-in status; refresh it as soon as this page sees a change.
  const maintOn = !!data?.maintenance;
  const runState = data?.run?.state;
  useEffect(() => {
    invalidate("auth-status");
  }, [maintOn, runState]); // eslint-disable-line react-hooks/exhaustive-deps
  // An update's progress shows only while it runs. One this page watched stays until the page is left, so its result
  // is seen; past updates open from History.
  const run = data?.run ?? null;
  const active = !!run && !TERMINAL.has(run.state);
  const [watched, setWatched] = useState<string | null>(null);
  useEffect(() => {
    if (run && active) setWatched(run.id);
  }, [run?.id, active]); // eslint-disable-line react-hooks/exhaustive-deps

  if (isLoading) return <Loading />;
  if (!data) return <ErrorNote error={error} />;

  const checkNow = async () => {
    setBusy("check");
    setActionError(null);
    try {
      const st = await api.post<UpdateStatus>("/system/update/check");
      if (st.check_error) toast(st.check_error, "error");
      else toast(st.available ? `IT-Kajigger ${st.latest?.version} is available` : "This server is up to date");
      await refetch();
    } catch (e) {
      setActionError(e);
    } finally {
      setBusy("");
    }
  };
  const start = async () => {
    const l = data.latest!;
    const ok = await confirm({
      title: `Update to ${l.version}?`,
      confirmLabel: "Update now",
      message: (
        <div className="space-y-2">
          <p>The updater downloads and checks the release first; the site keeps working meanwhile. Then IT-Kajigger goes into <strong>maintenance mode</strong>: nothing can be changed, background work pauses, and agents wait (their results are kept). A backup is taken, the new version starts, and its database changes are applied.</p>
          <p>Usually a few minutes. If anything fails, the backup is restored and {data.version} comes back by itself.</p>
          <p className="text-ink-500">Webhooks and emailed reports that arrive during maintenance may be refused; senders that retry (such as Stripe) deliver them later.</p>
        </div>
      ),
    });
    if (!ok) return;
    setBusy("start");
    setActionError(null);
    try {
      await api.post("/system/update/start", { version: l.version });
      await refetch();
    } catch (e) {
      setActionError(e);
    } finally {
      setBusy("");
    }
  };

  const stale = loaded.current !== null && loaded.current !== data.version;
  return (
    <div className="space-y-4">
      <PageHeader
        icon={CloudDownload}
        title="Server updates"
        subtitle={<>This server runs IT-Kajigger <strong>{data.version}</strong>{data.checked_at && <> · checked for releases {timeAgo(data.checked_at)}</>}</>}
        actions={<Button icon={RefreshCw} loading={busy === "check"} disabled={active} onClick={() => void checkNow()}>Check now</Button>}
      />
      {stale && (
        <div className="flex items-center gap-3 rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900">
          <CheckCircle2 className="size-5 shrink-0" />
          <span className="flex-1">The server now runs {data.version}. Reload to use its interface.</span>
          <Button variant="primary" onClick={() => window.location.reload()}>Reload</Button>
        </div>
      )}
      <ErrorNote error={actionError} />

      {run && (active || run.id === watched) && (
        <RunCard run={run} onChanged={() => { void refetch(); invalidate("auth-status"); }} />
      )}

      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0 space-y-4">
          <ReleaseCard data={data} busy={busy === "start"} onStart={() => void start()} active={active} />
          <HistoryCard />
        </div>
        <div className="min-w-0 space-y-4">
          <MaintenanceCard maintenance={data.maintenance} updating={active} onChanged={() => { void refetch(); invalidate("auth-status"); }} />
          <UpdaterCard data={data} />
          <SettingsCard data={data} onSaved={() => void refetch()} />
        </div>
      </div>
    </div>
  );
}

function ReleaseCard({ data, busy, onStart, active }: { data: UpdateStatus; busy: boolean; onStart: () => void; active: boolean }) {
  const l = data.latest;
  const [notes, setNotes] = useState(false);
  let badge: [string, Tone] = ["Up to date", "green"];
  if (!data.release_build) badge = ["Development build", "gray"];
  else if (data.available) badge = ["Update available", "blue"];
  else if (!l) badge = ["No release found", "gray"];
  return (
    <Card title="Release" actions={<Badge tone={badge[1]} dot>{badge[0]}</Badge>}>
      {data.check_error && <p className="mb-3 rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">Last check: {data.check_error}</p>}
      {!l ? (
        <p className="text-sm text-ink-600">
          {data.config.enabled ? "No release has been found yet. " : "The daily check is off. "}
          Use <strong>Check now</strong> to look for releases of {data.config.repo}.
        </p>
      ) : (
        <div className="space-y-3">
          <DL items={[
            ["Newest release", <span key="v" className="font-medium">{l.version}{l.prerelease && <Badge tone="purple" className="ml-2">pre-release</Badge>}</span>],
            ["Published", fmtDateTime(l.published_at)],
            ["Running here", data.version],
            ["Agent builds included", l.agent_builds ? `${l.agent_builds} (imported after the update, not rolled out)` : "none"],
          ]} />
          <div className="flex flex-wrap items-center gap-2">
            {data.available && (
              <Button variant="primary" icon={CloudDownload} loading={busy} disabled={!data.can_update || active} onClick={onStart}>Update to {l.version}</Button>
            )}
            {httpUrl(l.notes_url) && <a href={httpUrl(l.notes_url)!} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sm font-medium text-brand-700 hover:underline">Release notes <ExternalLink className="size-3.5" /></a>}
            {l.notes && <Button variant="ghost" size="sm" onClick={() => setNotes(!notes)}>{notes ? "Hide notes" : "Show notes here"}</Button>}
          </div>
          {data.available && data.blocked_reason && !active && <p className="rounded-md bg-ink-50 px-3 py-2 text-[13px] text-ink-700">{data.blocked_reason}</p>}
          {notes && <div className="max-h-96 overflow-y-auto rounded-md border border-ink-100 p-3"><Markdown>{l.notes}</Markdown></div>}
        </div>
      )}
    </Card>
  );
}

function stepIcon(s?: Step) {
  if (!s) return <Circle className="size-4 text-ink-300" />;
  if (s.state === "running") return <Loader2 className="size-4 animate-spin text-brand-600" />;
  if (s.state === "failed") return <XCircle className="size-4 text-red-600" />;
  return <CheckCircle2 className="size-4 text-emerald-600" />;
}

export function RunCard({ run, onChanged }: { run: UpdateRun; onChanged: () => void }) {
  const { confirm, toast } = useFeedback();
  const [canceling, setCanceling] = useState(false);
  const active = !TERMINAL.has(run.state);
  const [label, tone] = runState(run);
  const noun = run.kind === "rollback" ? "roll back" : isRestore(run) ? "restore" : "update";
  const cancel = async () => {
    if (!(await confirm({ title: `Cancel this ${noun}?`, message: "Nothing has been changed yet.", confirmLabel: `Cancel ${noun}`, danger: true }))) return;
    setCanceling(true);
    try {
      await api.post(`/system/update/runs/${run.id}/cancel`);
      toast(isRestore(run) ? "Canceled" : "Update canceled");
      onChanged();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setCanceling(false);
    }
  };
  return (
    <Card
      title={<span className="flex items-center gap-2">{runTitle(run)} <Badge tone={tone} dot>{label}</Badge></span>}
      actions={active && !run.install_at ? <Button size="sm" loading={canceling} onClick={() => void cancel()}>Cancel</Button> : undefined}
    >
      <RunDetails run={run} />
    </Card>
  );
}

/** An update's steps, notes and log: on the page while it runs, and from History afterwards (stacked, in a panel). */
function RunDetails({ run, stacked = false }: { run: UpdateRun; stacked?: boolean }) {
  const st = run.status;
  const byStep = new Map((st?.steps ?? []).map((s) => [s.step, s]));
  // A restore on the first-run page unpacks an archive and runs on the image the server has: no download.
  const firstRun = st?.source === "first_run";
  const shown = (isRestore(run) ? RESTORE_STEPS : STEPS).filter(([k]) =>
    k === "rollback" || k === "unpack" ? byStep.has(k) : k === "download" ? !firstRun : true);
  const logRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight });
  }, [st?.log?.length]);
  return (
    <div className={stacked ? "space-y-4" : "grid gap-4 md:grid-cols-[260px_minmax(0,1fr)]"}>
      <ol className={stacked ? "grid gap-2 sm:grid-cols-2" : "space-y-2"}>
        {shown.map(([k, text]) => {
          const s = byStep.get(k);
          return (
            <li key={k} className="flex items-start gap-2 text-sm">
              <span className="mt-0.5">{stepIcon(s)}</span>
              <span className="min-w-0">
                <span className={cx(s ? "text-ink-900" : "text-ink-400")}>{text}</span>
                {s?.message && <span className="block truncate text-[12px] text-ink-500" title={s.message}>{s.message}</span>}
              </span>
            </li>
          );
        })}
      </ol>
      <div className="min-w-0 space-y-2">
        {run.state === "requested" && <p className="text-sm text-ink-600">Waiting for the updater to pick up the request…</p>}
        {(run.state === "installing" || run.state === "verifying" || run.state === "rolling_back") && (
          <p className="rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">Maintenance mode is on. The server restarts during this step; this page keeps checking and catches up when it is back.</p>
        )}
        {run.error && <p className={cx("rounded-md px-3 py-2 text-[13px]", run.state === "canceled" ? "bg-ink-50 text-ink-700" : "bg-red-50 text-red-800")}>{run.error}</p>}
        {isRestore(run) && run.state === "succeeded" && (firstRun ? (
          <p className="text-[13px] text-ink-600">This server was set up from the backup {run.backup_name} (version {st?.backup_version || "unknown"}) on its first-run page{st?.requested_from ? `, used from ${st.requested_from}` : ""}.</p>
        ) : (
          <p className="text-[13px] text-ink-600">The server now runs the backup {run.backup_name} (version {run.to_version}). The backup taken first, below, undoes it.</p>
        ))}
        {run.backup_dir && <p className="text-[13px] text-ink-600">{isRestore(run) ? "Backup of the server as it was" : "Backup"} on the Docker host: <code className="rounded bg-ink-100 px-1">{run.backup_dir}</code>{st?.backup_size ? ` (${fmtBytes(st.backup_size)})` : ""}</p>}
        {run.agent_import && run.agent_import.length > 0 && (
          <p className="text-[13px] text-ink-600">Agent builds: {run.agent_import.map((a) => `${a.component} ${a.version} ${a.error ? `failed (${a.error})` : a.skipped ? "already here" : "imported, not rolled out"}`).join("; ")}</p>
        )}
        <div ref={logRef} className={cx("overflow-y-auto rounded-md bg-ink-900 p-2.5 font-mono text-[12px] leading-relaxed [overflow-wrap:anywhere] text-ink-100", stacked ? "max-h-[50vh]" : "max-h-64")}>
          {(st?.log ?? []).length === 0 ? <span className="text-ink-400">No output yet.</span> : st!.log.map((l, i) => (
            <div key={i}><span className="text-ink-400">{new Date(l.at).toLocaleTimeString()}</span> {l.text}</div>
          ))}
        </div>
        <p className="text-[12px] text-ink-500">Started by {run.requested_by_name || "an administrator"} {timeAgo(run.started_at)}{run.finished_at && <> · finished {fmtDateTime(run.finished_at)}</>}</p>
      </div>
    </div>
  );
}

/** One update from History, with the steps and log the page showed while it ran. */
function RunDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const { data: run, error, isLoading } = useQuery({
    queryKey: ["system-update-run", id],
    queryFn: () => api.get<UpdateRun>(`/system/update/runs/${id}`),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && !TERMINAL.has(q.state.data.state) ? 2000 : false),
  });
  const { data: status, refetch } = useUpdateStatus(false);
  const invalidate = useInvalidate();
  const [rolling, setRolling] = useState(false);
  const [label, tone] = run ? runState(run) : ["", "gray" as Tone];
  // An update that succeeded can be rolled back while the server still runs its version and its backup is kept.
  const backup = run && run.state === "succeeded" && !isRestore(run) && status?.version === run.to_version
    ? status.updater.backups?.find((b) => b.run_id === run.id) : undefined;
  const busy = !!status?.run && !TERMINAL.has(status.run.state);
  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      width="max-w-3xl"
      title={run ? runTitle(run) : "Update"}
      subtitle={run && <span className="flex items-center gap-2"><Badge tone={tone} dot>{label}</Badge>{fmtDateTime(run.started_at)}</span>}
      footer={backup && run ? (
        <Button variant="danger" icon={Undo2} disabled={busy} onClick={() => setRolling(true)}>Roll back to {run.from_version}…</Button>
      ) : undefined}
    >
      {isLoading ? <Loading /> : run ? <RunDetails run={run} stacked /> : <ErrorNote error={error} />}
      {backup && run && (
        <RestoreModal name={rolling ? backup.name : null} rollbackOf={run.id} onClose={() => setRolling(false)}
          onStarted={() => { setRolling(false); onClose(); void refetch(); invalidate("system-update-runs"); invalidate("auth-status"); }} />
      )}
    </Drawer>
  );
}

function MaintenanceCard({ maintenance, updating, onChanged }: { maintenance: Maintenance | null; updating: boolean; onChanged: () => void }) {
  const { toast, confirm } = useFeedback();
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState(30);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const startMaint = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      await api.post("/system/maintenance", { reason: reason.trim(), minutes });
      toast("Maintenance mode is on");
      setReason("");
      onChanged();
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  };
  const end = async (force = false) => {
    if (force && !(await confirm({ title: "End maintenance mode anyway?", danger: true, confirmLabel: "End it",
      message: "An update holds maintenance mode. End it only if the update is stuck: changes made now are lost if the update rolls back afterwards." }))) return;
    setBusy(true);
    setErr(null);
    try {
      await api.del("/system/maintenance", force ? { force: 1 } : undefined);
      toast("Maintenance mode is off");
      onChanged();
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title={<span className="flex items-center gap-2"><Wrench className="size-4 text-ink-500" />Maintenance mode</span>}
      actions={maintenance ? <Badge tone="yellow" dot>On</Badge> : <Badge tone="gray">Off</Badge>}>
      {maintenance ? (
        <div className="space-y-3 text-sm">
          <p className="text-ink-800">{maintenance.reason}</p>
          <DL items={[["Started", `${fmtDateTime(maintenance.started_at)} by ${maintenance.started_by || "an administrator"}`], ["Ends by", fmtDateTime(maintenance.ends_at)]]} />
          <ErrorNote error={err} />
          {maintenance.run_id && updating
            ? <Button variant="ghost" size="sm" loading={busy} onClick={() => void end(true)}>End anyway…</Button>
            : <Button loading={busy} onClick={() => void end()}>End maintenance mode</Button>}
        </div>
      ) : (
        <form onSubmit={startMaint} className="space-y-3">
          <p className="text-[13px] text-ink-600">Pauses all changes, background work, and agent connections, for example while you restore a backup or move the server. Reads keep working. It ends by itself at the end of the time you pick.</p>
          <Field label="Reason (everyone sees it)" required><Input value={reason} maxLength={300} placeholder="Moving the server to new hardware" onChange={(e) => setReason(e.target.value)} /></Field>
          <Field label="For at most">
            <Select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
              {[[15, "15 minutes"], [30, "30 minutes"], [60, "1 hour"], [120, "2 hours"], [240, "4 hours"], [480, "8 hours"]].map(([v, t]) => <option key={v} value={v}>{t}</option>)}
            </Select>
          </Field>
          <ErrorNote error={err} />
          <Button type="submit" loading={busy} disabled={!reason.trim()}>Start maintenance mode</Button>
        </form>
      )}
    </Card>
  );
}

function UpdaterCard({ data }: { data: UpdateStatus }) {
  const u = data.updater;
  return (
    <Card title="Updater" actions={u.ok ? <Badge tone="green" dot>Ready</Badge> : <Badge tone="yellow" dot>Not ready</Badge>}>
      <div className="space-y-3 text-sm">
        {u.problem && <p className="rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">{u.problem}</p>}
        {u.updated_at && (
          <DL items={[
            ["Updater version", u.version ?? "?"],
            ["Last report", timeAgo(u.updated_at)],
            ["Deployment folder", <code key="d" className="text-[12px] break-all">{u.host_dir}</code>],
            ["Server image", <code key="i" className="text-[12px] break-all">{u.image || "not set"}</code>],
          ]} />
        )}
        <BackupsSummary backups={u.backups ?? []} />
      </div>
    </Card>
  );
}

/** The update backups, in short: every backup is listed and managed on the Server backups page. */
function BackupsSummary({ backups }: { backups: Backup[] }) {
  const scope = useScope();
  const updates = backups.filter((b) => (b.kind ?? "update") === "update");
  const last = updates[0];
  return (
    <div>
      <p className="mb-1 text-[13px] font-medium text-ink-800">Backups</p>
      <p className="text-[13px] text-ink-600">
        {last ? <>The last update backup is from {fmtDateTime(last.created_at)} ({last.from} → {last.to}, {fmtBytes(last.size)}). </> : <>A backup is taken before every update. </>}
        Every backup is on the <Link to={scope.to("/admin/server-backups")} className="font-medium text-brand-700 hover:underline">Server backups</Link> page.
      </p>
    </div>
  );
}

function SettingsCard({ data, onSaved }: { data: UpdateStatus; onSaved: () => void }) {
  const { toast } = useFeedback();
  const [cfg, setCfg] = useState(data.config);
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  // Take the server's settings again only when they change, not on every refresh (it would undo typing).
  const serverCfg = JSON.stringify(data.config);
  useEffect(() => setCfg(JSON.parse(serverCfg)), [serverCfg]);
  const save = async (extra: { token?: string } = {}) => {
    setBusy(true);
    setErr(null);
    try {
      await api.put("/system/update/config", { ...cfg, ...extra });
      toast("Update settings saved");
      setToken("");
      onSaved();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const dirty = JSON.stringify(cfg) !== JSON.stringify(data.config) || !!token.trim();
  return (
    <Card title="Update settings">
      <div className="space-y-3.5">
        <Switch checked={cfg.enabled} onChange={(v) => setCfg({ ...cfg, enabled: v })} label={cfg.channel === "alpha" ? "Check for new releases every hour" : "Check for new releases every day"} />
        <Field label="Releases" help="Beta releases are release candidates. Alpha releases are test builds that can come several times a day and are the least tested: use alpha on a test server, not one technicians rely on.">
          <Select value={cfg.channel} onChange={(e) => setCfg({ ...cfg, channel: e.target.value as Channel })}>
            <option value="stable">Stable releases only</option>
            <option value="beta">Stable and beta</option>
            <option value="alpha">Stable, beta, and alpha</option>
          </Select>
        </Field>
        <Field label="Update backups to keep" help="The updater backs up the database and data folder on the Docker host before each update, and deletes the oldest backups beyond this number."><Input type="number" min={1} max={50} value={cfg.keep_backups} onChange={(e) => setCfg({ ...cfg, keep_backups: Number(e.target.value) })} /></Field>
        <Field label="GitHub repository"><Input value={cfg.repo} onChange={(e) => setCfg({ ...cfg, repo: e.target.value })} /></Field>
        <Field label="GitHub token" hint={data.has_token
          ? "A token is stored (sealed). It is used for the release check and, for images on ghcr.io, the download."
          : "Only needed while the repository is private: a read-only token that can read its releases and packages."}>
          <div className="flex gap-2">
            <Input type="password" autoComplete="off" value={token} placeholder={data.has_token ? "•••••••• (stored)" : "ghp_…"} onChange={(e) => setToken(e.target.value)} />
            {data.has_token && <Button variant="ghost" disabled={busy} onClick={() => void save({ token: "" })}>Remove</Button>}
          </div>
        </Field>
        <ErrorNote error={err} />
        <div className="flex justify-end border-t border-ink-100 pt-3.5">
          <Button variant="primary" loading={busy} disabled={!dirty} onClick={() => void save(token.trim() ? { token: token.trim() } : {})}>Save</Button>
        </div>
      </div>
    </Card>
  );
}

const HISTORY_PAGE = 10;

function HistoryCard() {
  const [page, setPage] = useState(0);
  const { data } = useQuery({
    queryKey: ["system-update-runs", page],
    queryFn: () => api.get<List<UpdateRun>>("/system/update/runs", { limit: HISTORY_PAGE, offset: page * HISTORY_PAGE }),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  });
  const items = data?.items ?? [];
  const [opened, setOpened] = useState<string | null>(null);
  return (
    <Card title={<span className="flex items-center gap-2"><History className="size-4 text-ink-500" />History</span>} pad={items.length === 0}>
      {items.length === 0 ? <EmptyState title="No updates or restores yet" /> : (
        <div className="overflow-x-auto"><table className="w-full text-sm">
          <thead>
            <tr className="border-b border-ink-100 bg-ink-50/60 text-left text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
              <th className="px-4 py-2">Started</th><th className="px-2 py-2">What</th><th className="px-2 py-2">Result</th><th className="px-4 py-2 max-sm:hidden">By</th>
            </tr>
          </thead>
          <tbody>
            {items.map((r) => {
              const [label, tone] = runState(r);
              return (
                <tr key={r.id} onClick={() => setOpened(r.id)} className="cursor-pointer border-b border-ink-50 align-top last:border-0 hover:bg-ink-50">
                  <td className="px-4 py-2 whitespace-nowrap text-ink-700">{fmtDateTime(r.started_at)}</td>
                  <td className="px-2 py-2 whitespace-nowrap">
                    <button type="button" className="font-medium text-brand-700 hover:underline" onClick={(e) => { e.stopPropagation(); setOpened(r.id); }}>
                      {historyLabel(r)}
                    </button>
                  </td>
                  <td className="px-2 py-2"><Badge tone={tone}>{label}</Badge>{r.error && <span className="mt-0.5 block text-[12px] text-ink-500">{r.error}</span>}</td>
                  <td className="px-4 py-2 text-ink-700 max-sm:hidden">{r.requested_by_name}</td>
                </tr>
              );
            })}
          </tbody>
        </table></div>
      )}
      <Pager page={page} pageSize={HISTORY_PAGE} total={data?.total ?? 0} setPage={setPage} />
      <RunDrawer id={opened} onClose={() => setOpened(null)} />
    </Card>
  );
}
