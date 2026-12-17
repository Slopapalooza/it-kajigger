// Administration > Server backups: backups of this server's database and data folder, taken by the updater on the
// Docker host: on a schedule, by hand, and before every update. Each is checked when it is taken, and the newest is
// test restored every week (docs/self-update.md, section 6). Administrators only.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle, Archive, CheckCircle2, Circle, Clock, CloudUpload, Download, KeyRound, Loader2, MoreHorizontal, Pin, PinOff, Play, RotateCcw, ShieldCheck,
  Trash2, XCircle,
} from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router";
import {
  Badge, Button, Card, cx, DL, Drawer, EmptyState, ErrorNote, Field, Input, Loading, Menu, Modal, PageHeader, Switch, Tooltip,
  useFeedback, type Tone,
} from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { copyText } from "@/lib/clipboard";
import { fmtBytes, fmtDateTime, plural, timeAgo } from "@/lib/format";
import { useScope } from "@/lib/scope";
import { AdminOnly } from "../shared";
import { OffsiteCard, offsiteCopy, OffsiteMark, offsiteStatusOf, type OffsiteStatus, type OffsiteView } from "./offsite";
import { AfterRestoreCard, RestoreModal } from "./restore";
import { RunCard, type UpdateRun } from "./Updates";

type TestResult = { at: string; ok: boolean; seconds: number; error?: string; tables?: number };
export type ServerBackup = {
  name: string; path: string; created_at: string; from: string; to: string; size: number;
  kind: "update" | "scheduled" | "manual" | string; note?: string; pinned?: boolean; verified_at?: string; warnings?: number;
  test_restore?: TestResult; image?: string; run_id?: string; schema?: string;
};
type Job = {
  id: string; action: "backup" | "scheduled" | "pin" | "unpin" | "delete" | "test_restore" | string;
  state: "waiting" | "running" | "done" | "failed"; name?: string; note?: string; requested_by?: string;
  started_at: string; finished_at?: string; error?: string; log: { at: string; text: string }[];
  file?: string; size?: number; // a prepared download, and its size (copies record the size too)
};
type Settings = { enabled: boolean; time: string; keep_daily: number; keep_weekly: number; keep_monthly: number };
export type BackupProblem = { kind: "failed" | "missed" | "test_failed" | "offsite_failed"; title: string; message: string };
export type BackupsData = {
  settings: Settings; keep_update: number; time_zone: string; backups: ServerBackup[];
  status: {
    updated_at: string; since: string; next_at?: string; waiting?: string;
    last_scheduled?: { due: string; at?: string; ok: boolean; error?: string; name?: string; tries?: number };
    last_success?: string; last_test?: TestResult; last_test_of?: string; jobs: Job[]; offsite?: OffsiteStatus;
  } | null;
  updater: { ok: boolean; problem: string; version?: string; updated_at?: string; host_dir?: string; busy?: string; backups_free?: number };
  problem: BackupProblem | null; request_waiting: boolean; updating: boolean; next_at?: string;
  // Restores: why one cannot start now ("" when it can), the name typed to confirm, and the restore running.
  restore_blocked: string; confirm_name: string; current_version: string; restore_run?: UpdateRun;
  offsite: OffsiteView;
};

export const BACKUP_PROBLEM_KEY = ["server-backup-problem"];

const KIND: Record<string, [string, Tone]> = {
  scheduled: ["Scheduled", "blue"],
  manual: ["By hand", "purple"],
  update: ["Before update", "gray"],
  restore: ["Before restore", "yellow"],
};

const ACTION: Record<string, string> = {
  backup: "Back up now",
  scheduled: "Scheduled backup",
  test_restore: "Test restore",
  pin: "Pin",
  unpin: "Unpin",
  delete: "Delete",
  copy: "Copy off-host",
  download: "Prepare a download",
};

const ENDED = new Set(["succeeded", "failed", "rolled_back", "rollback_failed", "canceled"]);

const busyJob = (j?: Job) => !!j && (j.state === "running" || j.state === "waiting");

export default function ServerBackups() {
  return <AdminOnly><ServerBackupsPage /></AdminOnly>;
}

function ServerBackupsPage() {
  const { data, error, isLoading, refetch } = useQuery({
    queryKey: ["server-backups"],
    queryFn: () => api.get<BackupsData>("/system/backups"),
    // Follow a job while it runs; otherwise look again now and then (the schedule runs by itself).
    refetchInterval: (q) => {
      const d = q.state.data;
      if (!d) return false;
      return d.request_waiting || !!d.updater.busy || busyJob(d.status?.jobs[0]) || d.restore_run ? 2000 : 30_000;
    },
    // A restore restarts the server: keep asking until it answers again.
    retry: true,
    retryDelay: 2000,
  });
  // The banner on every page reads the same problem; refresh it when this page sees it change.
  const qc = useQueryClient();
  const problemText = data?.problem?.message ?? "";
  useEffect(() => {
    void qc.invalidateQueries({ queryKey: BACKUP_PROBLEM_KEY });
  }, [problemText, qc]);
  const { toast } = useFeedback();
  const [askNote, setAskNote] = useState(false);
  const [openJob, setOpenJob] = useState<string | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [restoring, setRestoring] = useState<string | null>(null);
  // A download this page asked for: once the updater has prepared it, the browser fetches it (once).
  const [downloadJob, setDownloadJob] = useState<string | null>(null);
  const preparedJob = data?.status?.jobs.find((j) => j.id === downloadJob);
  useEffect(() => {
    if (!preparedJob || busyJob(preparedJob)) return;
    setDownloadJob(null);
    if (preparedJob.state === "done" && preparedJob.file) {
      const a = document.createElement("a");
      a.href = `/api/v1/system/backups/downloads/${preparedJob.file}`;
      a.download = "";
      document.body.appendChild(a);
      a.click();
      a.remove();
      toast("Download started");
    } else {
      setActionError(new Error(preparedJob.error || "The download could not be prepared."));
    }
  }, [preparedJob, toast]);
  // A restore this page started stays shown until the page is left, so its end is seen (also from the restored
  // server, which records it).
  const [watched, setWatched] = useState<UpdateRun | null>(null);
  useEffect(() => {
    if (data?.restore_run) setWatched(data.restore_run);
  }, [data?.restore_run]);
  const { data: watchedNow } = useQuery({
    queryKey: ["system-update-run", watched?.id],
    queryFn: () => api.get<UpdateRun>(`/system/update/runs/${watched!.id}`),
    enabled: !!watched && !data?.restore_run,
    retry: true,
    retryDelay: 3000,
    refetchInterval: (q) => (q.state.data && ENDED.has(q.state.data.state) ? false : 3000),
  });

  if (isLoading) return <Loading />;
  if (!data) return <ErrorNote error={error} />;

  const jobs = data.status?.jobs ?? [];
  const current = busyJob(jobs[0]) ? jobs[0] : undefined;
  const busy = data.request_waiting || !!data.updater.busy || !!current;
  const cannot = !data.updater.ok ? data.updater.problem : data.updating ? "An update is in progress." : busy ? "A backup job is running." : "";

  const ask = async (path: string, body: unknown, done: string, method: "post" | "del" = "post") => {
    setActionError(null);
    try {
      if (method === "del") await api.del(path);
      else await api.post(path, body);
      toast(done);
      await refetch();
    } catch (e) {
      setActionError(e);
    }
  };

  const download = async (b: ServerBackup) => {
    setActionError(null);
    try {
      const r = await api.post<{ id: string }>(`/system/backups/${encodeURIComponent(b.name)}/download`, {});
      setDownloadJob(r.id);
      toast("Preparing the download: it starts by itself when ready");
      await refetch();
    } catch (e) {
      setActionError(e);
    }
  };

  const newest = data.backups[0];
  return (
    <div className="space-y-4">
      <PageHeader
        icon={Archive}
        title="Server backups"
        subtitle={<>
          This server's database and files, kept on the Docker host
          {data.settings.enabled && data.next_at ? <> · next backup {fmtDateTime(data.next_at)}</> : data.settings.enabled ? null : <> · scheduled backups are off</>}
        </>}
        actions={<>
          <Tooltip content={cannot || "Restores the newest backup into a scratch database to prove it restores"}>
            <span><Button icon={ShieldCheck} disabled={!!cannot || !newest} onClick={() => void ask("/system/backups/test-restore", {}, "Test restore requested")}>Test restore</Button></span>
          </Tooltip>
          <Tooltip content={cannot || "Takes a backup now, while everyone keeps working"}>
            <span><Button variant="primary" icon={Play} disabled={!!cannot} onClick={() => setAskNote(true)}>Back up now</Button></span>
          </Tooltip>
        </>}
      />
      <ErrorNote error={actionError} />
      {data.problem && <ProblemNote problem={data.problem} cannot={cannot} onBackup={() => setAskNote(true)} />}
      {!data.updater.ok && !data.problem && <UpdaterNote problem={data.updater.problem} />}
      {(current || data.request_waiting) && <JobCard job={current} waitingForPickup={data.request_waiting && !current} />}
      {data.restore_run ? <RunCard run={data.restore_run} onChanged={() => void refetch()} />
        : watched && <RunCard run={watchedNow ?? watched} onChanged={() => void refetch()} />}
      {watchedNow?.state === "succeeded" && (
        <div className="flex items-center gap-3 rounded-lg border border-emerald-200 bg-emerald-50 px-4 py-3 text-sm text-emerald-900">
          <CheckCircle2 className="size-5 shrink-0" />
          <span className="flex-1">The server was restored and runs {data.current_version}. Reload to use its interface.</span>
          <Button variant="primary" onClick={() => window.location.reload()}>Reload</Button>
        </div>
      )}
      <AfterRestoreCard />

      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0 space-y-4">
          <BackupsCard data={data} cannot={cannot} onAsk={ask} onRestore={setRestoring} onDownload={download} />
          <JobsCard jobs={jobs} onOpen={setOpenJob} />
        </div>
        <div className="min-w-0 space-y-4">
          <StatusCard data={data} />
          <SettingsCard data={data} onSaved={() => void refetch()} />
          <OffsiteCard view={data.offsite} status={offsiteStatusOf(data)} onChanged={() => void refetch()} />
          <MasterKeyCard hostDir={data.updater.host_dir} offsite={!!data.offsite.settings} />
        </div>
      </div>

      <NoteModal open={askNote} onClose={() => setAskNote(false)} onSubmit={async (note) => {
        await ask("/system/backups", { note }, "Backup requested: it runs while everyone keeps working");
        setAskNote(false);
      }} />
      <JobDrawer job={jobs.find((j) => j.id === openJob) ?? null} onClose={() => setOpenJob(null)} />
      <RestoreModal name={restoring} onClose={() => setRestoring(null)} onStarted={() => { setRestoring(null); void refetch(); }} />
    </div>
  );
}

function ProblemNote({ problem, cannot, onBackup }: { problem: BackupProblem; cannot: string; onBackup: () => void }) {
  return (
    <div role="alert" className="flex flex-wrap items-center gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900">
      <AlertTriangle className="size-5 shrink-0" />
      <span className="min-w-0 flex-1"><strong className="font-semibold">{problem.title}.</strong> {problem.message}</span>
      {!cannot && problem.kind !== "offsite_failed" && <Button variant="primary" icon={Play} onClick={onBackup}>Back up now</Button>}
    </div>
  );
}

function UpdaterNote({ problem }: { problem: string }) {
  const scope = useScope();
  return (
    <div className="flex flex-wrap items-center gap-3 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
      <AlertTriangle className="size-5 shrink-0" />
      <span className="min-w-0 flex-1">The updater service takes the backups, and it is not ready: {problem}</span>
      <Link to={scope.to("/admin/updates")} className="shrink-0 font-semibold underline-offset-2 hover:underline">Server updates</Link>
    </div>
  );
}

/** The job that runs now: its log, live. */
function JobCard({ job, waitingForPickup }: { job?: Job; waitingForPickup: boolean }) {
  const title = job ? ACTION[job.action] ?? job.action : "Backup job";
  return (
    <Card title={<span className="flex items-center gap-2"><Loader2 className="size-4 animate-spin text-brand-600" />{title}
      <Badge tone="blue" dot>{waitingForPickup ? "Handed to the updater" : job?.state === "waiting" ? "Waiting" : "Running"}</Badge></span>}>
      {waitingForPickup ? <p className="text-sm text-ink-600">Waiting for the updater to pick up the request…</p> : job && <JobLog job={job} />}
      <p className="mt-2 text-[12px] text-ink-500">Everyone keeps working while a backup runs. An update waits until it has finished.</p>
    </Card>
  );
}

function JobLog({ job, tall }: { job: Job; tall?: boolean }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.scrollTo({ top: ref.current.scrollHeight });
  }, [job.log.length]);
  return (
    <div ref={ref} className={cx("overflow-y-auto rounded-md bg-ink-900 p-2.5 font-mono text-[12px] leading-relaxed [overflow-wrap:anywhere] text-ink-100", tall ? "max-h-[60vh]" : "max-h-56")}>
      {job.log.length === 0 ? <span className="text-ink-400">No output yet.</span> : job.log.map((l, i) => (
        <div key={i}><span className="text-ink-400">{new Date(l.at).toLocaleTimeString()}</span> {l.text}</div>
      ))}
    </div>
  );
}

function kindLabel(b: ServerBackup) {
  const [label, tone] = KIND[b.kind] ?? [b.kind, "gray" as Tone];
  return <Badge tone={tone}>{b.kind === "update" && b.to ? `${label} to ${b.to}` : label}</Badge>;
}

function Checks({ b, offsite }: { b: ServerBackup; offsite?: OffsiteStatus }) {
  const t = b.test_restore;
  return (
    <span className="flex flex-wrap items-center gap-1.5">
      {b.verified_at ? (
        <Tooltip content={`Checksums and the database dump were read back when it was taken (${fmtDateTime(b.verified_at)}).`}>
          <span className="inline-flex items-center gap-1 text-[12.5px] text-emerald-700"><CheckCircle2 className="size-3.5" />Verified</span>
        </Tooltip>
      ) : (
        <Tooltip content="Taken by an earlier updater, which checked the database dump but recorded no check time.">
          <span className="inline-flex items-center gap-1 text-[12.5px] text-ink-500"><Circle className="size-3.5" />Checked</span>
        </Tooltip>
      )}
      {t && (t.ok ? (
        <Tooltip content={`Restored into a scratch database ${fmtDateTime(t.at)}: ${t.tables ?? "?"} tables, ${t.seconds} s.`}>
          <span className="inline-flex items-center gap-1 text-[12.5px] text-emerald-700"><ShieldCheck className="size-3.5" />Restores</span>
        </Tooltip>
      ) : (
        <Tooltip content={`Test restore failed ${fmtDateTime(t.at)}: ${t.error}`}>
          <span className="inline-flex items-center gap-1 text-[12.5px] text-red-700"><XCircle className="size-3.5" />Restore failed</span>
        </Tooltip>
      ))}
      <OffsiteMark status={offsite} name={b.name} />
      {!!b.warnings && (
        <Tooltip content="Files in the data folder changed or were removed while this backup copied them; its log names them. The database is not affected.">
          <span className="inline-flex items-center gap-1 text-[12.5px] text-amber-700"><AlertTriangle className="size-3.5" />{plural(b.warnings, "file changed", "files changed")}</span>
        </Tooltip>
      )}
    </span>
  );
}

type Ask = (path: string, body: unknown, done: string, method?: "post" | "del") => Promise<void>;

/** What can be done with a backup, for its menu in the list and the buttons in its panel. */
function useBackupActions(data: BackupsData, cannot: string, onAsk: Ask, onDownload: (b: ServerBackup) => Promise<void>) {
  const { confirm } = useFeedback();
  const path = (b: ServerBackup) => `/system/backups/${encodeURIComponent(b.name)}`;
  return (b: ServerBackup) => {
    const newest = data.backups[0]?.name === b.name;
    const remove = async () => {
      const ok = await confirm({
        title: "Delete this backup?", danger: true, confirmLabel: "Delete backup",
        message: <p>The backup from <strong>{fmtDateTime(b.created_at)}</strong> ({fmtBytes(b.size)}) is deleted from the Docker host. It cannot be brought back.</p>,
      });
      if (ok) await onAsk(path(b), undefined, "Backup deleted", "del");
    };
    const download = async () => {
      const ok = await confirm({
        title: "Download this backup?", confirmLabel: "Prepare the download",
        message: <div className="space-y-2">
          <p>The backup from <strong>{fmtDateTime(b.created_at)}</strong> is packed into one archive of about {fmtBytes(b.size)}, encrypted with this server's master key, and your browser downloads it.</p>
          <p>Only the master key opens it, so keep the key too. Anyone with both can read every client's data.</p>
        </div>,
      });
      if (ok) await onDownload(b);
    };
    return {
      pin: b.pinned
        ? { label: "Unpin", icon: PinOff, disabled: !data.updater.ok, run: () => void onAsk(`${path(b)}/pin`, { pinned: false }, "Unpinned: retention applies to it again") }
        : { label: "Pin (keep it)", icon: Pin, disabled: !data.updater.ok, run: () => void onAsk(`${path(b)}/pin`, { pinned: true }, "Pinned: kept until you unpin it") },
      test: { label: "Test restore", icon: ShieldCheck, disabled: !!cannot, run: () => void onAsk("/system/backups/test-restore", { name: b.name }, "Test restore requested") },
      download: { label: "Download…", icon: Download, disabled: !!cannot, run: () => void download() },
      copy: {
        label: offsiteCopy(offsiteStatusOf(data), b.name) ? "Copy off-host again" : "Copy off-host", icon: CloudUpload,
        disabled: !!cannot || !data.offsite.settings, hidden: !data.offsite.settings,
        run: () => void onAsk(`${path(b)}/copy`, {}, "Copy requested: it runs while everyone keeps working"),
      },
      del: {
        label: b.pinned ? "Delete (unpin it first)" : newest ? "Delete (the newest is kept)" : "Delete…", icon: Trash2,
        disabled: !data.updater.ok || !!b.pinned || newest, run: () => void remove(),
      },
    };
  };
}

function BackupsCard({ data, cannot, onAsk, onRestore, onDownload }: {
  data: BackupsData; cannot: string; onAsk: Ask; onRestore: (name: string) => void; onDownload: (b: ServerBackup) => Promise<void>;
}) {
  const list = data.backups;
  const total = list.reduce((n, b) => n + b.size, 0);
  const actions = useBackupActions(data, cannot, onAsk, onDownload);
  const [opened, setOpened] = useState<string | null>(null);
  return (
    <Card title={<span className="flex items-center gap-2"><Archive className="size-4 text-ink-500" />Backups</span>} pad={list.length === 0}
      actions={list.length > 0 ? <span className="text-[12.5px] text-ink-500">{plural(list.length, "backup")} · {fmtBytes(total)}</span> : undefined}>
      {list.length === 0 ? (
        <EmptyState icon={Archive} title="No backups yet">
          {data.settings.enabled ? "The first scheduled backup runs at the next scheduled time. Back up now to have one at once." : "Scheduled backups are off. Back up now, or turn them on under Schedule and retention."}
        </EmptyState>
      ) : (
        <div className="overflow-x-auto"><table className="w-full text-sm">
          <thead>
            <tr className="border-b border-ink-100 bg-ink-50/60 text-left text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
              <th className="px-4 py-2">Taken</th><th className="px-2 py-2">Kind</th><th className="px-2 py-2">Version</th>
              <th className="px-2 py-2 text-right">Size</th><th className="px-2 py-2">Checks</th><th className="w-10 px-2 py-2"><span className="sr-only">Actions</span></th>
            </tr>
          </thead>
          <tbody>
            {list.map((b) => {
              const a = actions(b);
              return (
                <tr key={b.name} onClick={() => setOpened(b.name)} className="cursor-pointer border-b border-ink-50 align-top last:border-0 hover:bg-ink-50">
                  <td className="px-4 py-2">
                    <span className="flex items-center gap-1.5 whitespace-nowrap">
                      <button type="button" className="font-medium text-brand-700 hover:underline" onClick={(e) => { e.stopPropagation(); setOpened(b.name); }}>
                        {fmtDateTime(b.created_at)}
                      </button>
                      {b.pinned && <Tooltip content="Pinned: kept until you unpin it"><Pin className="size-3.5 text-brand-600" /></Tooltip>}
                    </span>
                    <span className="block text-[12px] text-ink-500">{timeAgo(b.created_at)}</span>
                  </td>
                  <td className="px-2 py-2">
                    {kindLabel(b)}
                    {b.note && <span className="mt-0.5 block max-w-[16rem] text-[12px] text-ink-600">{b.note}</span>}
                  </td>
                  <td className="px-2 py-2 whitespace-nowrap text-ink-700">{b.from}</td>
                  <td className="px-2 py-2 text-right whitespace-nowrap text-ink-700 tabular-nums">{fmtBytes(b.size)}</td>
                  <td className="px-2 py-2"><Checks b={b} offsite={offsiteStatusOf(data)} /></td>
                  <td className="px-2 py-1.5" onClick={(e) => e.stopPropagation()}>
                    <Menu trigger={<Button variant="ghost" size="sm" icon={MoreHorizontal} aria-label={`Actions for the backup from ${fmtDateTime(b.created_at)}`} />} items={[
                      { label: a.pin.label, icon: a.pin.icon, disabled: a.pin.disabled, onSelect: a.pin.run },
                      { label: a.test.label, icon: a.test.icon, disabled: a.test.disabled, onSelect: a.test.run },
                      ...(a.copy.hidden ? [] : [{ label: a.copy.label, icon: a.copy.icon, disabled: a.copy.disabled, onSelect: a.copy.run }]),
                      { label: a.download.label, icon: a.download.icon, disabled: a.download.disabled, onSelect: a.download.run },
                      "separator",
                      { label: a.del.label, icon: a.del.icon, danger: true, disabled: a.del.disabled, onSelect: a.del.run },
                    ]} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table></div>
      )}
      <BackupDrawer backup={list.find((b) => b.name === opened) ?? null} actions={actions} onClose={() => setOpened(null)} offsite={offsiteStatusOf(data)}
        restoreBlocked={data.restore_blocked} onRestore={(name) => { setOpened(null); onRestore(name); }} />
    </Card>
  );
}

/** One backup: where it is, what it holds, and its checks. */
function BackupDrawer({ backup: b, actions, onClose, restoreBlocked, onRestore, offsite }: {
  backup: ServerBackup | null; actions: ReturnType<typeof useBackupActions>; onClose: () => void;
  restoreBlocked: string; onRestore: (name: string) => void; offsite?: OffsiteStatus;
}) {
  const { toast } = useFeedback();
  const a = b ? actions(b) : null;
  const t = b?.test_restore;
  const copy = b ? offsiteCopy(offsite, b.name) : undefined;
  return (
    <Drawer open={!!b} onClose={onClose} title={b ? `Backup from ${fmtDateTime(b.created_at)}` : "Backup"}
      subtitle={b && <span className="flex items-center gap-2">{kindLabel(b)}{b.pinned && <Badge tone="brand"><Pin className="mr-1 inline size-3" />Pinned</Badge>}</span>}
      footer={a && b && <div className="flex flex-wrap justify-end gap-2">
        <Tooltip content={restoreBlocked || (!b.image ? "This backup does not record its server image; restore it by hand" : "Puts this backup back: the database, the files, and its version")}>
          <span className="mr-auto"><Button variant="danger" icon={RotateCcw} disabled={!!restoreBlocked || !b.image} onClick={() => onRestore(b.name)}>Restore…</Button></span>
        </Tooltip>
        <Button variant="ghost" icon={a.del.icon} disabled={a.del.disabled} onClick={a.del.run}>{a.del.label}</Button>
        <Button icon={a.test.icon} disabled={a.test.disabled} onClick={a.test.run}>{a.test.label}</Button>
        {!a.copy.hidden && <Button icon={a.copy.icon} disabled={a.copy.disabled} onClick={a.copy.run}>{a.copy.label}</Button>}
        <Button icon={a.download.icon} disabled={a.download.disabled} onClick={a.download.run}>Download…</Button>
        <Button icon={a.pin.icon} disabled={a.pin.disabled} onClick={a.pin.run}>{a.pin.label}</Button>
      </div>}>
      {b && (
        <div className="space-y-4 text-sm">
          <DL items={[
            ["Taken", `${fmtDateTime(b.created_at)} (${timeAgo(b.created_at)})`],
            ["Version", b.kind === "update" && b.to ? `${b.from}, before the update to ${b.to}` : b.from],
            ...(b.note ? [["Note", b.note] as [string, ReactNode]] : []),
            ["Size", fmtBytes(b.size)],
            ["On the Docker host", <span key="p" className="flex items-start gap-2">
              <code className="text-[12px] break-all">{b.path}</code>
              <Button variant="ghost" size="sm" onClick={() => void copyText(b.path).then((ok) => ok && toast("Path copied"))}>Copy</Button>
            </span>],
            ...(b.image ? [["Server image", <code key="i" className="text-[12px] break-all">{b.image}</code>] as [string, ReactNode]] : []),
            ["Checked when taken", b.verified_at ? `${fmtDateTime(b.verified_at)}: checksums recorded, the database dump and the file archive read back` : "Yes (by an earlier updater)"],
            ["Test restore", t ? (t.ok ? `Restored ${fmtDateTime(t.at)}: ${t.tables ?? "?"} tables in ${t.seconds} s` : <span key="t" className="text-red-700">Failed {fmtDateTime(t.at)}: {t.error}</span>) : "Not tested"],
            ["Off-host copy", copy ? `Copied ${fmtDateTime(copy.modified)} to ${offsite!.target} (${fmtBytes(copy.size)})` : "None"],
          ]} />
          {!!b.warnings && (
            <p className="rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
              {plural(b.warnings, "file", "files")} in the data folder changed or disappeared while this backup copied them (the server kept working). The job's log names them. The database copy is not affected.
            </p>
          )}
          <p className="text-[12px] text-ink-500">It holds the database and the data folder (uploads, agent builds, file library), but not the master key. A download or an off-host copy is the same, as one archive encrypted with the master key.</p>
        </div>
      )}
    </Drawer>
  );
}

const JOB_STATE: Record<string, [string, Tone]> = {
  waiting: ["Waiting", "blue"], running: ["Running", "blue"], done: ["Done", "green"], failed: ["Failed", "red"],
};

function JobsCard({ jobs, onOpen }: { jobs: Job[]; onOpen: (id: string) => void }) {
  if (jobs.length === 0) return null;
  return (
    <Card title={<span className="flex items-center gap-2"><Clock className="size-4 text-ink-500" />Recent jobs</span>} pad={false}>
      <ul className="divide-y divide-ink-50">
        {jobs.map((j) => {
          const [label, tone] = JOB_STATE[j.state] ?? [j.state, "gray" as Tone];
          return (
            <li key={j.id}>
              <button type="button" onClick={() => onOpen(j.id)} className="flex w-full items-start gap-3 px-4 py-2 text-left text-sm hover:bg-ink-50">
                <span className="w-44 shrink-0 whitespace-nowrap text-ink-700">{fmtDateTime(j.started_at)}</span>
                <span className="min-w-0 flex-1">
                  <span className="font-medium text-ink-900">{ACTION[j.action] ?? j.action}</span>
                  {j.requested_by && <span className="text-ink-500"> · {j.requested_by}</span>}
                  {j.error && <span className="block truncate text-[12px] text-red-700" title={j.error}>{j.error}</span>}
                </span>
                <Badge tone={tone}>{label}</Badge>
              </button>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}

function JobDrawer({ job, onClose }: { job: Job | null; onClose: () => void }) {
  const [label, tone] = job ? JOB_STATE[job.state] ?? [job.state, "gray" as Tone] : ["", "gray" as Tone];
  return (
    <Drawer open={!!job} onClose={onClose} title={job ? ACTION[job.action] ?? job.action : "Job"}
      subtitle={job && <span className="flex items-center gap-2"><Badge tone={tone} dot>{label}</Badge>{fmtDateTime(job.started_at)}</span>}>
      {job && (
        <div className="space-y-3">
          <DL items={[
            ["Started", `${fmtDateTime(job.started_at)}${job.requested_by ? ` by ${job.requested_by}` : " by the schedule"}`],
            ...(job.finished_at ? [["Finished", fmtDateTime(job.finished_at)] as [string, string]] : []),
            ...(job.name ? [["Backup", <code key="n" className="text-[12px] break-all">{job.name}</code>] as [string, ReactNode]] : []),
            ...(job.note ? [["Note", job.note] as [string, string]] : []),
          ]} />
          {job.error && <p className="rounded-md bg-red-50 px-3 py-2 text-[13px] text-red-800">{job.error}</p>}
          <JobLog job={job} tall />
        </div>
      )}
    </Drawer>
  );
}

function StatusCard({ data }: { data: BackupsData }) {
  const st = data.status;
  const ls = st?.last_scheduled;
  const newest = data.backups[0];
  let badge: [string, Tone] = ["Healthy", "green"];
  if (data.problem) badge = ["Needs attention", "red"];
  else if (!data.updater.ok) badge = ["Updater not ready", "yellow"];
  else if (!data.settings.enabled) badge = ["Schedule off", "gray"];
  return (
    <Card title="Status" actions={<Badge tone={badge[1]} dot>{badge[0]}</Badge>}>
      <div className="space-y-3 text-sm">
        {st?.waiting && <p className="rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">The scheduled backup is due and waits: {st.waiting}</p>}
        <DL items={[
          ["Schedule", data.settings.enabled ? `Every day at ${data.settings.time} (${data.time_zone || "UTC"})` : "Off"],
          ...(data.settings.enabled && data.next_at ? [["Next backup", fmtDateTime(data.next_at)] as [string, string]] : []),
          ["Last scheduled", ls
            ? <span key="l" className={ls.ok ? "text-ink-800" : "text-red-700"}>{ls.ok ? "Succeeded" : "Failed"} {ls.at ? timeAgo(ls.at) : ""}</span>
            : "None yet"],
          ["Weekly test restore", st?.last_test
            ? <span key="t" className={st.last_test.ok ? "text-ink-800" : "text-red-700"}>{st.last_test.ok ? "Restores" : "Failed"} · {timeAgo(st.last_test.at)}</span>
            : "Not yet: after the first scheduled backup"],
          ["Free space", data.updater.backups_free
            ? `${fmtBytes(data.updater.backups_free)}${newest ? ` (the newest backup is ${fmtBytes(newest.size)})` : ""}`
            : "Unknown"],
          ["Kept in", <code key="d" className="text-[12px] break-all">{data.updater.host_dir ? `${data.updater.host_dir}/backups` : "unknown"}</code>],
        ]} />
        <p className="text-[12px] text-ink-500">A backup checks for free space first and runs while everyone keeps working. A failed or missed backup alerts through your alert channels.</p>
      </div>
    </Card>
  );
}

function SettingsCard({ data, onSaved }: { data: BackupsData; onSaved: () => void }) {
  const { toast } = useFeedback();
  const server = { ...data.settings, keep_update: data.keep_update };
  const [cfg, setCfg] = useState(server);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  // Take the server's settings again only when they change, not on every refresh (it would undo typing).
  const serverKey = JSON.stringify(server);
  useEffect(() => setCfg(JSON.parse(serverKey)), [serverKey]);
  const dirty = JSON.stringify(cfg) !== serverKey;
  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.put("/system/backups/config", cfg);
      toast("Backup settings saved");
      onSaved();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const num = (k: "keep_daily" | "keep_weekly" | "keep_monthly" | "keep_update", label: string, max: number) => (
    <Field label={label}><Input type="number" min={1} max={max} value={cfg[k]} onChange={(e) => setCfg({ ...cfg, [k]: Number(e.target.value) })} /></Field>
  );
  return (
    <Card title="Schedule and retention">
      <div className="space-y-3.5">
        <Switch checked={cfg.enabled} onChange={(v) => setCfg({ ...cfg, enabled: v })} label="Back up every day" />
        <Field label="At" hint={`In the server's time zone (${data.time_zone || "UTC"}), set under Administration > Settings.`}>
          <Input type="time" value={cfg.time} disabled={!cfg.enabled} onChange={(e) => setCfg({ ...cfg, time: e.target.value })} />
        </Field>
        <div>
          <p className="mb-1.5 text-[13px] font-medium text-ink-800">Keep scheduled backups</p>
          <div className="grid grid-cols-3 gap-2">
            {num("keep_daily", "Days", 60)}
            {num("keep_weekly", "Weeks", 52)}
            {num("keep_monthly", "Months", 36)}
          </div>
          <p className="mt-1.5 text-[12px] text-ink-500">The newest backup of each of the last days, weeks, and months is kept. Backups by hand are kept until you delete them, and pinned ones until you unpin them.</p>
        </div>
        {num("keep_update", "Keep backups from before updates", 50)}
        <ErrorNote error={err} />
        <div className="flex justify-end border-t border-ink-100 pt-3.5">
          <Button variant="primary" loading={busy} disabled={!dirty} onClick={() => void save()}>Save</Button>
        </div>
      </div>
    </Card>
  );
}

function MasterKeyCard({ hostDir, offsite }: { hostDir?: string; offsite: boolean }) {
  return (
    <Card title={<span className="flex items-center gap-2"><KeyRound className="size-4 text-ink-500" />Keep these safe elsewhere</span>}>
      <div className="space-y-2.5 text-[13px] text-ink-700">
        <p>
          <strong className="font-semibold text-ink-900">The master key</strong> (<code className="text-[12px]">KAJIGGER_MASTER_KEY</code> in{" "}
          <code className="text-[12px] break-all">{hostDir ? `${hostDir}/.env` : ".env"}</code>) is never in a backup. Without it, a restored server cannot read
          stored credentials, two-factor seeds, or integration tokens, and no off-host copy or download can be opened. Keep a copy in a password manager or
          safe, away from this host and away from the off-host copies.
        </p>
        {!offsite && (
          <p>
            <strong className="font-semibold text-ink-900">These backups are on this host.</strong> They do not survive losing it: set up off-host copies, or
            copy the backups folder to other storage. Anyone with a backup can read every client's tickets and documents, so store copies as carefully as the server.
          </p>
        )}
      </div>
    </Card>
  );
}

function NoteModal({ open, onClose, onSubmit }: { open: boolean; onClose: () => void; onSubmit: (note: string) => Promise<void> }) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (open) setNote("");
  }, [open]);
  const submit = async () => {
    setBusy(true);
    try {
      await onSubmit(note.trim());
    } catch (e) {
      // onSubmit shows its own error on the page; keep the dialog open.
      console.warn(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title="Back up now" size="sm"
      description="The database and the data folder are copied while everyone keeps working. Kept until you delete it."
      footer={<>
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button variant="primary" icon={Play} loading={busy} onClick={() => void submit()}>Back up now</Button>
      </>}>
      <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <Field label="Note (optional)" hint="Why it was taken, so you can find it later.">
          <Input value={note} maxLength={200} placeholder="Before moving the server" onChange={(e) => setNote(e.target.value)} />
        </Field>
      </form>
    </Modal>
  );
}
