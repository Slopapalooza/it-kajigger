// The first-run page's restore from a backup (docs/self-update.md, "A new server from a backup"): an archive uploaded
// in pieces, or one copied into the deployment folder's backups/incoming; the old server's master key when this
// server's own does not open the archive; and the restore's progress, which carries on through the switch to the
// restored server.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Circle, FileArchive, Loader2, Upload, XCircle } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useNavigate } from "react-router";
import { Badge, Button, cx, ErrorNote, Field, Input, Loading, Meter, type Tone } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { fmtBytes, fmtDateTime } from "@/lib/format";

/** The run this browser tab started, so a reload, and the switch to the restored server, keep following it. */
const FOLLOW_KEY = "kj-first-run-restore";

export function followedRestore(): string | null {
  try {
    return sessionStorage.getItem(FOLLOW_KEY);
  } catch {
    return null;
  }
}

function follow(id: string | null) {
  try {
    if (id) sessionStorage.setItem(FOLLOW_KEY, id);
    else sessionStorage.removeItem(FOLLOW_KEY);
  } catch {
    // Private windows may refuse storage; the page then follows the run until it is reloaded.
  }
}

type ArchiveView = { name: string; created_at: string; version: string; kind: string; opens: boolean; newer: boolean };
type Incoming = { file: string; size: number; modified_at: string; archive?: ArchiveView; error?: string };
type Info = { blocked: string; incoming: Incoming[]; host_dir: string; chunk_size: number };
type Piece = { received: number; size: number; done?: boolean; archive?: ArchiveView };
type Step = { step: string; state: "running" | "done" | "failed" | "skipped"; message?: string };
type Progress = {
  id: string; state: string; error: string; steps: Step[]; log: { at: string; text: string }[];
  backup: string; backup_version: string; backup_taken_at: string | null; version: string;
};
type Choice = { upload?: string; incoming?: string; file: string; size: number; archive: ArchiveView };

/** Whether the server refused a request because of its setup code. */
export const setupCodeRefused = (e: unknown) => e instanceof ApiError && e.code === "setup_code";

/** `code` is the setup code, which every request but the progress of a restore needs. onRun hears when the page starts
 * following a restore, and when it stops; onCodeRefused hears when the server no longer takes the code. */
export function SetupRestore({ code, onRun, onCodeRefused }: {
  code: string; onRun?: (runId: string | null) => void; onCodeRefused: (e: unknown) => void;
}) {
  const [runId, setRunId] = useState<string | null>(followedRestore);
  const set = (id: string | null) => {
    follow(id);
    setRunId(id);
    onRun?.(id);
  };
  if (runId) return <RestoreProgress runId={runId} onBack={() => set(null)} />;
  return <ChooseArchive code={code} onStarted={set} onCodeRefused={onCodeRefused} />;
}

/** Sends a file in the pieces the server asks for. A dropped connection is tried again from where the server says
 * the upload ends; a refusal is not. */
async function sendFile(file: File, setupCode: string, chunk: number, onSent: (n: number) => void, signal: AbortSignal, onId: (id: string) => void) {
  const { id, chunk_size } = await api<{ id: string; chunk_size: number }>("/setup/restore/uploads", { method: "POST", body: { name: file.name, size: file.size }, setupCode });
  onId(id);
  const size = chunk_size || chunk;
  let sent = 0;
  for (;;) {
    let answer: Piece | undefined;
    for (let attempt = 1; !answer; attempt++) {
      try {
        answer = await api<Piece>(`/setup/restore/uploads/${id}`, { method: "PUT", raw: file.slice(sent, sent + size), query: { offset: sent }, signal, setupCode });
      } catch (e) {
        const retry = e instanceof ApiError && (e.status === 0 || e.status >= 500) && attempt < 5 && !signal.aborted;
        if (!retry) throw e;
        await new Promise((r) => setTimeout(r, attempt * 1500));
      }
    }
    sent = answer.received;
    onSent(sent);
    if (answer.done && answer.archive) return { id, archive: answer.archive };
  }
}

function ChooseArchive({ code: setupCode, onStarted, onCodeRefused }: {
  code: string; onStarted: (runId: string) => void; onCodeRefused: (e: unknown) => void;
}) {
  const info = useQuery({ queryKey: ["setup-restore", setupCode], queryFn: () => api<Info>("/setup/restore", { setupCode }), refetchInterval: 15_000 });
  const [choice, setChoice] = useState<Choice | null>(null);
  const [sending, setSending] = useState<{ name: string; sent: number; size: number } | null>(null);
  const abort = useRef<AbortController | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const [key, setKey] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => () => abort.current?.abort(), []);
  const refused = setupCodeRefused(info.error) ? info.error : setupCodeRefused(error) ? error : null;
  useEffect(() => {
    if (refused) onCodeRefused(refused);
  }, [refused]); // eslint-disable-line react-hooks/exhaustive-deps

  if (info.isLoading) return <Loading />;
  if (info.error || !info.data) return <ErrorNote error={info.error} />;
  const d = info.data;
  const incomingPath = `${d.host_dir || "the deployment folder"}/backups/incoming/`;

  const pick = async (file: File) => {
    setError(null);
    setChoice(null);
    const ctl = new AbortController();
    abort.current = ctl;
    setSending({ name: file.name, sent: 0, size: file.size });
    let id = "";
    try {
      const res = await sendFile(file, setupCode, d.chunk_size, (sent) => setSending({ name: file.name, sent, size: file.size }), ctl.signal, (i) => (id = i));
      setChoice({ upload: res.id, file: file.name, size: file.size, archive: res.archive });
    } catch (e) {
      if ((e as Error).name !== "AbortError") setError(e);
      if (id) void api(`/setup/restore/uploads/${id}`, { method: "DELETE", setupCode }).catch(() => undefined);
    } finally {
      setSending(null);
      abort.current = null;
    }
  };

  const start = async () => {
    if (!choice) return;
    setBusy(true);
    setError(null);
    try {
      const where = choice.upload ? { upload: choice.upload } : { incoming: choice.incoming };
      const res = await api<{ run_id: string }>("/setup/restore", { method: "POST", body: { ...where, master_key: key }, setupCode });
      onStarted(res.run_id);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const reset = () => {
    if (choice?.upload) void api(`/setup/restore/uploads/${choice.upload}`, { method: "DELETE", setupCode }).catch(() => undefined);
    setChoice(null);
    setKey("");
    setError(null);
  };

  if (choice) {
    const a = choice.archive;
    const needKey = !a.opens && !a.newer;
    return (
      <div className="space-y-4">
        {d.blocked && <p className="rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">{d.blocked}</p>}
        <div className="rounded-lg border border-ink-200 bg-white p-3">
          <div className="flex items-start gap-2.5">
            <FileArchive className="mt-0.5 size-4 shrink-0 text-brand-600" />
            <div className="min-w-0 flex-1">
              <p className="truncate text-[13.5px] font-medium text-ink-900" title={choice.file}>{choice.file}</p>
              <p className="text-[12px] text-ink-500">Backup taken {fmtDateTime(a.created_at)} with version {a.version} · {fmtBytes(choice.size)}</p>
            </div>
            <Button size="sm" variant="ghost" onClick={reset}>Change</Button>
          </div>
        </div>
        {a.newer ? (
          <p className="rounded-md bg-red-50 px-3 py-2 text-[13px] text-red-800">
            This backup was taken with version {a.version}, which is newer than this server. Install {a.version} or later on this server, then restore it.
          </p>
        ) : a.opens ? (
          <p className="rounded-md bg-emerald-50 px-3 py-2 text-[13px] text-emerald-900">This server's master key opens the archive, so no key is needed.</p>
        ) : (
          <Field label="Master key of the old server" hint="KAJIGGER_MASTER_KEY in the old server's .env: 64 characters. Pasting the whole line works too.">
            <Input type="password" autoComplete="off" spellCheck={false} autoFocus value={key} onChange={(e) => setKey(e.target.value)} />
          </Field>
        )}
        <p className="text-[13px] text-ink-600">
          The backup replaces this server's empty database and files, and IT-Kajigger restarts, which takes a few minutes. Afterwards, sign in with an account from the backup.
        </p>
        <ErrorNote error={error} />
        <Button variant="primary" className="w-full" loading={busy} disabled={!!d.blocked || a.newer || (needKey && !key.trim())} onClick={() => void start()}>
          Restore this backup
        </Button>
      </div>
    );
  }

  if (sending) {
    const pct = sending.size ? Math.floor((sending.sent / sending.size) * 100) : 0;
    return (
      <div className="rounded-lg border border-ink-200 bg-white p-3">
        <div className="flex items-center justify-between gap-2 text-[13px]">
          <span className="truncate font-medium text-ink-900" title={sending.name}>Uploading {sending.name}</span>
          <span className="tabular-nums text-ink-500">{pct}%</span>
        </div>
        <Meter value={pct} tone="blue" className="mt-2" />
        <div className="mt-2 flex items-center justify-between text-[12px] text-ink-500">
          <span className="tabular-nums">{fmtBytes(sending.sent)} of {fmtBytes(sending.size)}</span>
          <Button size="sm" variant="ghost" onClick={() => abort.current?.abort()}>Cancel</Button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {d.blocked && <p className="rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">{d.blocked}</p>}
      <div>
        <span className="mb-1 block text-[13px] font-medium text-ink-700">Upload an archive</span>
        <input
          ref={fileInput} type="file" accept=".itkj-backup" className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) void pick(f);
          }}
        />
        <Button icon={Upload} className="w-full" disabled={!!d.blocked} onClick={() => fileInput.current?.click()}>Choose a backup archive…</Button>
        <span className="mt-1 block text-xs text-ink-500">An .itkj-backup file: an off-host copy, or a download from Server backups.</span>
      </div>
      <div>
        <span className="mb-1 block text-[13px] font-medium text-ink-700">Or an archive on the server</span>
        {d.incoming.length > 0 && (
          <ul className="mb-1.5 space-y-1.5">
            {d.incoming.map((f) => (
              <li key={f.file}>
                <button
                  type="button" disabled={!f.archive || !!d.blocked}
                  onClick={() => f.archive && setChoice({ incoming: f.file, file: f.file, size: f.size, archive: f.archive })}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-2 text-left transition-colors hover:bg-ink-50 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  <span className="block truncate text-[13.5px] font-medium text-ink-900">{f.file}</span>
                  <span className={cx("block text-[12px]", f.archive ? "text-ink-500" : "text-red-700")}>
                    {f.archive ? `Taken ${fmtDateTime(f.archive.created_at)} · version ${f.archive.version} · ${fmtBytes(f.size)}` : f.error || "Not a backup archive"}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
        <span className="block text-xs text-ink-500">
          {d.incoming.length > 0 ? "Archives in " : "A large archive is quicker to copy to the server: put it in "}
          <code className="rounded bg-ink-100 px-1 [overflow-wrap:anywhere]">{incomingPath}</code>
          {d.incoming.length > 0 ? "." : " and it shows here."}
        </span>
      </div>
      <ErrorNote error={error} />
    </div>
  );
}

const STEPS: [string, string][] = [
  ["unpack", "Unpack and check the archive"],
  ["verify", "Check the backup"],
  ["space", "Check free space"],
  ["backup", "Back up the empty server"],
  ["install", "Restore"],
  ["health", "Start the restored server"],
  ["rollback", "Put the empty server back"],
  ["cleanup", "Clean up"],
];

const STATE: Record<string, [string, Tone]> = {
  requested: ["Waiting for the updater", "blue"],
  received: ["Preparing", "blue"],
  preparing: ["Preparing", "blue"],
  prepared: ["Ready to restore", "blue"],
  installing: ["Restoring", "yellow"],
  verifying: ["Starting the restored server", "yellow"],
  rolling_back: ["Putting the empty server back", "red"],
  succeeded: ["Restored", "green"],
  failed: ["Failed, nothing changed", "red"],
  rolled_back: ["Failed, put back", "red"],
  rollback_failed: ["Putting back failed", "red"],
  canceled: ["Canceled", "gray"],
};

const TERMINAL = new Set(["succeeded", "failed", "rolled_back", "rollback_failed", "canceled"]);

function stepIcon(s?: Step) {
  if (!s) return <Circle className="size-4 text-ink-300" />;
  if (s.state === "running") return <Loader2 className="size-4 animate-spin text-brand-600" />;
  if (s.state === "failed") return <XCircle className="size-4 text-red-600" />;
  return <CheckCircle2 className="size-4 text-emerald-600" />;
}

function RestoreProgress({ runId, onBack }: { runId: string; onBack: () => void }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const q = useQuery({
    queryKey: ["setup-restore-run", runId],
    queryFn: () => api.get<Progress>(`/setup/restore/runs/${runId}`),
    refetchInterval: (query) => (TERMINAL.has(query.state.data?.state ?? "") ? false : 2000),
    retry: false,
  });
  const logRef = useRef<HTMLDivElement>(null);
  const [leaving, setLeaving] = useState(false);
  const p = q.data;
  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight });
  }, [p?.log.length]);

  if (!p) {
    if (q.error instanceof ApiError && q.error.status === 404) {
      return (
        <div className="space-y-4">
          <p className="text-sm text-ink-600">This server does not know the restore this page was following.</p>
          <Button className="w-full" onClick={onBack}>Back</Button>
        </div>
      );
    }
    return q.error ? <p className="text-sm text-ink-600">Waiting for the server…</p> : <Loading />;
  }
  const [label, tone] = STATE[p.state] ?? [p.state, "gray"];
  const byStep = new Map(p.steps.map((s) => [s.step, s]));
  const shown = STEPS.filter(([k]) => (k === "rollback" ? byStep.has(k) : true));
  const done = TERMINAL.has(p.state);
  // The page was closed while the restore ran: read whether it is open again before going back to it.
  const back = async () => {
    setLeaving(true);
    await qc.refetchQueries({ queryKey: ["auth-status"] });
    onBack();
  };
  const signIn = async () => {
    follow(null);
    await qc.refetchQueries({ queryKey: ["auth-status"] });
    navigate("/login", { replace: true });
  };

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-[13px] text-ink-600" title={p.backup}>{p.backup ? `Backup ${p.backup}` : "Restore from a backup"}</span>
        <Badge tone={tone} dot>{label}</Badge>
      </div>
      <ol className="space-y-1.5">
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
      {!done && q.isError && (
        <p className="rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">IT-Kajigger is restarting. This page carries on when it is back.</p>
      )}
      {p.state === "succeeded" && (
        <div className="rounded-md bg-emerald-50 px-3 py-2 text-[13px] text-emerald-900">
          This server now holds the backup {p.backup}
          {p.backup_taken_at ? `, taken ${fmtDateTime(p.backup_taken_at)}` : ""}
          {p.backup_version && p.version && p.backup_version !== p.version ? ` with version ${p.backup_version}, and runs ${p.version}` : ""}.
          Sign in with an account from the backup.
        </div>
      )}
      {done && p.state !== "succeeded" && (
        <div className={cx("rounded-md px-3 py-2 text-[13px]", p.state === "canceled" ? "bg-ink-50 text-ink-700" : "bg-red-50 text-red-800")}>
          {p.error || label}
          {p.state === "failed" && " Nothing was changed."}
          {p.state === "rolled_back" && " The empty server was put back as it was."}
        </div>
      )}
      <div ref={logRef} className="max-h-48 overflow-y-auto rounded-md bg-ink-900 p-2.5 font-mono text-[11.5px] leading-relaxed [overflow-wrap:anywhere] text-ink-100">
        {p.log.length === 0 ? <span className="text-ink-400">Waiting for the updater…</span> : p.log.map((l, i) => (
          <div key={i}><span className="text-ink-400">{new Date(l.at).toLocaleTimeString()}</span> {l.text}</div>
        ))}
      </div>
      {p.state === "succeeded" && <Button variant="primary" className="w-full" onClick={() => void signIn()}>Sign in</Button>}
      {done && p.state !== "succeeded" && <Button className="w-full" loading={leaving} onClick={() => void back()}>Back</Button>}
    </div>
  );
}
