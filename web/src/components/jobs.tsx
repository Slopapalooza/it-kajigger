// Job output viewer and the "run a script" dialog, shared by device pages, the script library, and bulk actions.
import { useQuery } from "@tanstack/react-query";
import { Ban, Play, Search } from "lucide-react";
import { avEnableResultLabel, avFeatureLabel, type AvEnableFeatureResult } from "@/lib/antivirus";
import { useEffect, useMemo, useRef, useState } from "react";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { useCan, useInvalidate } from "@/lib/scope";
import { jobStatusTone, StatusBadge } from "./bits";
import { LibraryFileSelect } from "./LibraryFileSelect";
import { Badge, Button, Checkbox, cx, DL, Drawer, ErrorNote, Field, Input, Loading, Modal, Select, useFeedback } from "./ui";

export type Job = {
  id: number; device_id: number; device_name: string; client_id: number; client_name: string; kind: string; name: string;
  status: "queued" | "sent" | "running" | "success" | "failed" | "timeout" | "canceled" | "expired";
  source: string; run_as: string; created_at: string; started_at: string | null; finished_at: string | null;
  /** Not sent before this: a Chocolatey job waiting its turn behind others from the same network, or a job the server tries to send again. */
  not_before?: string | null;
  exit_code: number | null; error: string | null; output?: string; result?: any; note?: string | null; created_by_name: string | null; device_online?: boolean;
};

/** Jobs that take turns per internet line (server/internal/rmm/choco_pacing.go). */
const CHOCO_PACED = ["software_install", "software_upgrade", "software_replace", "patch_scan"];

export const isJobActive = (status?: string) => status === "queued" || status === "sent" || status === "running";

/** Polls a job until it reaches a final status. */
export function useJob(id: number | null | undefined) {
  return useQuery({
    queryKey: ["job", id],
    queryFn: () => api.get<Job>(`/rmm/jobs/${id}`),
    enabled: !!id,
    refetchInterval: (q) => (isJobActive(q.state.data?.status) || !q.state.data ? 1200 : false),
  });
}

/** Terminal-style output that sticks to the bottom while the job is running. */
export function JobOutput({ job, className }: { job: Job; className?: string }) {
  const ref = useRef<HTMLPreElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (el && isJobActive(job.status)) el.scrollTop = el.scrollHeight;
  }, [job.output, job.status]);
  const waiting = job.status === "queued" || job.status === "sent";
  const held = job.status === "queued" && !!job.not_before && new Date(job.not_before).getTime() > Date.now();
  const waitingText = held && !CHOCO_PACED.includes(job.kind)
    ? `The server could not prepare this job. It tries again at ${fmtDateTime(job.not_before)}.`
    : held
    ? `Waiting its turn until ${fmtDateTime(job.not_before)}: Chocolatey jobs of devices on the same network start a little apart, so the Chocolatey repository does not turn them away.`
    : job.device_online === false ? "Waiting for the device to come online…" : "Waiting for the agent to start the job…";
  return (
    <pre ref={ref} className={cx("term min-h-40", className)}>
      {job.output || (waiting ? waitingText : isJobActive(job.status) ? "Running…" : "(no output)")}
      {job.error && <span className="text-red-400">{"\n"}{job.error}</span>}
    </pre>
  );
}

export function JobDrawer({ jobId, onClose }: { jobId: number | null; onClose: () => void }) {
  const { data: job, error } = useJob(jobId);
  const { toast } = useFeedback();
  const canWrite = useCan("devices.run");
  const cancel = async () => {
    try {
      await api.post(`/rmm/jobs/${jobId}/cancel`);
      toast("Cancel requested", "info");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <Drawer
      open={!!jobId}
      onClose={onClose}
      title={job?.name || "Job"}
      subtitle={job && <span className="flex items-center gap-2"><StatusBadge value={job.status} tones={jobStatusTone} /> {job.device_name} · {job.client_name}</span>}
      footer={job && isJobActive(job.status) && canWrite ? <Button icon={Ban} onClick={cancel}>Cancel job</Button> : undefined}
    >
      {error ? <ErrorNote error={error} /> : !job ? <Loading /> : (
        <div className="space-y-4">
          <DL cols={2} items={[
            ["Started by", job.created_by_name ?? (job.source === "manual" ? "—" : `${job.source} (automatic)`)],
            ["Runs as", job.run_as === "user" ? "Signed-in user" : "System"],
            ["Queued", fmtDateTime(job.created_at)],
            ["Finished", job.finished_at ? `${fmtDateTime(job.finished_at)} (${timeAgo(job.finished_at)})` : null],
            ["Exit code", job.exit_code ?? null],
            ["Type", job.kind],
          ]} />
          {job.kind === "av_enable" && Array.isArray(job.result?.features) && <AvEnableResult features={job.result.features} />}
          {job.note && <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] break-words whitespace-pre-line text-amber-900">{job.note}</p>}
          <JobOutput job={job} className="max-h-[60vh]" />
        </div>
      )}
    </Drawer>
  );
}

/** Per protection: what an av_enable job turned on, and why the rest stayed off. */
function AvEnableResult({ features }: { features: AvEnableFeatureResult[] }) {
  const tone = (r: AvEnableFeatureResult["result"]) => (r === "turned_on" || r === "already_on" ? "green" : r === "still_off" ? "red" : "yellow");
  if (features.length === 0) return <p className="text-[13px] text-ink-600">Every protection the agent can turn on was already on.</p>;
  return (
    <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200 text-[13px]">
      {features.map((f) => (
        <li key={f.feature} className="px-3 py-2">
          <div className="flex items-center justify-between gap-3">
            <span className="font-medium text-ink-900">{avFeatureLabel(f.feature)}</span>
            <Badge tone={tone(f.result)} dot>{avEnableResultLabel[f.result] ?? f.result}</Badge>
          </div>
          {f.reason && <p className="mt-0.5 text-ink-600">{f.reason}</p>}
          {f.warning && <p className="mt-0.5 text-amber-800">{f.warning}</p>}
        </li>
      ))}
    </ul>
  );
}

type ScriptVar = { name: string; label?: string; type?: string; default?: string; required?: boolean; options?: string[] };
type Script = { id: number; name: string; description: string | null; category: string; language: string; default_run_as: string; variables: ScriptVar[] };

/**
 * Stands in for a stored secret variable value: the server never returns the value itself. Sent back unchanged, it
 * keeps the stored value (server/internal/rmm/script_secrets.go).
 */
export const SECRET_PLACEHOLDER = "__kajigger_secret_set__";

/** Renders a script's run-time variables as a form. Values are strings keyed by variable name. */
export function ScriptVariables({ variables, values, onChange }: { variables: ScriptVar[]; values: Record<string, string>; onChange: (v: Record<string, string>) => void }) {
  if (!variables.length) return null;
  const set = (name: string, v: string) => onChange({ ...values, [name]: v });
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      {variables.map((v) => {
        const val = values[v.name] ?? v.default ?? "";
        const label = v.label || v.name;
        if (v.type === "checkbox") {
          return <div key={v.name} className="flex items-end pb-1.5"><Checkbox checked={val === "true"} onChange={(c) => set(v.name, String(c))} label={label} /></div>;
        }
        if (v.type === "secret") {
          // A stored secret comes back as the placeholder: shown as set, replaced by typing, removed with Clear.
          // Leaving the field alone keeps the stored value.
          const isSet = val === SECRET_PLACEHOLDER;
          return (
            <Field
              key={v.name}
              label={label}
              required={v.required}
              hint={
                <span className="flex items-center justify-between gap-2">
                  <code className="text-[11px]">$env:{v.name}</code>
                  {isSet && <button type="button" className="font-medium text-brand-700 hover:underline" onClick={() => set(v.name, "")}>Clear</button>}
                </span>
              }
            >
              <Input
                type="password"
                autoComplete="new-password"
                required={v.required && !isSet}
                value={isSet ? "" : val}
                placeholder={isSet ? "Set (stored encrypted). Type to replace." : "Not set"}
                onChange={(e) => set(v.name, e.target.value)}
              />
            </Field>
          );
        }
        if (v.type === "file") {
          return (
            <Field
              key={v.name}
              label={label}
              required={v.required}
              hint={<><code className="text-[11px]">$env:{v.name}</code> holds the file's full path on the device (an unpacked zip's folder).</>}
            >
              <LibraryFileSelect value={val} required={v.required} emptyLabel={v.required ? "Choose a file…" : "None"} onChange={(id) => set(v.name, id)} />
            </Field>
          );
        }
        return (
          <Field key={v.name} label={label} required={v.required} hint={<code className="text-[11px]">$env:{v.name}</code>}>
            {v.type === "dropdown" ? (
              <Select value={val} required={v.required} onChange={(e) => set(v.name, e.target.value)}>
                {!v.required && <option value="">—</option>}
                {(v.options ?? []).map((o) => <option key={o} value={o}>{o}</option>)}
              </Select>
            ) : (
              <Input
                type={v.type === "integer" || v.type === "decimal" ? "number" : v.type === "date" ? "date" : v.type === "secret" ? "password" : "text"}
                step={v.type === "decimal" ? "any" : undefined}
                autoComplete="off"
                required={v.required}
                value={val}
                onChange={(e) => set(v.name, e.target.value)}
              />
            )}
          </Field>
        );
      })}
    </div>
  );
}

/**
 * Pick a library script, fill in its variables, and run it on one or more devices.
 * With a single device the caller gets the job id (open a JobDrawer); with several, jobs are queued in bulk.
 */
export function RunScriptDialog({ open, onClose, deviceIds, targetLabel, initialScriptId, onStarted }: {
  open: boolean; onClose: () => void; deviceIds: number[]; targetLabel: string; initialScriptId?: number; onStarted?: (jobId: number | null) => void;
}) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<Script | null>(null);
  const [values, setValues] = useState<Record<string, string>>({});
  const [runAs, setRunAs] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { data } = useQuery({ queryKey: ["scripts-picker"], queryFn: () => api.get<List<Script>>("/rmm/scripts"), enabled: open, staleTime: 30_000 });

  useEffect(() => {
    if (!open) return;
    setQ("");
    setError(null);
    setValues({});
    setRunAs("");
    setSelected(null);
  }, [open]);
  useEffect(() => {
    if (open && initialScriptId && data && !selected) setSelected(data.items.find((s) => s.id === initialScriptId) ?? null);
  }, [open, initialScriptId, data]); // eslint-disable-line react-hooks/exhaustive-deps

  const groups = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const m = new Map<string, Script[]>();
    for (const s of data?.items ?? []) {
      if (needle && !`${s.name} ${s.description ?? ""} ${s.category}`.toLowerCase().includes(needle)) continue;
      m.set(s.category, [...(m.get(s.category) ?? []), s]);
    }
    return [...m.entries()];
  }, [data, q]);

  const run = async () => {
    if (!selected) return;
    setBusy(true);
    setError(null);
    const body = { script_id: selected.id, variables: values, run_as: runAs || undefined };
    try {
      if (deviceIds.length === 1) {
        const res = await api.post<{ job_id: number }>(`/rmm/devices/${deviceIds[0]}/run`, body);
        toast(`Started ${selected.name}`);
        onStarted?.(res.job_id);
      } else {
        const res = await api.post<{ done: number; failed: unknown[] }>("/rmm/devices/bulk", { device_ids: deviceIds, action: "run", run: body });
        toast(`Queued ${selected.name} on ${res.done} device${res.done === 1 ? "" : "s"}${res.failed.length ? `; ${res.failed.length} failed` : ""}`, res.failed.length ? "error" : "success");
        onStarted?.(null);
      }
      invalidate("list", "job");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title="Run a script"
      description={`Target: ${targetLabel}`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={Play} disabled={!selected} loading={busy} onClick={run}>Run{deviceIds.length > 1 ? ` on ${deviceIds.length} devices` : ""}</Button>
        </>
      }
    >
      <div className="grid gap-4 md:grid-cols-5">
        <div className="md:col-span-2">
          <div className="relative mb-2">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-ink-400" />
            <Input className="pl-8" placeholder="Search scripts…" value={q} onChange={(e) => setQ(e.target.value)} autoFocus />
          </div>
          <div className="max-h-80 overflow-y-auto rounded-lg border border-ink-200">
            {!data ? <Loading /> : groups.length === 0 ? <p className="p-4 text-center text-[13px] text-ink-500">No scripts match.</p> : groups.map(([cat, items]) => (
              <div key={cat}>
                <div className="sticky top-0 bg-ink-50 px-3 py-1 text-[11px] font-semibold tracking-wide text-ink-500 uppercase">{cat}</div>
                {items.map((s) => (
                  <button
                    key={s.id}
                    onClick={() => { setSelected(s); setValues({}); setRunAs(""); }}
                    className={cx("block w-full px-3 py-1.5 text-left text-sm hover:bg-ink-50", selected?.id === s.id && "bg-brand-50 text-brand-800 hover:bg-brand-50")}
                  >
                    {s.name}
                  </button>
                ))}
              </div>
            ))}
          </div>
        </div>
        <div className="md:col-span-3">
          {!selected ? (
            <p className="py-10 text-center text-[13px] text-ink-500">Choose a script from the library.</p>
          ) : (
            <div className="space-y-4">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="font-semibold text-ink-900">{selected.name}</h3>
                  <Badge>{selected.language}</Badge>
                </div>
                {selected.description && <p className="mt-1 text-[13px] text-ink-600">{selected.description}</p>}
              </div>
              <ScriptVariables variables={selected.variables ?? []} values={values} onChange={setValues} />
              <Field label="Run as" hint="User context requires someone to be signed in on the device.">
                <Select value={runAs || selected.default_run_as} onChange={(e) => setRunAs(e.target.value)}>
                  <option value="system">System</option>
                  <option value="user">Signed-in user</option>
                </Select>
              </Field>
              <ErrorNote error={error} />
            </div>
          )}
        </div>
      </div>
    </Modal>
  );
}
