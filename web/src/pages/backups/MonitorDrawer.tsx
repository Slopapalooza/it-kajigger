// A backup monitor: its health and days, its results, how to send it results (with sample scripts), and its rules.
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Clock, Eye, FlaskConical, Network, Pause, Pencil, Play, Plus, RefreshCcw, RotateCcw, Trash2,
} from "lucide-react";
import { Fragment, useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, cx, DL, Drawer, ErrorNote, HelpTip, Input, Loading, MetaList, Select, Tabs, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtBytes, fmtDateTime, fmtDuration, plural } from "@/lib/format";
import { useCan, useInvalidate, useMode, useScope } from "@/lib/scope";
import { CopyField } from "@/pages/automation/shared";
import { alertHref } from "@/pages/rmm/AlertDrawer";
import { Ago, dash } from "@/pages/rmm/parts";
import {
  CHANNEL, DayStrip, jobText, keptText, HealthBadge, monitorInput, OnePer, scheduleText, StatusBadge, StepView, useSources, type BackupMonitor, type Channel, type RelayStatus,
  type Rule, type RuleSet, type Run, type Setup,
} from "./shared";
import { MonitorJobs } from "./MonitorJobs";

export function MonitorDrawer({ id, onClose, onEdit }: { id: number | null; onClose: () => void; onEdit: (m: BackupMonitor) => void }) {
  const [tab, setTab] = useState("overview");
  const { data: m, error, isLoading } = useQuery({
    queryKey: ["backups", "monitor", id], enabled: !!id, queryFn: () => api.get<BackupMonitor>(`/rmm/backups/${id}`),
  });
  useEffect(() => setTab("overview"), [id]);
  return (
    <Drawer open={!!id} onClose={onClose} width="max-w-4xl" title={m?.name ?? "Backup monitor"}
      subtitle={m && <MetaList><HealthBadge health={m.health} />{m.source_name}{m.job_match}</MetaList>}
      footer={m && <MonitorActions m={m} onEdit={onEdit} onDeleted={onClose} />}>
      {error ? <ErrorNote error={error} /> : isLoading || !m ? <Loading /> : (
        <Tabs value={tab} onChange={setTab} tabs={[{ id: "overview", label: "Overview" }, { id: "history", label: "History" },
          { id: "setup", label: "Setup" }, { id: "rules", label: "Rules" }]}>
          {tab === "overview" && <Overview m={m} />}
          {tab === "history" && <History m={m} />}
          {tab === "setup" && <SetupTab m={m} />}
          {tab === "rules" && <RulesTab m={m} />}
        </Tabs>
      )}
    </Drawer>
  );
}

function MonitorActions({ m, onEdit, onDeleted }: { m: BackupMonitor; onEdit: (m: BackupMonitor) => void; onDeleted: () => void }) {
  const canWrite = useCan("devices.manage");
  const { confirm, toast } = useFeedback();
  const invalidate = useInvalidate();
  if (!canWrite) return null;
  const pause = async () => {
    try {
      await api.put(`/rmm/backups/${m.id}`, { ...monitorInput(m), enabled: !m.enabled });
      toast(m.enabled ? "Monitor paused" : "Monitor resumed");
      invalidate("backups");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const remove = async () => {
    if (!(await confirm({ title: `Delete ${m.name}?`, message: "Its history is deleted and its open alert is resolved. Results sent to its address or URL stop being recorded.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await api.del(`/rmm/backups/${m.id}`);
      toast("Backup monitor deleted");
      invalidate("backups");
      onDeleted();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <div className="flex w-full flex-wrap items-center gap-2">
      <Button variant="primary" icon={Pencil} onClick={() => onEdit(m)}>Edit</Button>
      <Button variant="secondary" icon={m.enabled ? Pause : Play} onClick={() => void pause()}>{m.enabled ? "Pause" : "Resume"}</Button>
      <span className="flex-1" />
      <Button variant="ghost" icon={Trash2} onClick={() => void remove()}>Delete</Button>
    </div>
  );
}

function Overview({ m }: { m: BackupMonitor }) {
  const scope = useScope();
  // Single company mode has one client, the company: naming it adds nothing.
  const { single } = useMode();
  const canWrite = useCan("devices.manage");
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const collect = async () => {
    try {
      await api.post(`/rmm/backups/${m.id}/collect`);
      toast("Collection queued on " + (m.agent_device_name ?? "the device"));
      invalidate("backups");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const bad = m.health === "failed" || m.health === "missed" || m.health === "blocked";
  return (
    <div className="space-y-4">
      <div className={cx("rounded-lg border px-4 py-3", bad ? "border-red-200 bg-red-50" : m.health === "warning" ? "border-amber-200 bg-amber-50" : "border-ink-200 bg-ink-50")}>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2"><HealthBadge health={m.health} />{m.open_alert_id && <Link to={alertHref(m.open_alert_id, m.client_id)} className="text-[12.5px] text-red-700 hover:underline">Alert open</Link>}</div>
            <p className="mt-1 text-[13px] text-ink-800">{m.health_reason}</p>
            {m.agent_enabled && m.agent_problem && (
              <p className="mt-1 text-[13px] text-amber-800">
                The last collection{m.agent_device_name ? <> on {m.agent_device_name}</> : null} stored no result: {m.agent_problem}
              </p>
            )}
          </div>
          <div>
            <div className="mb-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Last 14 days</div>
            <DayStrip days={m.days} large />
          </div>
        </div>
      </div>
      <MonitorJobs m={m} />
      <DL items={[
        ["Client", single ? null : <Link to={`/c/${m.client_id}/backups`} className="text-brand-700 hover:underline">{m.client_name}</Link>],
        ["Source", m.source_name],
        ["Job", m.job_match || <span className="text-ink-500">Every job</span>],
        ["Last result", m.last_result_at ? (
          <span className="flex flex-wrap items-center gap-2">
            <StatusBadge status={m.last_status} /><Ago ts={m.last_result_at} />
            {/* A monitor that watches more than one job: which one the result came from. */}
            {m.last_job && m.last_job.toLowerCase() !== m.job_match.trim().toLowerCase() && <span className="text-ink-600">· {m.last_job}</span>}
          </span>) : dash],
        ["Last successful backup", m.last_success_at ? <span title={fmtDateTime(m.last_success_at)}><Ago ts={m.last_success_at} /></span> : <span className="text-red-700">Never</span>],
        ["Last message", m.last_message || dash],
        ["Last size", m.last_size_bytes != null ? fmtBytes(m.last_size_bytes) : dash],
        ["Schedule", scheduleText(m.schedule, m.timezone)],
        ["Received via", (["email", "webhook", "snmp", "agent"] as Channel[]).filter((c) => m[`${c}_enabled` as const]).map((c) => CHANNEL[c].label).join(", ") || <span className="text-amber-700">Nothing yet: turn a channel on</span>],
        ["Collected by", m.agent_enabled ? (
          <span className="flex flex-wrap items-center gap-2">
            {m.agent_device_id ? <Link to={scope.to(`/devices/${m.agent_device_id}`)} className="text-brand-700 hover:underline">{m.agent_device_name}</Link> : dash}
            <span className="text-ink-500">every {m.agent_every_minutes % 60 === 0 ? plural(m.agent_every_minutes / 60, "hour") : `${m.agent_every_minutes} minutes`}{m.agent_last_run_at && <>, last <Ago ts={m.agent_last_run_at} /></>}</span>
            {canWrite && <Button size="sm" variant="secondary" icon={RefreshCcw} onClick={() => void collect()}>Collect now</Button>}
          </span>) : null],
        ["SNMP traps relayed by", m.snmp_enabled && m.snmp_relay_device_id ? (
          <span className="flex flex-wrap items-center gap-2">
            <Link to={scope.to(`/devices/${m.snmp_relay_device_id}`)} className="text-brand-700 hover:underline">{m.snmp_relay_device_name}</Link>
            <span className="text-ink-500">on UDP {m.snmp_relay_port}</span>
          </span>) : null],
        ["Protected devices", m.devices.length ? (
          <span className="flex flex-wrap gap-1.5">{m.devices.map((d) => <Link key={d.id} to={scope.to(`/devices/${d.id}`)} className="rounded bg-ink-100 px-1.5 text-[12.5px] text-ink-800 hover:bg-ink-200">{d.name}</Link>)}</span>
        ) : dash],
        ["Alerts", alertsText(m)],
        ["Notes", m.notes ? <span className="whitespace-pre-wrap">{m.notes}</span> : null],
      ].filter(([, v]) => v !== null) as [ReactNode, ReactNode][]} />
    </div>
  );
}

/** "On failure, when missed · Major severity · opens a ticket", or "None" when every alert is off. */
function alertsText(m: BackupMonitor) {
  const when = [m.alert_failure && (m.failures_to_alert > 1 ? `after ${m.failures_to_alert} failures in a row` : "on failure"), m.alert_missed && "when missed",
    m.alert_warning && "on warnings"].filter(Boolean).join(", ");
  if (!when) return "None";
  return [when[0]!.toUpperCase() + when.slice(1), `${m.severity[0]!.toUpperCase()}${m.severity.slice(1)} severity`, m.create_ticket && "opens a ticket",
    !m.notify && "no notifications"].filter(Boolean).join(" · ");
}

function History({ m }: { m: BackupMonitor }) {
  const canWrite = useCan("devices.manage");
  const [status, setStatus] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const [testRun, setTestRun] = useState<number | null>(null);
  const { data, error, isLoading } = useQuery({
    queryKey: ["backups", "runs", m.id, status],
    queryFn: () => api.get<List<Run> & { kept_days?: number }>(`/rmm/backups/${m.id}/runs`, { status: status || undefined, limit: 200 }),
  });
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <Select className="w-44" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status">
          <option value="">All results</option><option value="failed">Failures</option><option value="warning">Warnings</option>
          <option value="success">Successes</option><option value="running">Started</option>
        </Select>
        {data && <span className="text-[13px] text-ink-500">{plural(data.total, "result")}{keptText(data.kept_days)}</span>}
      </div>
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (data?.items.length ?? 0) === 0 ? (
        <p className="py-8 text-center text-[13px] text-ink-500">No results yet. See Setup for how to send them.</p>
      ) : (
        <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
          {data!.items.map((r) => {
            const Icon = CHANNEL[r.channel]?.icon;
            return (
              <li key={r.id} className="px-3 py-2">
                <div className="flex items-start gap-3">
                  <div className="w-20 shrink-0"><StatusBadge status={r.status} /></div>
                  <div className="min-w-0 flex-1 text-[13px]">
                    <div className="flex flex-wrap items-center gap-x-2 text-ink-900">
                      <span title={`Received ${fmtDateTime(r.received_at)}`}>{fmtDateTime(r.finished_at ?? r.started_at ?? r.received_at)}</span>
                      {Icon && <span className="flex items-center gap-1 text-[12px] text-ink-500"><Icon className="size-3.5" />{CHANNEL[r.channel].label}</span>}
                      {(r.job || r.part) && <span className="text-[12px] text-ink-600">{jobText(r.job, r.part)}</span>}
                    </div>
                    <div className="text-[12px] text-ink-500">
                      {[r.duration_seconds != null ? fmtDuration(r.duration_seconds) : null, r.size_bytes != null ? fmtBytes(r.size_bytes) : null].filter(Boolean).join(" · ")}
                    </div>
                    {r.message && <div className="text-[12.5px] break-words text-ink-700">{r.message}</div>}
                  </div>
                  {r.has_raw && (
                    <div className="flex shrink-0 gap-1">
                      {canWrite && r.channel !== "agent" && r.channel !== "api" && <Button size="sm" variant="ghost" icon={FlaskConical} onClick={() => setTestRun(r.id)}>Test rules</Button>}
                      <Button size="sm" variant="ghost" icon={open === r.id ? ChevronDown : ChevronRight} onClick={() => setOpen(open === r.id ? null : r.id)}>What arrived</Button>
                    </div>
                  )}
                </div>
                {open === r.id && <RawView monitorId={m.id} runId={r.id} />}
              </li>
            );
          })}
        </ul>
      )}
      {testRun && <RunTest m={m} runId={testRun} onClose={() => setTestRun(null)} />}
    </div>
  );
}

function RawView({ monitorId, runId }: { monitorId: number; runId: number }) {
  const { data, error } = useQuery({ queryKey: ["backups", "run", runId], queryFn: () => api.get<Run>(`/rmm/backups/${monitorId}/runs/${runId}`) });
  if (error) return <ErrorNote error={error} />;
  if (!data) return <Loading />;
  return <pre className="mt-2 max-h-72 overflow-auto rounded-md border border-ink-200 bg-ink-50 px-3 py-2 font-mono text-[12px] whitespace-pre-wrap text-ink-800">{data.raw}</pre>;
}

function RunTest({ m, runId, onClose }: { m: BackupMonitor; runId: number; onClose: () => void }) {
  const { data, error } = useQuery({
    queryKey: ["backups", "test-run", m.id, runId],
    queryFn: () => api.post<TestResult>(`/rmm/backups/${m.id}/test`, { run_id: runId }),
  });
  return (
    <Card title="Today's rules on that result" actions={<Button size="sm" variant="ghost" onClick={onClose}>Close</Button>}>
      {error ? <ErrorNote error={error} /> : !data ? <Loading /> : <TestResultView r={data} />}
    </Card>
  );
}

function SetupTab({ m }: { m: BackupMonitor }) {
  const canWrite = useCan("devices.manage");
  const { confirm, toast } = useFeedback();
  const [revealed, setRevealed] = useState<Setup | null>(null);
  const { data, error, isLoading, refetch } = useQuery({ queryKey: ["backups", "setup", m.id], queryFn: () => api.get<Setup>(`/rmm/backups/${m.id}/setup`) });
  useEffect(() => setRevealed(null), [m.id]);
  const reveal = async () => {
    try {
      setRevealed(await api.post<Setup>(`/rmm/backups/${m.id}/setup/reveal`));
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const rotate = async () => {
    if (!(await confirm({ title: "Replace the webhook URL?", message: "The current URL stops working at once. Update the scripts that use it.", confirmLabel: "Replace", danger: true }))) return;
    try {
      await api.post(`/rmm/backups/${m.id}/webhook/rotate`);
      toast("Webhook URL replaced");
      setRevealed(null);
      await refetch();
      await reveal();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const rotateEmail = async () => {
    if (!(await confirm({ title: "Replace this monitor's email address?", message: "Mail sent to the current address goes to Unmatched from now on. Update the backup product's notification settings.", confirmLabel: "Replace", danger: true }))) return;
    try {
      await api.post(`/rmm/backups/${m.id}/email/rotate`);
      toast("Email address replaced");
      setRevealed(null);
      await refetch();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  if (error) return <ErrorNote error={error} />;
  if (isLoading || !data) return <Loading />;
  const s = revealed ?? data;
  const order: Channel[] = [...s.channels].sort((a, b) => Number(!!s[b]?.enabled) - Number(!!s[a]?.enabled));
  const secrets = [s.channels.includes("webhook") && "webhook URL", s.channels.includes("snmp") && "community string"].filter(Boolean) as string[];
  // Only worth saying when a channel in use has a script that names the job.
  const namesJob = order.some((c) => s[c]?.enabled && s[c]!.steps.some((st) => `${st.text}${st.code ?? ""}`.includes("YOUR JOB NAME")));
  return (
    <div className="space-y-4">
      {!s.revealed && canWrite && secrets.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-ink-200 bg-ink-50 px-3 py-2">
          <p className="text-[13px] text-ink-700">
            The {secrets.join(" and ")} {secrets.length > 1 ? "are" : "is"} hidden. Showing {secrets.length > 1 ? "them fills them" : "it fills it"} into the scripts below, and is recorded in the audit log.
          </p>
          <Button size="sm" variant="primary" icon={Eye} onClick={() => void reveal()}>Show {s.channels.includes("webhook") ? "URL" : "community"} and scripts</Button>
        </div>
      )}
      {s.job_missing && namesJob && (
        <p className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />This monitor takes every job, so scripts that name a job say YOUR JOB NAME: set the job on the monitor to fill it in, or edit the scripts.
        </p>
      )}
      {order.map((c) => {
        const sec = s[c];
        if (!sec) return null;
        const Icon = CHANNEL[c].icon;
        return (
          <Card key={c} title={<span className="flex items-center gap-2"><Icon className="size-4 text-ink-500" />{CHANNEL[c].label}</span>}
            actions={sec.enabled ? <Badge tone="green">On</Badge> : <Badge tone="gray">Off: turn it on in Edit</Badge>}>
            <div className={cx("space-y-4", !sec.enabled && "opacity-75")}>
              <OnePer text={sec.one_per} />
              {c === "email" && s.email && (s.email.address
                ? (
                  <div className="space-y-1.5">
                    <CopyField label="This monitor's address" value={s.email.address} hint={<>Email to it is read as this backup's result and never becomes a ticket. Results that no monitor claims can go to the shared address {s.email.shared}.</>} />
                    {canWrite && <Button size="sm" variant="ghost" icon={RotateCcw} onClick={() => void rotateEmail()}>Replace address</Button>}
                  </div>
                )
                : <p className="text-[13px] text-amber-800">Monitor addresses are built on the ticket mailbox. <Link to="/admin/ticket-email" className="font-semibold underline-offset-2 hover:underline">Set up ticket email</Link> first.</p>)}
              {c === "webhook" && s.webhook && (
                <div className="space-y-1.5">
                  <CopyField label="This monitor's URL" value={s.webhook.url} hint="POST (or GET) a result to it. Anyone with the URL can post results for this monitor." />
                  {s.revealed && canWrite && <Button size="sm" variant="ghost" icon={RotateCcw} onClick={() => void rotate()}>Replace URL</Button>}
                </div>
              )}
              {c === "snmp" && s.snmp && (s.snmp.relay ? <RelayView relay={s.snmp.relay} host={s.snmp.host} port={s.snmp.port} source={s.snmp.source} /> : (
                <div className="space-y-1.5 text-[13px]">
                  {s.snmp.listening
                    ? <p className="text-ink-700">Send traps to <span className="font-mono">{s.snmp.host}:{s.snmp.port}</span> (UDP){s.snmp.source ? <>, from {s.snmp.source}</> : null}.</p>
                    : <p className="flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900"><AlertTriangle className="mt-0.5 size-4 shrink-0" />The SNMP trap receiver is off on this server. Set KAJIGGER_SNMP_LISTEN (for example :162) and open UDP {s.snmp.port} to it, or edit the monitor to receive traps through an agent on the backup server's network.</p>}
                </div>
              ))}
              {sec.steps.map((st, i) => <StepView key={i} step={st} n={sec.steps.filter((x) => x.title).length > 1 && st.title ? sec.steps.slice(0, i + 1).filter((x) => x.title).length : undefined} />)}
            </div>
          </Card>
        );
      })}
    </div>
  );
}

/** Where relayed traps go, and how the relay is doing. */
function RelayView({ relay, host, port, source }: { relay: RelayStatus; host: string; port: string; source: string }) {
  const scope = useScope();
  const name = relay.device_name ?? `Device ${relay.device_id}`;
  const st = relay.state;
  const listening = st?.ports.find((p) => String(p.port) === port);
  const notes: { tone: "ok" | "warn" | "bad" | "info"; text: ReactNode }[] = [];
  if (relay.missing) notes.push({ tone: "bad", text: "The relay device was deleted. Edit the monitor to choose another." });
  else if (relay.unsupported_version) notes.push({ tone: "bad", text: <>The agent on {name} is version {relay.unsupported_version}, which cannot relay traps. Update it to 0.1.19 or later.</> });
  else if (!relay.online) notes.push({ tone: "warn", text: <>{name} is offline. While its agent runs but cannot reach the server, it keeps up to 500 traps and sends them later.</> });
  if (!relay.missing && !relay.unsupported_version) {
    if (listening?.listening) notes.push({ tone: "ok", text: <>Listening on UDP {port}.</> });
    else if (listening?.error) notes.push({ tone: "bad", text: <>{listening.error}. Stop that program, or choose another port on the monitor (and in the backup product).</> });
    else if (relay.online) notes.push({ tone: "info", text: "Waiting for the agent to report that it listens." });
    if (st?.firewall === "ok") notes.push({ tone: "ok", text: <>Windows Firewall lets UDP {port} in from {relay.desired?.allow.join(", ")} only.</> });
    else if (st?.firewall === "failed") notes.push({ tone: "bad", text: <>The agent could not add its Windows Firewall rule: {st.firewall_error}. Allow UDP {port} in to itkj-agent.exe on {name}.</> });
    else if (st?.firewall === "skipped") notes.push({ tone: "warn", text: <>The agent runs in safe mode and did not change the firewall: allow UDP {port} in on {name}.</> });
    else if (st?.firewall === "unmanaged") notes.push({ tone: "warn", text: <>The agent does not manage this device's firewall: allow UDP {port} in on {name}.</> });
  }
  const toneClass = { ok: "text-green-800", warn: "text-amber-800", bad: "text-red-700", info: "text-ink-600" };
  return (
    <div className="space-y-2 text-[13px]">
      <p className="text-ink-700">
        Send traps to <span className="font-mono">{host}:{port}</span> (UDP){source ? <>, from {source}</> : null}. The agent on{" "}
        <Link to={scope.to(`/devices/${relay.device_id}`)} className="font-medium text-brand-700 hover:underline">{name}</Link> forwards them over its own connection.
        {relay.addresses && relay.addresses.length > 1 && <> Its other addresses: {relay.addresses.slice(1).join(", ")}.</>}
      </p>
      <ul className="space-y-1 rounded-md border border-ink-200 bg-ink-50 px-3 py-2">
        {notes.map((n, i) => (
          <li key={i} className={cx("flex items-start gap-2", toneClass[n.tone])}>
            {n.tone === "ok" ? <CheckCircle2 className="mt-0.5 size-4 shrink-0" /> : n.tone === "info" ? <Clock className="mt-0.5 size-4 shrink-0" /> : <AlertTriangle className="mt-0.5 size-4 shrink-0" />}
            <span>{n.text}</span>
          </li>
        ))}
        <li className="flex items-start gap-2 text-ink-600">
          <Network className="mt-0.5 size-4 shrink-0" />
          <span>{relay.last_trap_at
            ? <>Last trap <Ago ts={relay.last_trap_at} /> from {relay.last_trap_from}; {relay.traps} forwarded in all.</>
            : "No traps forwarded yet."}{st && st.dropped > 0 ? <> The agent left out {st.dropped} packets since it started (not SNMP, from another sender, or too many at once).</> : null}</span>
        </li>
      </ul>
    </div>
  );
}

// ---------------------------------------------------------------- rules

type TestResult = {
  outcome: { status: string; ignored: boolean; reason: string; job: string; part: string; message: string; explicit: boolean };
  fields: { field: string; value: string }[]; job_matches: boolean; note: string;
};

const OPS = [
  { value: "contains", label: "contains" }, { value: "not_contains", label: "does not contain" }, { value: "equals", label: "is" },
  { value: "matches", label: "matches pattern" }, { value: "present", label: "is set" }, { value: "absent", label: "is not set" },
];
const FIELDS: Record<string, string[]> = {
  email: ["subject", "body", "from", "to", "any"],
  webhook: ["status", "job", "host", "message", "body", "any"],
  snmp: ["trap", "varbinds", "source", "any"],
};
const SAMPLE: Record<string, string> = {
  email: "From: veeam@client.com\nSubject: [Failed] Daily Backup (3 machines)\n\nPaste a real notification here, headers first.",
  webhook: '{"status": "failed", "job": "Daily Backup", "message": "Repository is offline"}',
  snmp: "trap = 1.3.6.1.4.1.31023.1.1.1.0.1\n1.3.6.1.4.1.31023.1.1.102 = Daily Backup\n1.3.6.1.4.1.31023.1.1.103 = Failed",
};

function RulesTab({ m }: { m: BackupMonitor }) {
  const { data: sources } = useSources();
  const src = sources?.items.find((s) => s.key === m.source);
  const channels = (src?.channels ?? []).filter((c): c is "email" | "webhook" | "snmp" => c !== "agent");
  const [channel, setChannel] = useState<"email" | "webhook" | "snmp" | null>(null);
  const ch = channel && channels.includes(channel) ? channel : channels[0];
  if (!src) return <Loading />;
  if (!ch) return <p className="py-6 text-center text-[13px] text-ink-500">{src.name} reports through the agent, whose results need no rules.</p>;
  return (
    <div className="space-y-3">
      {channels.length > 1 && (
        <div className="flex gap-1.5">
          {channels.map((c) => (
            <button key={c} type="button" onClick={() => setChannel(c)} className={cx("rounded-full border px-3 py-1 text-[13px]", c === ch ? "border-brand-600 bg-brand-600 text-white" : "border-ink-200 text-ink-700 hover:bg-ink-50")}>
              {CHANNEL[c].label}{m.rules?.[c] ? " (custom)" : ""}
            </button>
          ))}
        </div>
      )}
      <RuleEditor key={`${m.id}-${ch}`} m={m} channel={ch} preset={src[ch]!} />
    </div>
  );
}

const clone = (rs: RuleSet): RuleSet => JSON.parse(JSON.stringify(rs));

function RuleEditor({ m, channel, preset }: { m: BackupMonitor; channel: "email" | "webhook" | "snmp"; preset: RuleSet }) {
  const canWrite = useCan("devices.manage");
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const custom = m.rules?.[channel];
  const [rs, setRs] = useState<RuleSet>(clone(custom ?? preset));
  const [sample, setSample] = useState("");
  const [result, setResult] = useState<TestResult | null>(null);
  const [testError, setTestError] = useState<unknown>(null);
  const dirty = JSON.stringify(rs) !== JSON.stringify(custom ?? preset);

  const save = async (next: RuleSet | null) => {
    try {
      const rules = { ...(m.rules ?? {}) } as Record<string, RuleSet>;
      if (next) rules[channel] = next;
      else delete rules[channel];
      await api.put(`/rmm/backups/${m.id}`, { ...monitorInput(m), rules: Object.keys(rules).length ? rules : null });
      toast(next ? "Rules saved" : "Back to the preset rules");
      if (!next) setRs(clone(preset));
      invalidate("backups");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const test = async () => {
    setTestError(null);
    try {
      setResult(await api.post<TestResult>(`/rmm/backups/${m.id}/test`, { channel, rules: rs, text: sample || SAMPLE[channel] }));
    } catch (e) {
      setTestError(e);
      setResult(null);
    }
  };
  const list = (key: "only" | "failure" | "warning" | "running" | "success", title: string, hint: string, tone: string) => {
    const rules = rs[key] ?? [];
    const update = (next: Rule[]) => setRs({ ...rs, [key]: next });
    return (
      <div className={cx("rounded-lg border px-3 py-2.5", tone)}>
        <div className="mb-1.5 flex items-center justify-between gap-2">
          <div><span className="text-[13px] font-semibold text-ink-900">{title}</span> <span className="text-[12px] text-ink-500">{hint}</span></div>
          {canWrite && <Button size="sm" variant="ghost" icon={Plus} onClick={() => update([...rules, { field: FIELDS[channel][0], op: "contains", value: "" }])}>Rule</Button>}
        </div>
        {rules.length === 0 ? <p className="text-[12.5px] text-ink-400">No rules.</p> : (
          <div className="space-y-1.5">
            {rules.map((r, i) => (
              <div key={i} className="flex flex-wrap items-center gap-1.5">
                <Input list={`bk-fields-${channel}`} className="h-8 w-44 font-mono text-[12.5px]" value={r.field} aria-label="Field"
                  onChange={(e) => update(rules.map((x, j) => (j === i ? { ...x, field: e.target.value } : x)))} />
                <Select className="h-8 w-40" value={r.op} aria-label="Test" onChange={(e) => update(rules.map((x, j) => (j === i ? { ...x, op: e.target.value } : x)))}>
                  {OPS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                </Select>
                {r.op !== "present" && r.op !== "absent" && (
                  <Input className="h-8 min-w-40 flex-1 font-mono text-[12.5px]" value={r.value} aria-label="Value"
                    onChange={(e) => update(rules.map((x, j) => (j === i ? { ...x, value: e.target.value } : x)))} />
                )}
                {canWrite && <Button size="sm" variant="ghost" icon={Trash2} aria-label="Remove rule" onClick={() => update(rules.filter((_, j) => j !== i))} />}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  };
  return (
    <div className="space-y-3">
      <datalist id={`bk-fields-${channel}`}>{FIELDS[channel].map((f) => <option key={f} value={f} />)}</datalist>
      <p className="text-[13px] text-ink-600">
        {custom ? "This monitor has its own rules." : "These are the preset's rules. Change them to give this monitor its own."} The first list with a matching rule decides, from the top.
        Patterns are regular expressions and ignore case. {channel === "snmp" ? "Fields are variable OIDs (without the leading dot)." : channel === "webhook" ? "JSON fields use dots: fields.type." : ""}
      </p>
      {list("only", "Only messages where", "every rule matches (others are skipped)", "border-ink-200")}
      {list("failure", "Failure when", "any rule matches", "border-red-200 bg-red-50/40")}
      {list("warning", "Warning when", "any rule matches", "border-amber-200 bg-amber-50/40")}
      {list("running", "Running when", "any rule matches (a start, not a result)", "border-blue-200 bg-blue-50/30")}
      {list("success", "Success when", "any rule matches", "border-emerald-200 bg-emerald-50/40")}
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="block text-[13px]"><span className="inline-flex items-center gap-1 font-medium text-ink-700">When no rule matches<HelpTip>A warning counted this way does not end a failure: the message does not say that the backup ran.</HelpTip></span>
          <Select className="mt-1" value={rs.otherwise || "warning"} onChange={(e) => setRs({ ...rs, otherwise: e.target.value })}>
            <option value="warning">Count it as a warning</option><option value="failed">Count it as a failure</option><option value="ignore">Skip it</option>
          </Select>
        </label>
        <label className="block text-[13px]"><span className="inline-flex items-center gap-1 font-medium text-ink-700">Message from field<HelpTip>The field whose value is shown as the result's message.</HelpTip></span>
          <Input className="mt-1 font-mono text-[12.5px]" list={`bk-fields-${channel}`} value={rs.message_field ?? ""} onChange={(e) => setRs({ ...rs, message_field: e.target.value })} placeholder="subject" />
        </label>
        <label className="block text-[13px]"><span className="inline-flex items-center gap-1 font-medium text-ink-700">Job name from field<HelpTip>The field that names the backup job. The monitor's job setting is compared with it.</HelpTip></span>
          <Input className="mt-1 font-mono text-[12.5px]" list={`bk-fields-${channel}`} value={rs.job_field ?? ""} onChange={(e) => setRs({ ...rs, job_field: e.target.value })} placeholder="subject" />
        </label>
        <label className="block text-[13px]"><span className="inline-flex items-center gap-1 font-medium text-ink-700">Job pattern<HelpTip>A regular expression run on the job name field. Its first group in parentheses (or else the whole match) is the job name, for example "Job (.+) finished".</HelpTip></span>
          <Input className="mt-1 font-mono text-[12.5px]" value={rs.job_pattern ?? ""} onChange={(e) => setRs({ ...rs, job_pattern: e.target.value })} placeholder="Optional: (.+) captures the job" />
        </label>
        <label className="block text-[13px]"><span className="inline-flex items-center gap-1 font-medium text-ink-700">Tell jobs with one name apart by field<HelpTip>The field that names the task, plan, or computer. Two values of it are two jobs, each with its own state, even when their job name is the same. A comma joins fields that all count, as in fields.type, fields.hostname.</HelpTip></span>
          <Input className="mt-1 font-mono text-[12.5px]" list={`bk-fields-${channel}`} value={rs.part_field ?? ""} onChange={(e) => setRs({ ...rs, part_field: e.target.value })} placeholder="Optional" />
        </label>
        <label className="block text-[13px]"><span className="inline-flex items-center gap-1 font-medium text-ink-700">Its pattern<HelpTip>A regular expression run on that field. Its groups in parentheses (or else the whole match) tell the jobs apart. Leave out anything that changes with each run, such as a date.</HelpTip></span>
          <Input className="mt-1 font-mono text-[12.5px]" value={rs.part_pattern ?? ""} onChange={(e) => setRs({ ...rs, part_pattern: e.target.value })} placeholder="Optional: on (.+) captures the computer" />
        </label>
      </div>
      {!(rs.job_field ?? "").trim() && (
        <OnePer text="These rules read no job name, so all results count as one backup and a success of one job hides the failure of another. Say above which field names the job, or use one monitor per job." />
      )}
      {canWrite && (
        <div className="flex flex-wrap gap-2">
          <Button variant="primary" disabled={!dirty} onClick={() => void save(rs)}>Save rules</Button>
          {dirty && <Button variant="secondary" onClick={() => setRs(clone(custom ?? preset))}>Undo changes</Button>}
          {custom && <Button variant="ghost" icon={RotateCcw} onClick={() => void save(null)}>Use the preset rules</Button>}
        </div>
      )}
      {canWrite && <Card title={<span className="flex items-center gap-2"><FlaskConical className="size-4 text-ink-500" />Test the rules</span>}>
        <div className="space-y-2">
          <Textarea rows={6} className="font-mono text-[12px]" value={sample} onChange={(e) => setSample(e.target.value)} placeholder={SAMPLE[channel]} />
          <div className="flex items-center gap-2">
            <Button variant="secondary" icon={FlaskConical} onClick={() => void test()}>Test{dirty ? " these rules" : ""}</Button>
            <span className="text-[12px] text-ink-500">{channel === "email" ? "Paste the message with its From and Subject lines, a blank line, then the body." : channel === "snmp" ? "One variable per line: oid = value." : "Paste the body as the product sends it."} History › Test rules tries a stored result.</span>
          </div>
          {testError ? <ErrorNote error={testError} /> : null}
          {result && <TestResultView r={result} />}
        </div>
      </Card>}
    </div>
  );
}

function TestResultView({ r }: { r: TestResult }) {
  const o = r.outcome;
  return (
    <div className="space-y-2 text-[13px]">
      <div className="flex flex-wrap items-center gap-2">
        {o.ignored ? <Badge tone="gray">Skipped</Badge> : <StatusBadge status={o.status} />}
        <span className="text-ink-800">{r.note}</span>
      </div>
      <DL items={[["Decided by", o.reason], ["Job", jobText(o.job, o.part) || dash], ["Message", o.message || dash]]} />
      <details>
        <summary className="cursor-pointer text-[12.5px] text-ink-600">Fields the rules can use ({r.fields.length})</summary>
        <table className="mt-1.5 w-full text-[12px]">
          <tbody>
            {r.fields.map((f) => (
              <Fragment key={f.field}>
                <tr className="border-t border-ink-100 align-top"><td className="py-1 pr-3 font-mono whitespace-nowrap text-ink-700">{f.field}</td><td className="py-1 break-all text-ink-900">{f.value}</td></tr>
              </Fragment>
            ))}
          </tbody>
        </table>
      </details>
    </div>
  );
}
