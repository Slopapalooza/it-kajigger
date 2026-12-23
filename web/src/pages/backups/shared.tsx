// Backup monitors: types, labels, and the small pieces the page, drawer, and form share.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Bot, Download, Mail, Network, Webhook, type LucideIcon } from "lucide-react";
import { Badge, Button, cx, Select, Tooltip, type Tone } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { CopyButton } from "@/pages/automation/shared";

export type Channel = "email" | "webhook" | "snmp" | "agent";
export type Health = "ok" | "warning" | "failed" | "missed" | "blocked" | "running" | "pending" | "paused";
export type RunStatus = "success" | "warning" | "failed" | "running";

export type Rule = { field: string; op: string; value: string };
export type RuleSet = {
  only?: Rule[]; failure: Rule[]; warning: Rule[]; running?: Rule[]; success: Rule[]; otherwise: string;
  job_field?: string; job_pattern?: string; message_field?: string;
  /** What tells jobs with one name apart: the task, plan, or computer the message names. */
  part_field?: string; part_pattern?: string;
};
export type Schedule = { type: "interval" | "days" | "failures" | "none"; hours?: number; days?: number[]; due?: string };

export type BackupSource = {
  key: string; name: string; platform: string; summary: string; channels: Channel[]; job_label: string; job_hint: string; schedule: Schedule;
  email?: RuleSet; webhook?: RuleSet; snmp?: RuleSet; agent_script?: string; agent_product?: string;
  /** The agent's report script lists the product's jobs, so the form can offer them. */
  lists_jobs?: boolean;
  /** By channel: what needs a monitor of its own, because the product's messages do not tell it apart. */
  one_per?: Partial<Record<Channel, string>>;
};

/** The jobs a device's backup product has, as its report script last listed them (GET /rmm/devices/{id}/backup-jobs). */
export type DeviceBackupJobs = {
  device_id: number; device_name: string; online: boolean; source: string; jobs: { name: string; type?: string; scheduled?: boolean }[];
  collected_at: string | null; pending: boolean; problem: string;
};

export type Day = { date: string; status: "success" | "warning" | "failed" | "missed" | "none"; count: number };

/** A job a monitor hears from, with its own state. `job` is "" for results that name no job, and `part` is what tells the
 * job apart from others with its name. */
export type MonitorJob = {
  id: number; job: string; part: string; health: Health; health_reason: string; last_status: RunStatus; last_result_at: string | null;
  last_success_at: string | null; last_message: string; last_size_bytes: number | null; consecutive_failures: number;
  /** When this job's own result is due; null: only the monitor's schedule applies. */
  schedule: Schedule | null; created_at: string;
};

export type BackupMonitor = {
  id: number; client_id: number; client_name: string; name: string; source: string; source_name: string; job_match: string; notes: string;
  enabled: boolean; email_enabled: boolean; email_address: string; email_from: string; webhook_enabled: boolean; snmp_enabled: boolean;
  snmp_source: string; has_snmp_community: boolean; snmp_relay_device_id: number | null; snmp_relay_device_name: string | null;
  snmp_relay_port: number; agent_enabled: boolean; agent_device_id: number | null; agent_device_name: string | null;
  agent_every_minutes: number; agent_last_run_at: string | null; agent_problem: string; rules: Partial<Record<"email" | "webhook" | "snmp", RuleSet>> | null;
  schedule: Schedule; timezone: string; alert_failure: boolean; alert_warning: boolean; alert_missed: boolean; failures_to_alert: number;
  severity: string; notify: boolean; create_ticket: boolean; health: Health; health_reason: string; last_status: RunStatus | null;
  last_result_at: string | null; last_success_at: string | null; last_message: string; last_job: string; last_size_bytes: number | null;
  consecutive_failures: number; created_at: string; devices: { id: number; name: string; online: boolean }[]; open_alert_id: number | null;
  days: Day[];
  /** On a single monitor (GET /rmm/backups/{id}), not in lists. */
  jobs?: MonitorJob[];
  /** The most jobs a monitor keeps. */
  jobs_limit?: number;
};

export type Run = {
  id: number; status: RunStatus; channel: Channel | "api"; job: string; part: string; started_at: string | null; finished_at: string | null; received_at: string;
  size_bytes: number | null; duration_seconds: number | null; message: string; has_raw: boolean; raw?: string;
};

export type Unmatched = {
  id: number; channel: Channel | "api"; client_id: number | null; client_name: string | null; device_id: number | null; device_name: string | null;
  source: string; source_name: string; sender: string; job: string; status: RunStatus | null; summary: string; raw: string; count: number;
  first_seen_at: string; last_seen_at: string;
};

export type Step = { title?: string; text: string; code?: string; lang?: string; file?: string };

/** The agent that relays a monitor's SNMP traps, and what it last reported. */
export type RelayStatus = {
  device_id: number; device_name?: string; agent_version?: string; online?: boolean; addresses?: string[]; missing?: boolean;
  desired?: { ports: number[]; allow: string[] }; sent_at?: string | null; unsupported_version?: string | null;
  state?: {
    ports: { port: number; listening: boolean; error: string | null }[]; firewall: "ok" | "failed" | "skipped" | "unmanaged" | "none" | "";
    firewall_error: string | null; received: number; forwarded: number; dropped: number; queued: number;
  };
  state_at?: string | null; traps?: number; last_trap_at?: string | null; last_trap_from?: string;
};
export type Setup = {
  source: string; source_name: string; channels: Channel[]; revealed: boolean; job_missing: boolean;
  email?: { enabled: boolean; one_per: string; address: string; shared: string; sender: string; steps: Step[] };
  webhook?: { enabled: boolean; one_per: string; url: string; steps: Step[] };
  snmp?: { enabled: boolean; one_per: string; listening: boolean; host: string; port: string; community: string; source: string; relay?: RelayStatus; steps: Step[] };
  agent?: { enabled: boolean; one_per: string; script: string; device_id: number | null; every_minutes: number; steps: Step[] };
};

export const HEALTH: Record<Health, { label: string; tone: Tone }> = {
  ok: { label: "Healthy", tone: "green" }, warning: { label: "Warning", tone: "yellow" }, failed: { label: "Failed", tone: "red" },
  missed: { label: "Missed", tone: "red" }, blocked: { label: "Not receiving", tone: "red" }, running: { label: "Running", tone: "blue" }, pending: { label: "Waiting", tone: "gray" },
  paused: { label: "Paused", tone: "gray" },
};

/** The health states that are not self-explanatory, for the help tip on a Health heading. */
export const HEALTH_HELP = "Missed: a due result did not arrive. Not receiving: the agent that relays the monitor's SNMP traps is offline or cannot take them. Waiting: no result yet, or no backup on record yet.";

export const STATUS: Record<string, { label: string; tone: Tone }> = {
  success: { label: "Success", tone: "green" }, warning: { label: "Warning", tone: "yellow" }, failed: { label: "Failed", tone: "red" },
  running: { label: "Running", tone: "blue" },
};

export const CHANNEL: Record<string, { label: string; icon: LucideIcon }> = {
  email: { label: "Email", icon: Mail }, webhook: { label: "Webhook", icon: Webhook }, snmp: { label: "SNMP trap", icon: Network },
  agent: { label: "Agent", icon: Bot }, api: { label: "API", icon: Webhook },
};

export function HealthBadge({ health, label }: { health: Health; label?: string }) {
  const h = HEALTH[health] ?? HEALTH.pending;
  return <Badge tone={h.tone} dot>{label ?? h.label}</Badge>;
}

export function StatusBadge({ status }: { status: string | null | undefined }) {
  if (!status) return null;
  const s = STATUS[status] ?? { label: status, tone: "gray" as Tone };
  return <Badge tone={s.tone}>{s.label}</Badge>;
}

export function ChannelIcons({ m }: { m: BackupMonitor }) {
  const on = (["email", "webhook", "snmp", "agent"] as Channel[]).filter((c) => m[`${c}_enabled` as const]);
  if (on.length === 0) return <span className="text-[12px] text-ink-400">None</span>;
  return (
    <span className="flex items-center gap-1.5">
      {on.map((c) => {
        const Icon = CHANNEL[c].icon;
        return <Tooltip key={c} content={CHANNEL[c].label}><span><Icon className="size-4 text-ink-500" /></span></Tooltip>;
      })}
    </span>
  );
}

const dayTone: Record<Day["status"], string> = {
  success: "bg-emerald-500", warning: "bg-amber-400", failed: "bg-red-500", missed: "border-2 border-red-500 bg-white", none: "bg-ink-100",
};
const dayLabel: Record<Day["status"], string> = { success: "Success", warning: "Warning", failed: "Failed", missed: "Missed", none: "No result" };

/** The last days, oldest first: each day's latest result, and with several jobs the worst of theirs. */
export function DayStrip({ days, large }: { days: Day[]; large?: boolean }) {
  return (
    <div className="flex items-center gap-[3px]" aria-label="Results by day">
      {days.map((d) => (
        <Tooltip key={d.date} content={`${new Date(d.date + "T12:00:00").toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" })}: ${dayLabel[d.status]}${d.count > 1 ? ` (${d.count} results)` : ""}`}>
          <span className={cx("inline-block shrink-0 rounded-[3px]", large ? "size-4" : "size-2.5", dayTone[d.status])} />
        </Tooltip>
      ))}
    </div>
  );
}

export const WEEKDAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

export const SEVERITIES = ["minor", "moderate", "major", "critical"];

export const browserZone = (() => {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
})();

const zones: string[] = (() => {
  try {
    const list = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.("timeZone") ?? [];
    return list.length ? (list.includes("UTC") ? list : ["UTC", ...list]) : ["UTC", browserZone];
  } catch {
    return ["UTC", browserZone];
  }
})();

/** IANA time zones. With `emptyLabel`, the first option is "" (no zone of its own) under that label. */
export function TimeZoneSelect({ value, onChange, emptyLabel }: { value: string; onChange: (v: string) => void; emptyLabel?: string }) {
  const list = !value || zones.includes(value) ? zones : [value, ...zones];
  return (
    <Select value={value} onChange={(e) => onChange(e.target.value)}>
      {emptyLabel !== undefined && <option value="">{emptyLabel}</option>}
      {list.map((z) => <option key={z} value={z}>{z}</option>)}
    </Select>
  );
}

/** Whether a job match names a single job, so that every result of the monitor is that job's. */
export const namesOneJob = (match: string) => match.trim() !== "" && !match.includes("*");

/** A job's name with what tells it apart: "store1 (Verify)". */
export const jobText = (job: string, part: string | undefined) => (part ? (job ? `${job} (${part})` : part) : job);

/** What needs a monitor of its own because a channel's messages do not tell it apart. */
export function OnePer({ text }: { text: string | undefined }) {
  if (!text) return null;
  return (
    <p className="flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[12.5px] text-amber-900">
      <AlertTriangle className="mt-0.5 size-4 shrink-0" />{text}
    </p>
  );
}

export function scheduleText(s: Schedule, tz?: string) {
  switch (s.type) {
    case "interval": return `A result at least every ${s.hours ?? 26} hours`;
    case "days": {
      const days = [...(s.days ?? [])].sort();
      const list = days.length === 7 ? "every day" : days.join(",") === "1,2,3,4,5" ? "weekdays" : days.map((d) => WEEKDAYS[d]).join(", ");
      return `Due by ${s.due} ${list}${tz ? ` (${tz})` : ""}`;
    }
    case "failures": return `Only problems are reported; a problem clears after ${s.hours ?? 24} hours`;
    default: return "Never missed";
  }
}

/** " · kept 400 days" for a retention period from the server (Settings > Data retention); 0 is forever. */
export function keptText(days: number | undefined) {
  if (days === undefined) return "";
  return days === 0 ? " · kept forever" : ` · kept ${days} days`;
}

export function useSources() {
  return useQuery({ queryKey: ["backup-sources"], queryFn: () => api.get<List<BackupSource>>("/rmm/backup-sources"), staleTime: 5 * 60_000 });
}

function download(name: string, text: string) {
  const blob = new Blob([text.replace(/\r?\n/g, name.endsWith(".sh") ? "\n" : "\r\n")], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** A setup step: its text, and its code with copy and download buttons. */
export function StepView({ step, n }: { step: Step; n?: number }) {
  return (
    <div className="space-y-1.5">
      {(step.title || n) && (
        <div className="flex items-center gap-2 text-[13px] font-semibold text-ink-900">
          {n ? <span className="flex size-5 items-center justify-center rounded-full bg-brand-50 text-[11px] text-brand-700">{n}</span> : null}
          {step.title}
        </div>
      )}
      {step.text && <p className="text-[13px] leading-relaxed text-ink-700">{step.text}</p>}
      {step.code && (
        <div className="overflow-hidden rounded-md border border-ink-200">
          <div className="flex items-center justify-between gap-2 border-b border-ink-200 bg-ink-50 px-2.5 py-1">
            <span className="text-[11.5px] font-medium tracking-wide text-ink-500 uppercase">{step.file || step.lang}</span>
            <span className="flex gap-1.5">
              {step.file && <Button size="sm" variant="ghost" icon={Download} onClick={() => download(step.file!, step.code!)}>Download</Button>}
              <CopyButton text={step.code} variant="ghost" />
            </span>
          </div>
          <pre className="max-h-96 overflow-auto bg-white px-3 py-2 font-mono text-[12px] leading-relaxed whitespace-pre text-ink-900">{step.code}</pre>
        </div>
      )}
    </div>
  );
}

/** The settings a monitor is saved with, from its record (the community string is kept unless changed). */
export function monitorInput(m: BackupMonitor) {
  return {
    name: m.name, source: m.source, job_match: m.job_match, notes: m.notes, enabled: m.enabled, email_enabled: m.email_enabled,
    email_from: m.email_from, webhook_enabled: m.webhook_enabled, snmp_enabled: m.snmp_enabled, snmp_source: m.snmp_source,
    snmp_relay_device_id: m.snmp_relay_device_id, snmp_relay_port: m.snmp_relay_port,
    agent_enabled: m.agent_enabled, agent_device_id: m.agent_device_id, agent_every_minutes: m.agent_every_minutes, rules: m.rules,
    schedule: m.schedule, timezone: m.timezone, alert_failure: m.alert_failure, alert_warning: m.alert_warning, alert_missed: m.alert_missed,
    failures_to_alert: m.failures_to_alert, severity: m.severity, notify: m.notify, create_ticket: m.create_ticket,
    device_ids: m.devices.map((d) => d.id),
  };
}
