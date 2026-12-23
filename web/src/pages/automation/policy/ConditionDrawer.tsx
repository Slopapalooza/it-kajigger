// Condition types, their parameters, and the drawer that edits one condition.
import {
  Activity, AppWindow, Cpu, FileCheck2, HardDrive, ListPlus, MemoryStick, PowerOff, RefreshCcw, RotateCw, ScrollText, ShieldAlert, Timer, type LucideIcon,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { LevelSlider, PATCH_LEVELS } from "@/components/LevelSlider";
import { Button, cx, Drawer, ErrorNote, Field, HelpTip, Input, Select, Switch } from "@/components/ui";
import { useCustomFieldDefs } from "../CustomFields";
import { ScriptSelect } from "../ScriptPicker";
import { NumberInput, Segmented } from "../shared";
import type { Condition, ConditionType, Severity } from "./types";

type ParamField = {
  key: string; label: string; kind: "number" | "text" | "select" | "ids" | "script" | "field" | "bool" | "level"; suffix?: string; min?: number; max?: number; optional?: boolean;
  /** A "?" tip with what the field means; `hint` is a visible line for the format to type. */
  help?: string; hint?: string; placeholder?: string; options?: { value: string; label: string }[]; suggestions?: string[];
  /** Only shown (and checked) when this returns true for the current parameters. */
  show?: (p: Record<string, unknown>) => boolean;
};

const SCRIPT_TESTS = [
  { value: "exit_nonzero", label: "It exits with a code other than 0" },
  { value: "exit_code", label: "It exits with one of these codes" },
  { value: "output_contains", label: "Its output contains some text" },
  { value: "output_missing", label: "Its output does not contain some text" },
];

const FIELD_OPERATORS = [
  { value: "is_empty", label: "is empty" }, { value: "is_not_empty", label: "is not empty" },
  { value: "equals", label: "equals" }, { value: "not_equals", label: "does not equal" },
  { value: "contains", label: "contains" }, { value: "not_contains", label: "does not contain" },
  { value: "greater_than", label: "is greater than" }, { value: "less_than", label: "is less than" },
  { value: "within_days", label: "is a date within, or past" },
];
const comparesValue = (p: Record<string, unknown>) => ["equals", "not_equals", "contains", "not_contains", "greater_than", "less_than"].includes(String(p.operator));

type TypeInfo = {
  label: string; description: string; icon: LucideIcon; defaultName: string; defaultSeverity: Severity; defaults: Record<string, unknown>;
  fields: ParamField[]; /** Checked by the agent on the device rather than by the server. */ agent?: boolean;
};

/** The Update failed condition alerts for failed updates from this severity up when it does not say (as the server does). */
const FAILED_DEFAULT = "important";
const levelIndex = (v: unknown) => Math.max(0, PATCH_LEVELS.findIndex((l) => l.key === (typeof v === "string" ? v : FAILED_DEFAULT)));

/** What a severity from Unspecified up covers, for the Update failed condition. */
function failedLevelText(v: unknown): string {
  const t = levelIndex(v);
  if (t === 0) return "Any update fails to install, third-party software included";
  const names = PATCH_LEVELS.slice(t).map((l) => l.label).reverse();
  return `${names.length === 1 ? `A ${names[0]} update` : `An update rated ${names.at(-1)} or higher`} fails to install`;
}

const minutes = (label = "For at least"): ParamField => ({ key: "duration_minutes", label, kind: "number", suffix: "minutes", min: 1, max: 10080 });

export const CONDITION_TYPES: Record<ConditionType, TypeInfo> = {
  cpu: {
    label: "CPU usage", description: "Processor stays at or above a percentage.", icon: Cpu, defaultName: "High CPU usage", defaultSeverity: "moderate",
    defaults: { threshold: 90, duration_minutes: 15 },
    fields: [{ key: "threshold", label: "CPU at or above", kind: "number", suffix: "%", min: 1, max: 100 }, minutes()],
  },
  memory: {
    label: "Memory usage", description: "Memory in use stays at or above a percentage.", icon: MemoryStick, defaultName: "High memory usage", defaultSeverity: "moderate",
    defaults: { threshold: 90, duration_minutes: 15 },
    fields: [{ key: "threshold", label: "Memory at or above", kind: "number", suffix: "%", min: 1, max: 100 }, minutes()],
  },
  disk_free: {
    label: "Low disk space", description: "A volume drops to or below a free-space threshold. Volumes taken out of monitoring on a device's page are skipped.", icon: HardDrive, defaultName: "Low disk space", defaultSeverity: "major",
    defaults: { threshold_percent: 10 },
    fields: [
      { key: "threshold_percent", label: "Free space at or below", kind: "number", suffix: "% of the volume", min: 1, max: 99 },
      { key: "threshold_gb", label: "Or free space at or below", kind: "number", suffix: "GB", min: 1, optional: true, help: "Useful for very large volumes, where a percentage is too coarse." },
      { key: "volume", label: "Volume", kind: "text", optional: true, placeholder: "All volumes", hint: "For example C: to watch only the system drive." },
    ],
  },
  offline: {
    label: "Device offline", description: "The agent has not been connected for a while. One per policy.", icon: PowerOff, defaultName: "Device is offline", defaultSeverity: "critical",
    defaults: { duration_minutes: 10 },
    fields: [minutes("Not connected for")],
  },
  reboot_pending: {
    label: "Restart pending", description: "Windows has been waiting for a restart.", icon: RotateCw, defaultName: "Restart pending", defaultSeverity: "minor",
    defaults: { duration_hours: 72 },
    fields: [{ key: "duration_hours", label: "Restart pending for", kind: "number", suffix: "hours", min: 1, max: 8760 }],
  },
  uptime: {
    label: "Long uptime", description: "The device has run too long without a restart.", icon: Timer, defaultName: "Not restarted recently", defaultSeverity: "minor",
    defaults: { threshold_days: 30 },
    fields: [{ key: "threshold_days", label: "Running for more than", kind: "number", suffix: "days", min: 1, max: 3650 }],
  },
  av_health: {
    label: "Antivirus health", description: "Defender is disabled or does not answer, real-time protection is off, or definitions are old, while no other antivirus is active; or the device is online but no longer reports its antivirus. Agents up to 0.1.43 do not report while Defender is off: for them this counts only when Defender was the antivirus and no other is known.", icon: ShieldAlert, defaultName: "Antivirus needs attention", defaultSeverity: "major",
    defaults: { max_signature_age_days: 7 },
    fields: [{ key: "max_signature_age_days", label: "Definitions older than", kind: "number", suffix: "days", min: 1, max: 365 }],
  },
  patch_failed: {
    label: "Update failed", description: "An update failed to install. The alert lists the failed updates.", icon: RefreshCcw, defaultName: "Update failed to install", defaultSeverity: "moderate",
    defaults: { min_severity: FAILED_DEFAULT },
    fields: [{
      key: "min_severity", label: "Alert for failed updates", kind: "level",
      help: "Severities are rated as in a policy's Approval by severity: an unrated security update counts as Important, an unrated critical update as Critical. Third-party updates have no rating (Unspecified). Without a setting, Important and above.",
    }],
  },
  service: {
    label: "Windows service", description: "A service is not running.", icon: Activity, defaultName: "Service stopped", defaultSeverity: "major", agent: true,
    defaults: { name: "", state: "stopped", duration_minutes: 5 },
    fields: [{ key: "name", label: "Service name", kind: "text", placeholder: "Spooler", hint: "The short service name, not the display name." }, minutes("Stopped for at least")],
  },
  process: {
    label: "Process", description: "A process is running, or is not running.", icon: AppWindow, defaultName: "Process check", defaultSeverity: "moderate", agent: true,
    defaults: { name: "", state: "not_running", duration_minutes: 5 },
    fields: [
      { key: "name", label: "Process name", kind: "text", placeholder: "backupagent.exe" },
      { key: "state", label: "Alert when it is", kind: "select", options: [{ value: "not_running", label: "Not running" }, { value: "running", label: "Running" }] },
      minutes(),
    ],
  },
  event_log: {
    label: "Windows event log", description: "Matching events appear in an event log.", icon: ScrollText, defaultName: "Event log match", defaultSeverity: "moderate", agent: true,
    defaults: { log: "System", source: "", event_ids: [], count: 1, window_minutes: 60 },
    fields: [
      { key: "log", label: "Log", kind: "text", placeholder: "System", suggestions: ["Application", "System", "Security", "Setup"] },
      { key: "source", label: "Source", kind: "text", optional: true, placeholder: "Any source", hint: "The provider name, for example disk." },
      { key: "event_ids", label: "Event IDs", kind: "ids", placeholder: "7, 51, 153", hint: "Separate several IDs with commas." },
      { key: "count", label: "At least", kind: "number", suffix: "matching events", min: 1, max: 10000 },
      { key: "window_minutes", label: "Within", kind: "number", suffix: "minutes", min: 1, max: 10080 },
    ],
  },
  script: {
    label: "Script check", description: "Runs a check script on a schedule. Its exit code or output raises the alert.", icon: FileCheck2, defaultName: "Script check", defaultSeverity: "moderate",
    defaults: { every_minutes: 60, when: "exit_nonzero" },
    fields: [
      { key: "script_id", label: "Check script", kind: "script", help: "Runs with its default variable values and run-as setting. Its last line of output becomes the alert message." },
      { key: "every_minutes", label: "Run every", kind: "number", suffix: "minutes", min: 5, max: 1440 },
      { key: "when", label: "Alert when", kind: "select", options: SCRIPT_TESTS },
      { key: "exit_codes", label: "Exit codes", kind: "ids", placeholder: "1, 2", hint: "Separate several codes with commas.", show: (p) => p.when === "exit_code" },
      { key: "text", label: "Text", kind: "text", placeholder: "FAILED", hint: "Not case-sensitive.", show: (p) => p.when === "output_contains" || p.when === "output_missing" },
    ],
  },
  custom_field: {
    label: "Custom field", description: "A custom field of the device or its client has a value to act on.", icon: ListPlus, defaultName: "Custom field check", defaultSeverity: "minor",
    defaults: { field: "", operator: "is_empty", days: 30 },
    fields: [
      { key: "field", label: "Field", kind: "field" },
      { key: "operator", label: "Alert when it", kind: "select", options: FIELD_OPERATORS },
      { key: "value", label: "Value", kind: "text", show: comparesValue, hint: "Numbers compare as numbers; text is not case-sensitive." },
      { key: "days", label: "Within", kind: "number", suffix: "days", min: 0, max: 3650, show: (p) => p.operator === "within_days", help: "Also alerts once the date has passed." },
    ],
  },
};

const TYPE_ORDER: ConditionType[] = ["cpu", "memory", "disk_free", "offline", "reboot_pending", "uptime", "av_health", "patch_failed", "service", "process", "event_log", "script", "custom_field"];

const n = (v: unknown) => (typeof v === "number" ? v : "?");
/** "1 minute", "15 minutes", "? minutes". */
const count = (v: unknown, unit: string) => `${n(v)} ${unit}${v === 1 ? "" : "s"}`;
function hoursText(h: unknown): string {
  if (typeof h !== "number") return "? hours";
  return h >= 48 && h % 24 === 0 ? `${h / 24} days` : `${h} hour${h === 1 ? "" : "s"}`;
}

/** One line describing when a condition triggers. */
export function conditionSummary(c: Condition): string {
  const p = c.params ?? {};
  switch (c.type) {
    case "cpu": return `CPU at or above ${n(p.threshold)}% for ${count(p.duration_minutes, "minute")}`;
    case "memory": return `Memory at or above ${n(p.threshold)}% for ${count(p.duration_minutes, "minute")}`;
    case "disk_free":
      return `${p.volume ? `Volume ${p.volume}` : "Any volume"} at or below ${n(p.threshold_percent)}% free${typeof p.threshold_gb === "number" ? ` or ${p.threshold_gb} GB free` : ""}`;
    case "offline": return `Not connected for ${count(p.duration_minutes, "minute")}`;
    case "reboot_pending": return `Restart pending for ${hoursText(p.duration_hours)}`;
    case "uptime": return `Running for more than ${count(p.threshold_days, "day")} without a restart`;
    case "av_health": return `Defender disabled, real-time protection off, definitions older than ${count(p.max_signature_age_days, "day")}, or no antivirus report`;
    case "patch_failed": return failedLevelText(p.min_severity);
    case "service": return `Service ${p.name || "?"} not running for ${count(p.duration_minutes, "minute")}`;
    case "process": return `Process ${p.name || "?"} ${p.state === "running" ? "running" : "not running"} for ${count(p.duration_minutes, "minute")}`;
    case "event_log": {
      const ids = Array.isArray(p.event_ids) && p.event_ids.length ? `ID ${p.event_ids.join(", ")}` : "any ID";
      return `${n(p.count)} or more events (${ids}${p.source ? `, source ${p.source}` : ""}) in the ${p.log || "?"} log within ${count(p.window_minutes, "minute")}`;
    }
    case "script": {
      const test = p.when === "exit_code" ? `exit code ${Array.isArray(p.exit_codes) ? p.exit_codes.join(", ") : "?"}`
        : p.when === "output_contains" ? `output containing "${p.text ?? ""}"` : p.when === "output_missing" ? `output without "${p.text ?? ""}"` : "a nonzero exit code";
      return `Check script every ${count(p.every_minutes, "minute")}; alerts on ${test}`;
    }
    case "custom_field": {
      const op = FIELD_OPERATORS.find((o) => o.value === p.operator)?.label ?? String(p.operator ?? "?");
      const rest = p.operator === "within_days" ? ` ${count(p.days, "day")}` : comparesValue(p) ? ` "${p.value ?? ""}"` : "";
      return `${p.field || "?"} ${op}${rest}`;
    }
    default: return c.type;
  }
}

export function newCondition(id: string, type: ConditionType): Condition {
  const t = CONDITION_TYPES[type];
  return { id, name: t.defaultName, type, params: { ...t.defaults }, severity: t.defaultSeverity, auto_reset: true, notify: true, create_ticket: false };
}

function validate(c: Condition, others: Condition[]): string | null {
  const t = CONDITION_TYPES[c.type];
  if (!t) return "Choose a condition type.";
  if (!c.name.trim()) return "Give the condition a name.";
  for (const f of t.fields) {
    if (f.show && !f.show(c.params)) continue;
    const v = c.params[f.key];
    if (f.kind === "bool") continue;
    if (f.kind === "script") {
      if (f.optional && (v === undefined || v === null)) continue;
      if (typeof v !== "number" || v <= 0) return `${f.label}: choose a script.`;
      continue;
    }
    if (f.kind === "field") {
      if (!String(v ?? "").trim()) return `${f.label}: choose a custom field.`;
      continue;
    }
    if (f.kind === "ids" && !f.optional && !(Array.isArray(v) && v.length > 0)) return `${f.label}: enter at least one.`;
    if (f.kind === "number") {
      if (v === undefined || v === null || v === "") {
        if (f.optional) continue;
        return `${f.label}: enter a number.`;
      }
      if (typeof v !== "number" || isNaN(v)) return `${f.label}: enter a number.`;
      if (f.min !== undefined && v < f.min) return `${f.label}: must be at least ${f.min}.`;
      if (f.max !== undefined && v > f.max) return `${f.label}: must be at most ${f.max}.`;
    } else if (f.kind === "text" || f.kind === "select") {
      if (!f.optional && !String(v ?? "").trim()) return `${f.label}: this is required.`;
    }
  }
  if (c.type === "event_log" && !(Array.isArray(c.params.event_ids) && c.params.event_ids.length > 0)) return "Event IDs: enter at least one event ID.";
  if (c.type === "offline" && others.some((o) => o.type === "offline" && o.id !== c.id && !o.disabled)) {
    return "This policy already has an offline condition. Only one is evaluated per policy; edit that one instead.";
  }
  return null;
}

/** Device and client custom fields; client fields are stored as "client.<key>". Secrets can't be compared. */
function FieldSelect({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { data, isLoading } = useCustomFieldDefs();
  const items = (data?.items ?? []).filter((f) => f.type !== "secret" && (f.entity === "device" || f.entity === "client"));
  if (!isLoading && items.length === 0) {
    return <p className="text-[13px] text-ink-500">No custom fields yet. <Link className="text-brand-700 hover:underline" to="/custom-fields">Create one</Link> first.</p>;
  }
  const known = items.some((f) => (f.entity === "client" ? `client.${f.key}` : f.key) === value);
  return (
    <Select className="max-w-sm" value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">Choose a field…</option>
      {value && !known && <option value={value}>{value} (deleted)</option>}
      {(["device", "client"] as const).map((entity) => {
        const list = items.filter((f) => f.entity === entity);
        return list.length > 0 && (
          <optgroup key={entity} label={entity === "device" ? "Device fields" : "Client fields"}>
            {list.map((f) => <option key={f.id} value={entity === "client" ? `client.${f.key}` : f.key}>{f.label}</option>)}
          </optgroup>
        );
      })}
    </Select>
  );
}

function IdsInput({ value, onChange, placeholder }: { value: unknown; onChange: (v: number[]) => void; placeholder?: string }) {
  const [text, setText] = useState(Array.isArray(value) ? value.join(", ") : "");
  return (
    <Input
      value={text}
      placeholder={placeholder}
      inputMode="numeric"
      onChange={(e) => {
        const raw = e.target.value.replace(/[^0-9,\s]/g, "");
        setText(raw);
        onChange([...new Set(raw.split(/[\s,]+/).filter(Boolean).map(Number).filter((x) => Number.isInteger(x) && x >= 0))]);
      }}
    />
  );
}

export function ConditionDrawer({ open, onClose, initial, isNew, asOverride, parentName, others, onSave }: {
  open: boolean; onClose: () => void; initial: Condition | null; isNew: boolean; asOverride: boolean; parentName: string;
  /** The other effective conditions of the policy, for the one-offline-condition rule. */
  others: Condition[]; onSave: (c: Condition) => void;
}) {
  const [c, setC] = useState<Condition | null>(initial);
  const [picking, setPicking] = useState(false);
  const [nameTouched, setNameTouched] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (open) {
      setC(initial);
      setPicking(isNew);
      setNameTouched(!isNew);
      setError(null);
    }
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!c) return <Drawer open={false} onClose={onClose} title="Condition">{null}</Drawer>;
  const info = CONDITION_TYPES[c.type];
  const setParam = (key: string, v: unknown) => {
    const params = { ...c.params };
    if (v === undefined || v === "") delete params[key];
    else params[key] = v;
    setC({ ...c, params });
  };
  const pickType = (type: ConditionType) => {
    if (type !== c.type) {
      const fresh = newCondition(c.id, type);
      setC({ ...c, type, params: fresh.params, severity: isNew ? fresh.severity : c.severity, name: nameTouched ? c.name : fresh.name });
    }
    setPicking(false);
    setError(null);
  };
  const submit = () => {
    const cleaned: Condition = { ...c, name: c.name.trim() };
    if (!cleaned.run_script_id) delete cleaned.run_script_id;
    const problem = validate(cleaned, others);
    if (problem) {
      setError(problem);
      return;
    }
    onSave(cleaned);
    onClose();
  };

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={isNew ? "Add a condition" : asOverride ? `Override: ${initial?.name ?? "condition"}` : `Edit: ${initial?.name ?? "condition"}`}
      subtitle={asOverride ? `Saving creates this policy's own version. ${parentName} is not changed.` : undefined}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={picking} onClick={submit}>{isNew ? "Add condition" : asOverride ? "Override condition" : "Apply"}</Button>
        </>
      }
    >
      <div className="space-y-5">
        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <span className="text-[13px] font-medium text-ink-700">Type</span>
            {!picking && !asOverride && <button type="button" className="text-[12.5px] font-medium text-brand-700 hover:underline" onClick={() => setPicking(true)}>Change type</button>}
          </div>
          {picking ? (
            <div className="grid gap-2 sm:grid-cols-2">
              {TYPE_ORDER.map((type) => {
                const t = CONDITION_TYPES[type];
                const taken = type === "offline" && others.some((o) => o.type === "offline" && o.id !== c.id && !o.disabled);
                return (
                  <button
                    key={type}
                    type="button"
                    disabled={taken}
                    onClick={() => pickType(type)}
                    className={cx(
                      "flex items-start gap-2.5 rounded-lg border p-2.5 text-left transition-colors",
                      type === c.type && !isNew ? "border-brand-500 bg-brand-50/60" : "border-ink-200 enabled:hover:border-brand-300 enabled:hover:bg-brand-50/30",
                      taken && "opacity-50",
                    )}
                  >
                    <span className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md bg-ink-100 text-ink-600"><t.icon className="size-4" /></span>
                    <span className="min-w-0">
                      <span className="block text-[13.5px] font-medium text-ink-900">{t.label}</span>
                      <span className="block text-[12px] leading-snug text-ink-500">{taken ? "This policy already has one." : t.description}</span>
                    </span>
                  </button>
                );
              })}
            </div>
          ) : (
            <div className="flex items-start gap-2.5 rounded-lg border border-ink-200 bg-ink-50/60 p-2.5">
              <span className="mt-0.5 flex size-7 shrink-0 items-center justify-center rounded-md bg-white text-brand-600 ring-1 ring-ink-200"><info.icon className="size-4" /></span>
              <span className="min-w-0">
                <span className="block text-[13.5px] font-medium text-ink-900">{info.label}</span>
                <span className="block text-[12px] leading-snug text-ink-500">{info.description}{info.agent ? " Checked on the device by the agent." : ""}</span>
              </span>
            </div>
          )}
        </div>

        {!picking && (
          <>
            <Field label="Name" required help="Used as the title of the alerts it raises.">
              <Input value={c.name} maxLength={120} onChange={(e) => { setC({ ...c, name: e.target.value }); setNameTouched(true); }} />
            </Field>

            {info.fields.length > 0 && (
              <div>
                <div className="mb-2 border-b border-ink-100 pb-1 text-[11px] font-semibold tracking-wider text-ink-400 uppercase">Trigger</div>
                <div className="space-y-3">
                  {info.fields.filter((f) => !f.show || f.show(c.params)).map((f) => f.kind === "level" ? (
                    // Not in a Field: its <label> would send clicks on the slider's track to its first stop.
                    <div key={f.key}>
                      <div className="mb-1.5 flex items-center gap-1 text-[13px] font-medium text-ink-700">{f.label}{f.help && <HelpTip>{f.help}</HelpTip>}</div>
                      <LevelSlider
                        label={f.label}
                        labels={PATCH_LEVELS.map((l) => l.label)}
                        level={levelIndex(c.params[f.key])}
                        onChoose={(t) => setParam(f.key, PATCH_LEVELS[t]!.key)}
                      />
                      <p className="mt-2 text-[12.5px] text-ink-600">Alerts when {failedLevelText(c.params[f.key]).replace(/^A/, "a")}.</p>
                    </div>
                  ) : (
                    <Field key={f.key} label={<>{f.label}{f.optional && <span className="ml-1 font-normal text-ink-400">(optional)</span>}</>} help={f.help} hint={f.hint}>
                      {f.kind === "bool" ? (
                        <Switch checked={c.params[f.key] === true} onChange={(v) => setParam(f.key, v)} />
                      ) : f.kind === "script" ? (
                        <ScriptSelect allowNone={f.optional} noneLabel="No report script" value={(c.params[f.key] as number | undefined) ?? null} onChange={(id) => setParam(f.key, id ?? undefined)} />
                      ) : f.kind === "field" ? (
                        <FieldSelect value={String(c.params[f.key] ?? "")} onChange={(v) => setParam(f.key, v)} />
                      ) : f.kind === "number" ? (
                        <div><NumberInput value={c.params[f.key] as number | undefined} min={f.min} max={f.max} suffix={f.suffix} onChange={(v) => setParam(f.key, v)} /></div>
                      ) : f.kind === "select" ? (
                        <Select className="max-w-xs" value={String(c.params[f.key] ?? "")} onChange={(e) => setParam(f.key, e.target.value)}>
                          {f.options!.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                        </Select>
                      ) : f.kind === "ids" ? (
                        <IdsInput key={c.type} value={c.params[f.key]} placeholder={f.placeholder} onChange={(ids) => setParam(f.key, ids.length ? ids : undefined)} />
                      ) : (
                        <>
                          <Input className="max-w-sm" list={f.suggestions ? `cond-${f.key}` : undefined} value={String(c.params[f.key] ?? "")} placeholder={f.placeholder} onChange={(e) => setParam(f.key, e.target.value)} />
                          {f.suggestions && <datalist id={`cond-${f.key}`}>{f.suggestions.map((s) => <option key={s} value={s} />)}</datalist>}
                        </>
                      )}
                    </Field>
                  ))}
                </div>
              </div>
            )}

            <div>
              <div className="mb-2 border-b border-ink-100 pb-1 text-[11px] font-semibold tracking-wider text-ink-400 uppercase">Alert</div>
              <div className="space-y-3.5">
                <div>
                  <div className="mb-1 flex items-center gap-1 text-[13px] font-medium text-ink-700">
                    Severity
                    <HelpTip>Sets how the alert affects the device&apos;s health and which notification channels receive it. None records the alert on the device without affecting its health.</HelpTip>
                  </div>
                  <Segmented<Severity>
                    label="Severity"
                    value={c.severity}
                    onChange={(severity) => setC({ ...c, severity })}
                    options={[
                      { value: "none", label: "None" }, { value: "minor", label: "Minor" }, { value: "moderate", label: "Moderate", tone: "yellow" },
                      { value: "major", label: "Major", tone: "red" }, { value: "critical", label: "Critical", tone: "red" },
                    ]}
                  />
                </div>
                <div className="space-y-2.5 rounded-lg border border-ink-200 p-3">
                  <ToggleRow label="Resolve automatically" help="Close the alert when the condition is no longer met." checked={c.auto_reset ?? true} onChange={(v) => setC({ ...c, auto_reset: v })} />
                  <ToggleRow label="Send notifications" help="Deliver the alert to notification channels that accept its severity." checked={c.notify ?? true} onChange={(v) => setC({ ...c, notify: v })} />
                  <ToggleRow label="Create a ticket" help="Open a service desk ticket for the client when the alert is raised." checked={!!c.create_ticket} onChange={(v) => setC({ ...c, create_ticket: v })} />
                </div>
                <Field label="Run a script when triggered" help="Runs once on the device when the alert is raised, with the script's default variable values and run-as setting.">
                  <ScriptSelect allowNone noneLabel="Do not run a script" value={c.run_script_id ?? null} onChange={(id) => setC({ ...c, run_script_id: id ?? undefined })} />
                </Field>
              </div>
            </div>
            {error && <ErrorNote error={new Error(error)} />}
          </>
        )}
      </div>
    </Drawer>
  );
}

function ToggleRow({ label, help, checked, onChange }: { label: string; help: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex items-center justify-between gap-4">
      <span className="inline-flex items-center gap-1 text-[13.5px] font-medium text-ink-900">{label}<HelpTip>{help}</HelpTip></span>
      <Switch checked={checked} onChange={onChange} />
    </div>
  );
}
