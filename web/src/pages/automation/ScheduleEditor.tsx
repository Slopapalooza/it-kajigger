// Editor for the Schedule object used by policies and scheduled tasks, plus helpers to describe and validate one.
import { useState } from "react";
import { cx, HelpTip, Input, Select } from "@/components/ui";
import { fmtDateTime } from "@/lib/format";
import { NumberInput, TimeInput } from "./shared";

export type ScheduleType = "interval" | "daily" | "weekly" | "monthly" | "once" | "onboarding" | "manual";
export type Schedule = { type: ScheduleType; every_minutes?: number; time?: string; days?: number[]; day_of_month?: number; at?: string };

const DAY_NAMES = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
const DAY_SHORT = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const HHMM = /^([01]\d|2[0-3]):[0-5]\d$/;

const TYPE_LABELS: Record<ScheduleType, string> = {
  interval: "Repeat on an interval",
  daily: "Every day",
  weekly: "On days of the week",
  monthly: "Once a month",
  once: "Once, at a date and time",
  onboarding: "Once per device, when it first applies",
  manual: "Not scheduled (run manually)",
};

export const ALL_SCHEDULE_TYPES: ScheduleType[] = ["interval", "daily", "weekly", "monthly", "once", "onboarding", "manual"];

/** "14:30" -> "2:30 PM" in the viewer's locale. */
export function fmtTimeOfDay(hhmm: string | undefined): string {
  if (!hhmm || !HHMM.test(hhmm)) return hhmm || "";
  const [h, m] = hhmm.split(":").map(Number);
  return new Date(2000, 0, 1, h, m).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
}

function fmtInterval(minutes: number): string {
  if (minutes % 1440 === 0) return minutes === 1440 ? "day" : `${minutes / 1440} days`;
  if (minutes % 60 === 0) return minutes === 60 ? "hour" : `${minutes / 60} hours`;
  return `${minutes} minutes`;
}

function ordinal(n: number): string {
  const s = ["th", "st", "nd", "rd"];
  const v = n % 100;
  return n + (s[(v - 20) % 10] ?? s[v] ?? s[0]!);
}

/** A schedule in plain words, for lists and summaries. */
export function describeSchedule(s: Schedule | null | undefined): string {
  if (!s || !s.type) return "Not scheduled";
  switch (s.type) {
    case "interval":
      return s.every_minutes ? `Every ${fmtInterval(s.every_minutes)}` : "Repeats on an interval";
    case "daily":
      return `Every day at ${fmtTimeOfDay(s.time)}`;
    case "weekly": {
      const days = [...(s.days ?? [])].sort((a, b) => a - b);
      if (days.length === 7) return `Every day at ${fmtTimeOfDay(s.time)}`;
      if (days.join() === "1,2,3,4,5") return `Weekdays at ${fmtTimeOfDay(s.time)}`;
      const names = days.length === 1 ? DAY_NAMES[days[0]!] + "s" : days.map((d) => DAY_SHORT[d]).join(", ");
      return `${days.length === 1 ? "" : "Every "}${names || "No days"} at ${fmtTimeOfDay(s.time)}`;
    }
    case "monthly":
      return `Monthly on the ${s.day_of_month ? ordinal(s.day_of_month) : "last day"} at ${fmtTimeOfDay(s.time)}`;
    case "once":
      return s.at ? `Once on ${fmtDateTime(s.at)}` : "Once (no date set)";
    case "onboarding":
      return "Once per device, when it first applies";
    case "manual":
      return "Not scheduled (manual)";
    default:
      return "Not scheduled";
  }
}

/** Mirrors the server's checks so problems are caught before saving. Returns a message, or null when valid. */
export function validateSchedule(s: Schedule | null | undefined): string | null {
  if (!s || !s.type) return "Choose when this should run.";
  switch (s.type) {
    case "interval":
      if (!s.every_minutes || s.every_minutes < 5) return "The interval must be at least 5 minutes.";
      if (!Number.isInteger(s.every_minutes)) return "The interval must be a whole number of minutes.";
      return null;
    case "daily":
    case "weekly":
    case "monthly":
      if (!s.time || !HHMM.test(s.time)) return "Enter a time of day.";
      if (s.type === "weekly" && !(s.days ?? []).length) return "Pick at least one day of the week.";
      if (s.type === "monthly" && (s.day_of_month === undefined || s.day_of_month < 0 || s.day_of_month > 28)) return "Pick a day of the month.";
      return null;
    case "once":
      if (!s.at || isNaN(new Date(s.at).getTime())) return "Choose a date and time.";
      return null;
    default:
      return null;
  }
}

function defaultFor(type: ScheduleType, prev: Schedule | undefined): Schedule {
  const time = prev?.time && HHMM.test(prev.time) ? prev.time : "09:00";
  switch (type) {
    case "interval": return { type, every_minutes: prev?.every_minutes || 60 };
    case "daily": return { type, time };
    case "weekly": return { type, days: prev?.days?.length ? prev.days : [1], time };
    case "monthly": return { type, day_of_month: prev?.day_of_month ?? 1, time };
    case "once": return { type, at: prev?.at ?? "" };
    default: return { type };
  }
}

function toLocalInput(iso: string | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

type Unit = "minutes" | "hours" | "days";
const UNIT_MINUTES: Record<Unit, number> = { minutes: 1, hours: 60, days: 1440 };
const bestUnit = (m: number | undefined): Unit => (!m ? "minutes" : m % 1440 === 0 ? "days" : m % 60 === 0 ? "hours" : "minutes");

function IntervalInput({ minutes, onChange, disabled }: { minutes: number | undefined; onChange: (m: number | undefined) => void; disabled?: boolean }) {
  const [unit, setUnit] = useState<Unit>(() => bestUnit(minutes));
  const shown = minutes === undefined ? undefined : minutes / UNIT_MINUTES[unit];
  return (
    <div className="flex items-center gap-2">
      <span className="text-[13px] text-ink-600">Every</span>
      <NumberInput
        ariaLabel="Interval"
        value={shown !== undefined && Number.isInteger(shown) ? shown : shown !== undefined ? Number(shown.toFixed(2)) : undefined}
        min={1}
        disabled={disabled}
        onChange={(v) => onChange(v === undefined ? undefined : Math.round(v * UNIT_MINUTES[unit]))}
      />
      <Select
        className="w-32"
        aria-label="Interval unit"
        value={unit}
        disabled={disabled}
        onChange={(e) => {
          const next = e.target.value as Unit;
          setUnit(next);
          if (shown !== undefined) onChange(Math.round(shown * UNIT_MINUTES[next]));
        }}
      >
        <option value="minutes">minutes</option>
        <option value="hours">hours</option>
        <option value="days">days</option>
      </Select>
    </div>
  );
}

/**
 * Edits a schedule. `types` limits the choices (policies and tasks do not offer the same set), and `typeLabels`
 * rewords a choice where the general wording does not fit. A missing value is shown as "Not set" until a type is chosen.
 */
export function ScheduleEditor({ value, onChange, types = ALL_SCHEDULE_TYPES, disabled, typeLabels, offlineNote }: {
  value: Schedule | null | undefined; onChange: (s: Schedule) => void; types?: ScheduleType[]; disabled?: boolean;
  typeLabels?: Partial<Record<ScheduleType, string>>;
  /** What a device that is offline at the time does, in place of "runs it when it reconnects". */
  offlineNote?: string;
}) {
  const label = (t: ScheduleType) => typeLabels?.[t] ?? TYPE_LABELS[t];
  if (!value || !value.type) {
    return (
      <Select aria-label="Schedule type" className="w-full max-w-xs" value="" disabled={disabled} onChange={(e) => e.target.value && onChange(defaultFor(e.target.value as ScheduleType, undefined))}>
        <option value="">Not set</option>
        {types.map((t) => <option key={t} value={t}>{label(t)}</option>)}
      </Select>
    );
  }
  const s: Schedule = value;
  const set = (patch: Partial<Schedule>) => onChange({ ...s, ...patch });
  const timeInput = (
    <span className="flex items-center gap-2">
      <label className="flex items-center gap-2">
        <span className="text-[13px] text-ink-600">at</span>
        <TimeInput disabled={disabled} value={s.time} onChange={(time) => set({ time })} />
      </label>
      <HelpTip>Each device&apos;s own clock and time zone. {offlineNote ?? "A device that is offline at that time runs it when it reconnects."}</HelpTip>
    </span>
  );
  const options = types.includes(s.type) ? types : [s.type, ...types];
  return (
    <div className="w-full space-y-2.5">
      <Select aria-label="Schedule type" className="max-w-xs" value={s.type} disabled={disabled} onChange={(e) => onChange(defaultFor(e.target.value as ScheduleType, s))}>
        {options.map((t) => <option key={t} value={t}>{label(t)}</option>)}
      </Select>
      {s.type === "interval" && <IntervalInput minutes={s.every_minutes} onChange={(m) => set({ every_minutes: m })} disabled={disabled} />}
      {s.type === "daily" && timeInput}
      {s.type === "weekly" && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <div className="flex flex-wrap gap-1" role="group" aria-label="Days of the week">
            {DAY_SHORT.map((d, i) => {
              const on = (s.days ?? []).includes(i);
              return (
                <button
                  key={d}
                  type="button"
                  disabled={disabled}
                  aria-pressed={on}
                  aria-label={DAY_NAMES[i]}
                  onClick={() => set({ days: on ? (s.days ?? []).filter((x) => x !== i) : [...(s.days ?? []), i].sort((a, b) => a - b) })}
                  className={cx(
                    "h-8 w-10 rounded-md border text-[12.5px] font-medium transition-colors",
                    on ? "border-brand-600 bg-brand-600 text-white" : "border-ink-200 bg-white text-ink-600 enabled:hover:bg-ink-50",
                    disabled && "opacity-70",
                  )}
                >
                  {d}
                </button>
              );
            })}
          </div>
          {timeInput}
        </div>
      )}
      {s.type === "monthly" && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <label className="flex items-center gap-2">
            <span className="text-[13px] text-ink-600">on</span>
            <Select className="w-36" aria-label="Day of the month" disabled={disabled} value={s.day_of_month ?? 1} onChange={(e) => set({ day_of_month: Number(e.target.value) })}>
              {Array.from({ length: 28 }, (_, i) => <option key={i + 1} value={i + 1}>the {ordinal(i + 1)}</option>)}
              <option value={0}>the last day</option>
            </Select>
          </label>
          {timeInput}
        </div>
      )}
      {s.type === "once" && (
        <Input
          type="datetime-local"
          aria-label="Date and time"
          className="max-w-xs"
          disabled={disabled}
          value={toLocalInput(s.at)}
          onChange={(e) => set({ at: e.target.value ? new Date(e.target.value).toISOString() : "" })}
        />
      )}
      {s.type === "once" && <p className="text-xs text-ink-500">In your time zone. Devices that are offline at that moment run it when they reconnect.</p>}
    </div>
  );
}
