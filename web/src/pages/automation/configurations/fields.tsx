// Building blocks of the part sections: a setting row, a choice with "Leave alone", an optional number, and the
// value rows with "Set once" / "Enforce" that per-user types (Taskbar and Start, File Explorer) share.
import type { ReactNode } from "react";
import { Badge, Checkbox, cx, HelpTip, Input, Select, Switch } from "@/components/ui";
import type { Choice } from "@/lib/configCatalog";
import { Segmented, StringList } from "../shared";

export const LEAVE = "Leave alone";

/** A whole number in a range, from text; null when it is not one. */
export function intIn(text: string, min: number, max: number): number | null {
  const t = text.trim();
  if (!/^\d+$/.test(t)) return null;
  const n = Number(t);
  return n >= min && n <= max ? n : null;
}
/** Text for a stored number, "" when absent. */
export const numText = (v: unknown) => (typeof v === "number" ? String(v) : "");
/** A stored boolean as a choice value: "true", "false", or "" (absent). */
export const boolText = (v: unknown) => (v === true ? "true" : v === false ? "false" : "");
export const textBool = (v: string) => (v === "true" ? true : v === "false" ? false : undefined);
/** Drops absent (undefined) fields, so "leave alone" is never sent. */
export function compact<T extends Record<string, unknown>>(o: T): Partial<T> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined && v !== "")) as Partial<T>;
}

/** A setting in a list: its label and help on the left, the control on the right, notes and errors below. */
export function SettingRow({ label, help, badges, children, note, error }: {
  label: ReactNode; help?: ReactNode; badges?: ReactNode; children: ReactNode; note?: ReactNode; error?: string;
}) {
  return (
    <li className="px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1 basis-56">
          <span className="flex flex-wrap items-center gap-1.5 text-sm font-medium text-ink-900">
            {label}{help && <HelpTip>{help}</HelpTip>}{badges}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-2">{children}</div>
      </div>
      {note && <p className="mt-1 text-[12.5px] text-ink-500">{note}</p>}
      {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
    </li>
  );
}

export function RowList({ title, children }: { title?: string; children: ReactNode }) {
  return (
    <section>
      {title && <h3 className="mb-1.5 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{title}</h3>}
      <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">{children}</ul>
    </section>
  );
}

/** A choice whose first option leaves the setting alone (""). */
export function LeaveSelect({ value, onChange, choices, ariaLabel, className = "w-48", leaveLabel = LEAVE }: {
  value: string; onChange: (v: string) => void; choices: Choice[]; ariaLabel: string; className?: string; leaveLabel?: string;
}) {
  return (
    <Select aria-label={ariaLabel} className={className} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">{leaveLabel}</option>
      {choices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
    </Select>
  );
}

/** A number that may be left empty (left alone). */
export function OptionalNumber({ value, onChange, ariaLabel, suffix, placeholder = LEAVE, className = "w-32" }: {
  value: string; onChange: (v: string) => void; ariaLabel: string; suffix?: string; placeholder?: string; className?: string;
}) {
  return (
    <span className="inline-flex items-center gap-1.5">
      <Input aria-label={ariaLabel} inputMode="numeric" className={cx("tabular-nums", className)} value={value} placeholder={placeholder}
        onChange={(e) => onChange(e.target.value.replace(/[^\d]/g, ""))} />
      {suffix && <span className="text-[12.5px] text-ink-500">{suffix}</span>}
    </span>
  );
}

export const RestartBadge = ({ text = "Restart" }: { text?: string }) => <Badge tone="blue">{text}</Badge>;

export type UserValue = { value: string; mode: "once" | "enforce" };
export type ValueDef = { key: string; label: string; help: string; choices: Choice[]; badges?: ReactNode };

/** Per-user values: each "Leave alone" or a choice, written once or enforced (as Taskbar and Start). */
export function ValueRows({ defs, values, onChange }: {
  defs: ValueDef[]; values: Record<string, UserValue | undefined>; onChange: (key: string, v: UserValue | undefined) => void;
}) {
  return (
    <>
      {defs.map((def) => {
        const v = values[def.key];
        return (
          <li key={def.key} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
            <div className="min-w-0 flex-1 basis-48">
              <span className="flex flex-wrap items-center gap-1.5 text-sm font-medium text-ink-900">{def.label}<HelpTip>{def.help}</HelpTip>{def.badges}</span>
            </div>
            <Select aria-label={def.label} className="w-44" value={v?.value ?? ""}
              onChange={(e) => onChange(def.key, e.target.value === "" ? undefined : { value: e.target.value, mode: v?.mode ?? "once" })}>
              <option value="">{LEAVE}</option>
              {def.choices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
            </Select>
            <div className={cx(!v && "invisible")}>
              <Segmented<"once" | "enforce"> label={`${def.label}: how often`} value={v?.mode ?? "once"} onChange={(mode) => v && onChange(def.key, { ...v, mode })}
                options={[{ value: "once", label: "Set once" }, { value: "enforce", label: "Enforce" }]} />
            </div>
          </li>
        );
      })}
    </>
  );
}

export const MODE_NOTE = "Set once: written once for each user, who may change it afterward. Enforce: written again at the hourly check whenever it differs.";

/** What a browser policy the form offers by name needs: its words, and what kind of control sets it. */
export type PolicyDef = {
  label: string; help: ReactNode; kind: "text" | "list" | "bool" | "choice" | "fixed";
  choices?: Choice[]; startYes?: boolean; fixed?: string; placeholder?: string; changeable?: boolean;
};
export type PolicyChoice = { value: any; changeable: boolean };

/** A browser policy the form offers by name: a switch to set it at all, then its value. */
export function PolicyRow({ def, value, onChange, badges, notSet, validate, error }: {
  def: PolicyDef; value: PolicyChoice | undefined; onChange: (v: PolicyChoice | undefined) => void;
  badges?: ReactNode; notSet: string; validate?: (entry: string) => string | null; error?: string;
}) {
  const initial = (): PolicyChoice => ({
    value: def.kind === "fixed" ? true : def.kind === "bool" ? !!def.startYes : def.kind === "list" ? [] : def.kind === "choice" ? def.choices![0]!.value : "",
    changeable: false,
  });
  const set = (v: unknown) => value && onChange({ ...value, value: v });
  return (
    <li className="px-4 py-3">
      <div className="flex flex-wrap items-start gap-3">
        <Switch checked={!!value} onChange={(v) => onChange(v ? initial() : undefined)} ariaLabel={`Set ${def.label}`} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="text-sm font-medium text-ink-900">{def.label}</span>
            <HelpTip>{def.help}</HelpTip>
            {badges}
          </div>
          {!value ? <p className="text-[12.5px] text-ink-500">{notSet}</p> : def.kind === "fixed" ? <p className="text-[12.5px] text-ink-700">{def.fixed}</p> : (
            <div className="mt-2 space-y-2">
              {def.kind === "text" && <Input value={value.value} placeholder={def.placeholder} aria-label={def.label} className="font-mono text-[13px]" onChange={(e) => set(e.target.value)} />}
              {def.kind === "list" && <StringList value={value.value} onChange={set} placeholder={def.placeholder} emptyText="No entries yet." validate={validate} />}
              {def.kind === "bool" && (
                <Segmented<"true" | "false"> label={def.label} value={value.value ? "true" : "false"} onChange={(v) => set(v === "true")}
                  options={[{ value: "true", label: "Yes" }, { value: "false", label: "No" }]} />
              )}
              {def.kind === "choice" && (
                <Select value={value.value} aria-label={def.label} onChange={(e) => set(e.target.value)} className="max-w-xs">
                  {def.choices!.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                </Select>
              )}
            </div>
          )}
          {value && def.changeable && (
            <div className="mt-2">
              <Checkbox checked={value.changeable} onChange={(changeable) => onChange({ ...value, changeable })} label="Users may change it" />
            </div>
          )}
          {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
        </div>
      </div>
    </li>
  );
}
