// Building blocks of the Admin access settings page (Settings.tsx) and its VirusTotal section: one row layout for
// every setting (label with help on the left; control, unit, and where the value comes from on the right), a
// collapsed "Advanced" group, and the section list. Kept apart from Settings.tsx because VirusTotalTab also renders
// under Administration > Settings.
import { ChevronRight } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { cx, HelpTip, Input, Select, Switch, Textarea } from "@/components/ui";

/**
 * One setting. The label column has a fixed width from md up, so every control on the page starts at the same line;
 * below md the control goes under its label. `hint` is shown under the control (for a limit, while typing); `error`
 * replaces it; `note` is a consequence that must stay visible.
 */
export function SettingRow({ label, help, children, source, hint, error, note, htmlFor }: {
  label: ReactNode; help?: ReactNode; children: ReactNode; source?: ReactNode; hint?: ReactNode; error?: ReactNode; note?: ReactNode;
  htmlFor?: string;
}) {
  return (
    <div className="group/row grid gap-x-6 gap-y-1.5 border-b border-ink-100 py-3 first:pt-0 last:border-0 last:pb-0 md:grid-cols-[18rem_minmax(0,1fr)]">
      <div className="flex min-w-0 items-start gap-1.5 text-[13px] font-medium text-ink-800 md:pt-2">
        <label htmlFor={htmlFor} className="min-w-0">{label}</label>
        {help && <HelpTip className="mt-px">{help}</HelpTip>}
      </div>
      <div className="min-w-0">
        <div className="flex min-h-9 flex-wrap items-center gap-x-4 gap-y-1">
          {children}
          {source}
        </div>
        {error ? <p className="mt-1 text-[12.5px] text-red-700">{error}</p> : hint ? <p className="mt-1 text-[12.5px] text-ink-500">{hint}</p> : null}
        {note}
      </div>
    </div>
  );
}

/** A consequence under a control: always visible, never only in a help tip. */
export function RowNote({ children, tone = "plain" }: { children: ReactNode; tone?: "plain" | "warn" }) {
  return <p className={cx("mt-1.5 max-w-2xl text-[12.5px]", tone === "warn" ? "font-medium text-amber-900" : "text-ink-600")}>{children}</p>;
}

/**
 * Where a value comes from, said once and quietly. Not set at this level: "Default" or "From all clients". Set here:
 * the value it replaces, and Reset, which removes this level's value so the inherited one applies again.
 */
export function Source({ isSet, parentWord, parentShown, onReset }: {
  isSet: boolean; parentWord: "default" | "all clients"; parentShown: ReactNode; onReset: () => void;
}) {
  if (!isSet) return <span className="text-[12.5px] text-ink-400">{parentWord === "default" ? "Default" : "From all clients"}</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-x-1.5 text-[12.5px] text-ink-500">
      <span>{parentWord === "default" ? "Default" : "All clients"}: {parentShown}</span>
      <span aria-hidden className="text-ink-300">·</span>
      <button type="button" className="font-medium text-brand-700 hover:underline disabled:text-ink-400 disabled:no-underline" onClick={onReset}
        aria-label={parentWord === "default" ? "Reset to the default" : "Reset to the value for all clients"}>Reset</button>
    </span>
  );
}

/** A number with its unit. Shows the value in effect; emptying it while typing means "inherit". */
export function NumberControl({ id, shown, unit, min, max, onChange }: {
  id?: string; shown: number | undefined; unit: string; min?: number; max?: number;
  /** `undefined` when the field was emptied. */
  onChange: (v: number | undefined) => void;
  }) {
  const [text, setText] = useState<string | null>(null);
  return (
    <span className="inline-flex items-center gap-2">
      <Input id={id} type="number" inputMode="decimal" min={min} max={max} step="any" className="w-24"
        value={text ?? (shown === undefined ? "" : String(shown))}
        onFocus={() => setText(shown === undefined ? "" : String(shown))}
        onBlur={() => setText(null)}
        onChange={(e) => {
          setText(e.target.value);
          onChange(e.target.value.trim() === "" ? undefined : Number(e.target.value));
        }} />
      {/* A fixed width keeps the source text in one column across rows. */}
      <span className="w-16 text-[13px] text-ink-500">{unit}</span>
    </span>
  );
}

/** Free text. Shows the value in effect; emptying it means "inherit". */
export function TextControl({ id, shown, long, short, maxLength, placeholder, onChange, onFocusChange }: {
  id?: string; shown: string | undefined; long?: boolean; short?: boolean; maxLength: number; placeholder?: string;
  onChange: (v: string | undefined) => void; onFocusChange?: (focused: boolean) => void;
}) {
  const [text, setText] = useState<string | null>(null);
  const common = {
    id, maxLength, placeholder,
    value: text ?? shown ?? "",
    onFocus: () => { setText(shown ?? ""); onFocusChange?.(true); },
    onBlur: () => { setText(null); onFocusChange?.(false); },
    onChange: (e: { target: { value: string } }) => { setText(e.target.value); onChange(e.target.value === "" ? undefined : e.target.value); },
  };
  return long
    ? <Textarea rows={2} className="w-full max-w-xl" {...common} />
    : <Input className={short ? "w-56" : "w-full max-w-xl"} {...common} />;
}

/** `yesNo` for a label that says what is done ("Allow ..."), where On and Off would read two ways. */
export function SwitchControl({ label, checked, disabled, yesNo, onChange }: { label: string; checked: boolean; disabled?: boolean; yesNo?: boolean; onChange: (v: boolean) => void }) {
  return (
    <span className="inline-flex w-[10.5rem] items-center">
      <Switch checked={checked} disabled={disabled} onChange={onChange}
        label={<><span className="sr-only">{label}: </span><span className="text-[13px] text-ink-600">{yesNo ? (checked ? "Yes" : "No") : checked ? "On" : "Off"}</span></>} />
    </span>
  );
}

export function ChoiceControl({ id, value, options, onChange, wide }: {
  id?: string; value: string; options: { value: string; label: string }[]; onChange: (v: string) => void; wide?: boolean;
}) {
  return (
    <Select id={id} className={wide ? "w-full max-w-md" : "w-56"} value={value} onChange={(e) => onChange(e.target.value)}>
      {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
    </Select>
  );
}

/** A unique id for a row's label and control. */
export const useRowId = () => useId();

/**
 * Rare or expert settings of a section, collapsed. The summary says how many are set at this level, so nothing set
 * hides without a trace.
 */
export function Advanced({ setCount, children, title = "Advanced", note = "set here" }: { setCount: number; children: ReactNode; title?: string; note?: string }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="mt-3 border-t border-ink-100 pt-3">
      <button type="button" className="flex items-center gap-1.5 text-[13px] font-medium text-ink-700 hover:text-ink-900" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        <ChevronRight className={cx("size-4 text-ink-400 transition-transform", open && "rotate-90")} aria-hidden />
        {title}
        {setCount > 0 && <span className="font-normal text-ink-500">({setCount} {note})</span>}
      </button>
      {open && <div className="mt-3">{children}</div>}
    </div>
  );
}

export type SectionDef = { id: string; label: string; group?: "advanced" };

/**
 * The page's section list: a column on wide screens, a menu on narrow ones (so the page never shows two tab bars).
 * A dot marks a section with unsaved changes; a red dot one with a value that cannot be saved.
 */
export function SectionNav({ sections, value, onChange, dirty, invalid }: {
  sections: SectionDef[]; value: string; onChange: (id: string) => void; dirty: Set<string>; invalid: Set<string>;
}) {
  const mark = (id: string) => (invalid.has(id) ? " (needs a fix)" : dirty.has(id) ? " (unsaved)" : "");
  const main = sections.filter((s) => s.group !== "advanced");
  const advanced = sections.filter((s) => s.group === "advanced");
  const item = (s: SectionDef) => (
    <li key={s.id}>
      <button type="button" onClick={() => onChange(s.id)} aria-current={value === s.id ? "page" : undefined}
        className={cx(
          "flex w-full items-center justify-between gap-2 rounded-lg px-3 py-1.5 text-left text-[13px]",
          value === s.id ? "bg-white font-medium text-brand-700 shadow-card ring-1 ring-ink-200" : "text-ink-600 hover:bg-white/70 hover:text-ink-900",
        )}>
        {s.label}
        {(dirty.has(s.id) || invalid.has(s.id)) && (
          <span className={cx("size-2 shrink-0 rounded-full", invalid.has(s.id) ? "bg-red-500" : "bg-amber-500")} aria-label={mark(s.id).trim().replace(/[()]/g, "")} />
        )}
      </button>
    </li>
  );
  return (
    <>
      <div className="mb-4 xl:hidden">
        <label className="block">
          <span className="sr-only">Section</span>
          <Select value={value} onChange={(e) => onChange(e.target.value)}>
            {main.map((s) => <option key={s.id} value={s.id}>{s.label}{mark(s.id)}</option>)}
            {advanced.length > 0 && (
              <optgroup label="Advanced">
                {advanced.map((s) => <option key={s.id} value={s.id}>{s.label}{mark(s.id)}</option>)}
              </optgroup>
            )}
          </Select>
        </label>
      </div>
      <nav aria-label="Settings sections" className="hidden xl:block">
        <ul className="space-y-0.5">{main.map(item)}</ul>
        {advanced.length > 0 && (
          <>
            <p className="mt-4 mb-1 px-3 text-[11.5px] font-semibold tracking-wide text-ink-500 uppercase">Advanced</p>
            <ul className="space-y-0.5">{advanced.map(item)}</ul>
          </>
        )}
      </nav>
    </>
  );
}
