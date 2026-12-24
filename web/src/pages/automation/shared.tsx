// Small pieces shared by the automation and administration pages. Candidates for promotion to components/.
import { Check, Copy, MoreHorizontal, Plus, ShieldOff, X } from "lucide-react";
import { useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { UNSAFE_NavigationContext } from "react-router";
import { Button, cx, EmptyState, HelpTip, Input, Menu, useFeedback, type MenuItem } from "@/components/ui";
import { copyText } from "@/lib/clipboard";
import { useIsAdmin } from "@/lib/scope";

/** Short random id for new policy list items (conditions, scheduled scripts, packages). */
export function randomId(prefix = ""): string {
  const bytes = new Uint8Array(5);
  crypto.getRandomValues(bytes);
  return prefix + Array.from(bytes, (b) => (b % 36).toString(36)).join("");
}

/** Copies text and confirms with a check mark for a moment. */
export function CopyButton({ text, label = "Copy", size = "sm", variant = "secondary", onCopied }: {
  text: string; label?: string; size?: "sm" | "md"; variant?: "secondary" | "ghost" | "primary"; onCopied?: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const { toast } = useFeedback();
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  return (
    <Button
      size={size}
      variant={variant}
      icon={copied ? Check : Copy}
      onClick={async () => {
        if (await copyText(text)) {
          setCopied(true);
          onCopied?.();
          clearTimeout(timer.current);
          timer.current = setTimeout(() => setCopied(false), 1800);
        } else {
          toast("Could not copy. Select the text and copy it manually.", "error");
        }
      }}
    >
      {copied ? "Copied" : label}
    </Button>
  );
}

/** Read-only value with a copy button, for tokens, keys, and commands shown once. */
export function CopyField({ label, value, hint, onCopied }: { label: string; value: string; hint?: ReactNode; onCopied?: () => void }) {
  return (
    <div>
      <div className="mb-1 flex items-center justify-between gap-2">
        <span className="text-[13px] font-medium text-ink-700">{label}</span>
        <CopyButton text={value} onCopied={onCopied} />
      </div>
      <pre className="overflow-x-auto rounded-md border border-ink-200 bg-ink-50 px-3 py-2 font-mono text-[12.5px] leading-relaxed break-all whitespace-pre-wrap text-ink-900 select-all">{value}</pre>
      {hint && <p className="mt-1 text-xs text-ink-500">{hint}</p>}
    </div>
  );
}

export type SegOption<T extends string> = { value: T; label: string; tone?: "green" | "yellow" | "red" | "gray" };

const segTone = {
  green: "bg-emerald-600 text-white", yellow: "bg-amber-500 text-white", red: "bg-red-600 text-white", gray: "bg-ink-700 text-white",
};

/** Segmented control for a small set of exclusive choices. */
export function Segmented<T extends string>({ value, onChange, options, disabled, label }: {
  value: T | undefined; onChange: (v: T) => void; options: SegOption<T>[]; disabled?: boolean; label?: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className={cx("inline-flex rounded-md border border-ink-200 bg-ink-50 p-0.5 max-sm:flex-wrap", disabled && "opacity-70")}>
      {options.map((o) => {
        const active = o.value === value;
        return (
          <button
            key={o.value}
            type="button"
            role="radio"
            aria-checked={active}
            disabled={disabled}
            onClick={() => onChange(o.value)}
            className={cx(
              "rounded px-2.5 py-1 text-[12.5px] font-medium whitespace-nowrap transition-colors",
              active ? segTone[o.tone ?? "gray"] : "text-ink-600 enabled:hover:bg-white enabled:hover:text-ink-900",
            )}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}

/**
 * Number input that reports undefined when empty. With `keepWhenEmpty` an emptied field keeps the previous value
 * (and shows it again on blur), for settings that must always have a number.
 */
export function NumberInput({ value, onChange, min, max, step, disabled, className, suffix, placeholder, ariaLabel, keepWhenEmpty }: {
  value: number | null | undefined; onChange: (v: number | undefined) => void; min?: number; max?: number; step?: number; disabled?: boolean; className?: string;
  suffix?: string; placeholder?: string; ariaLabel?: string; keepWhenEmpty?: boolean;
}) {
  const asText = (v: number | null | undefined) => (v === null || v === undefined ? "" : String(v));
  const [text, setText] = useState(asText(value));
  const focused = useRef(false);
  useEffect(() => {
    if (!focused.current) setText(asText(value));
  }, [value]);
  return (
    <span className="inline-flex items-center gap-2">
      {/* The shared Input is full width, so the size comes from this wrapper. */}
      <span className={cx("inline-block w-24", className)}>
        <Input
          type="number"
          aria-label={ariaLabel}
          value={text}
          min={min}
          max={max}
          step={step}
          disabled={disabled}
          placeholder={placeholder}
          onFocus={() => { focused.current = true; }}
          onBlur={() => { focused.current = false; setText(asText(value)); }}
          onChange={(e) => {
            const raw = e.target.value;
            setText(raw);
            if (raw === "") {
              if (!keepWhenEmpty) onChange(undefined);
              return;
            }
            const n = Number(raw);
            if (!isNaN(n)) onChange(n);
          }}
        />
      </span>
      {suffix && <span className="text-[13px] whitespace-nowrap text-ink-500">{suffix}</span>}
    </span>
  );
}

/** Time-of-day input ("HH:MM") at a fixed width. The shared Input is full width, so the size comes from a wrapper. */
export function TimeInput({ value, onChange, disabled, ariaLabel = "Time of day" }: { value: string | undefined; onChange: (v: string) => void; disabled?: boolean; ariaLabel?: string }) {
  return (
    <span className="inline-block w-32">
      <Input type="time" aria-label={ariaLabel} disabled={disabled} value={value ?? ""} onChange={(e) => onChange(e.target.value)} />
    </span>
  );
}

/** A row whose text was changed: what it says, what it said before, and what the list has for it meanwhile. */
type RowEdit = { row: number; text: string; before: string; put: string };

/**
 * A list of strings, one per row. A row is edited where it stands, and only its X removes it. `validate` checks new and changed
 * entries: until a changed one is right, the list keeps what the row said before, and one left empty gets that back.
 */
export function StringList({ value, onChange, placeholder, validate, disabled, mono = true, emptyText = "None", addLabel = "Add" }: {
  value: string[]; onChange: (v: string[]) => void; placeholder?: string; validate?: (v: string) => string | null; disabled?: boolean; mono?: boolean;
  emptyText?: string; addLabel?: string;
}) {
  const [draft, setDraft] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [edits, setEdits] = useState<RowEdit[]>([]);
  const [focused, setFocused] = useState<number | null>(null);
  const problemOf = (v: string, row = -1): string | null =>
    value.some((x, i) => i !== row && x.toLowerCase() === v.toLowerCase()) ? "That entry is already in the list." : validate?.(v) ?? null;
  // Values that came in from elsewhere (a reload, Discard) end an edit.
  const editOf = (row: number) => edits.find((e) => e.row === row && e.put === value[row]);
  const type = (row: number, text: string) => {
    const before = editOf(row)?.before ?? value[row]!;
    const v = text.trim();
    const put = !v || problemOf(v, row) ? before : v;
    setEdits([...edits.filter((e) => e.row !== row), { row, text, before, put }]);
    if (put !== value[row]) onChange(value.map((x, i) => (i === row ? put : x)));
  };
  const leave = (row: number) => {
    setFocused(null);
    const v = editOf(row)?.text.trim();
    if (!v || !problemOf(v, row)) setEdits(edits.filter((e) => e.row !== row));
  };
  const undo = (row: number) => {
    const e = editOf(row);
    setEdits(edits.filter((x) => x.row !== row));
    if (e && e.before !== value[row]) onChange(value.map((x, i) => (i === row ? e.before : x)));
  };
  const remove = (row: number) => {
    setEdits(edits.filter((e) => e.row !== row).map((e) => (e.row > row ? { ...e, row: e.row - 1 } : e)));
    onChange(value.filter((_, i) => i !== row));
  };
  const add = () => {
    const v = draft.trim();
    if (!v) return;
    const problem = problemOf(v);
    if (problem) {
      setError(problem);
      return;
    }
    onChange([...value, v]);
    setDraft("");
    setError(null);
  };
  return (
    <div>
      {value.length === 0 ? (
        <p className="mb-2 text-[13px] text-ink-400">{emptyText}</p>
      ) : (
        <ul className="mb-2 divide-y divide-ink-100 rounded-md border border-ink-200 bg-white">
          {value.map((v, i) => {
            if (disabled) return <li key={i} className={cx("px-2.5 py-1.5 text-[13px] break-all text-ink-900", mono && "font-mono")}>{v}</li>;
            const edit = editOf(i);
            const problem = edit && focused !== i ? problemOf(edit.text.trim(), i) : null;
            return (
              <li key={i} className="p-1">
                <div className="flex items-center gap-1">
                  <input
                    value={edit?.text ?? v}
                    aria-label={`Entry ${i + 1}`}
                    aria-invalid={!!problem}
                    spellCheck={false}
                    className={cx("h-7 min-w-0 flex-1 rounded border border-transparent bg-transparent px-1.5 text-[13px] text-ink-900 hover:border-ink-200 focus:border-brand-500 focus:ring-2 focus:ring-brand-500/20 focus:outline-none aria-invalid:border-red-400", mono && "font-mono")}
                    onFocus={() => setFocused(i)}
                    onChange={(e) => type(i, e.target.value)}
                    onBlur={() => leave(i)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") { e.preventDefault(); e.currentTarget.blur(); }
                      // Not the dialog around it as well.
                      if (e.key === "Escape" && edit) { e.preventDefault(); e.stopPropagation(); undo(i); }
                    }}
                  />
                  <button type="button" aria-label={`Remove ${v}`} title="Remove" className="shrink-0 rounded p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-800" onClick={() => remove(i)}>
                    <X className="size-3.5" />
                  </button>
                </div>
                {problem && <p className="px-1.5 pb-0.5 text-xs text-red-600">{problem} The list keeps <span className={cx("break-all", mono && "font-mono")}>{v}</span> until this is fixed.</p>}
              </li>
            );
          })}
        </ul>
      )}
      {!disabled && (
        <>
          <div className="flex gap-2">
            <Input
              value={draft}
              aria-label={value.length ? "New entry" : undefined}
              placeholder={placeholder}
              className={mono ? "font-mono text-[13px]" : undefined}
              aria-invalid={!!error}
              onChange={(e) => { setDraft(e.target.value); setError(null); }}
              onKeyDown={(e) => {
                if (e.key === "Enter") { e.preventDefault(); add(); }
              }}
            />
            <Button icon={Plus} onClick={add} disabled={!draft.trim()}>{addLabel}</Button>
          </div>
          {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
        </>
      )}
    </div>
  );
}

/**
 * Warns before leaving a page with unsaved changes. The app uses BrowserRouter, which has no blocker API, so this
 * wraps the router's navigator for in-app navigation and uses beforeunload for reloads and tab closes.
 * The browser Back button is not intercepted. Call `bypass(fn)` for navigation the page itself starts after saving.
 * Changes to the query string of the same page (tabs, sections) pass through unless `guardQuery` is set, for pages
 * whose tabs each hold their own unsaved form.
 */
export function useUnsavedGuard(dirty: boolean, opts: { message?: string; guardQuery?: boolean } = {}) {
  const message = opts.message ?? "You have unsaved changes. If you leave now they will be lost.";
  const guardQuery = !!opts.guardQuery;
  const { navigator } = useContext(UNSAFE_NavigationContext);
  const { confirm } = useFeedback();
  const skip = useRef(false);

  useEffect(() => {
    if (!dirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    const nav = navigator as { push: (...a: any[]) => void; replace: (...a: any[]) => void };
    const push = nav.push;
    const replace = nav.replace;
    let asking = false;
    const guard = (go: (...a: any[]) => void) => (...args: any[]) => {
      const to = args[0] as string | { pathname?: string } | undefined;
      const pathname = typeof to === "string" ? to.split(/[?#]/)[0] : to?.pathname;
      const samePage = !pathname || pathname === window.location.pathname;
      if (skip.current || (samePage && !guardQuery)) {
        go.apply(nav, args);
        return;
      }
      if (asking) return;
      asking = true;
      void confirm({ title: "Discard unsaved changes?", message, confirmLabel: "Discard changes", danger: true }).then((ok) => {
        asking = false;
        if (ok) {
          skip.current = true;
          go.apply(nav, args);
        }
      });
    };
    nav.push = guard(push);
    nav.replace = guard(replace);
    return () => {
      window.removeEventListener("beforeunload", onBeforeUnload);
      nav.push = push;
      nav.replace = replace;
      skip.current = false;
    };
  }, [dirty, navigator, confirm, message, guardQuery]);

  return {
    bypass: (fn: () => void) => {
      skip.current = true;
      fn();
    },
  };
}

/** Bar shown at the bottom of an editor while there are unsaved changes. */
export function SaveBar({ dirty, saving, error, onSave, onDiscard, saveLabel = "Save changes", note }: {
  dirty: boolean; saving: boolean; error?: string | null; onSave: () => void; onDiscard?: () => void; saveLabel?: string; note?: ReactNode;
}) {
  if (!dirty && !error) return null;
  return (
    <div className="sticky bottom-0 z-20 -mx-4 mt-4 -mb-5 border-t border-ink-200 bg-white/95 px-4 py-3 shadow-[0_-4px_12px_-6px_rgb(16_24_40/0.12)] backdrop-blur sm:-mx-6 sm:px-6">
      <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-0 flex-1 text-[13px]">
          {error ? (
            <span role="alert" className="font-medium text-red-700">{error}</span>
          ) : (
            <span className="text-ink-600">{note ?? "You have unsaved changes."}</span>
          )}
        </div>
        {onDiscard && <Button onClick={onDiscard} disabled={saving || !dirty}>Discard</Button>}
        <Button variant="primary" onClick={onSave} loading={saving} disabled={!dirty}>{saveLabel}</Button>
      </div>
    </div>
  );
}

/** Wrap admin-only pages so a technician who opens the URL directly sees an explanation instead of failing requests. */
export function AdminOnly({ children }: { children: ReactNode }) {
  const isAdmin = useIsAdmin();
  if (!isAdmin) {
    return <EmptyState icon={ShieldOff} title="Administrators only">Ask an administrator if you need something changed on this page.</EmptyState>;
  }
  return <>{children}</>;
}

/**
 * A labeled setting: the name on the left, the control on the right. The row goes side by side only when it is itself
 * wide enough (a container query), so it also works in narrow panels such as the policy editor at 1024px. Controls sit at
 * the right of their column; `alignStart` puts every control at the column's left edge instead, so switches, choices,
 * numbers and dropdowns of different widths line up down a page (the policy editor).
 * `help` is a line under the name that is always visible (for warnings, units, limits and consequences); `tip` puts a
 * "?" after the name with an explanation of what the setting means (see HelpTip).
 */
export function SettingRow({ label, help, tip, children, marker, stack, alignStart }: {
  label: ReactNode; help?: ReactNode; tip?: ReactNode; children: ReactNode; marker?: ReactNode; stack?: boolean; alignStart?: boolean;
}) {
  return (
    <div className="@container">
      <div className={cx("grid gap-x-6 gap-y-2 py-3", stack ? "" : "@xl:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]")}>
        <div className="min-w-0">
          <div className="flex items-center gap-2 text-sm font-medium text-ink-900">
            {tip ? <span className="inline-flex items-center gap-1">{label}<HelpTip>{tip}</HelpTip></span> : label}
            {marker}
          </div>
          {help && <p className="mt-0.5 text-[12.5px] leading-snug text-ink-500">{help}</p>}
        </div>
        <div className={cx("min-w-0", !stack && "@xl:flex @xl:items-start", !stack && !alignStart && "@xl:justify-end")}>{children}</div>
      </div>
    </div>
  );
}

/** JSON with object keys sorted, so two values with the same content compare equal whatever order they were built in. */
export function stableJson(v: unknown): string {
  return JSON.stringify(v, (_k, val) =>
    val && typeof val === "object" && !Array.isArray(val)
      ? Object.fromEntries(Object.entries(val as Record<string, unknown>).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : val,
  );
}

export function isJsonEqual(a: unknown, b: unknown): boolean {
  return stableJson(a) === stableJson(b);
}

/**
 * Row actions menu for tables whose rows are clickable. Menu items render in a portal, and React bubbles their
 * clicks to the row through the component tree, so the wrapper stops them from also triggering the row.
 */
export function RowMenu({ label, items, loading }: { label: string; items: MenuItem[]; loading?: boolean }) {
  if (!items.length) return null;
  return (
    <span onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
      <Menu trigger={<Button variant="ghost" size="sm" icon={MoreHorizontal} loading={loading} aria-label={label} />} items={items} />
    </span>
  );
}
