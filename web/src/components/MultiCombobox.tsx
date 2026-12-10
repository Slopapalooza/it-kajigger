// Multi-select combobox: type to search, pick several options, see them as removable chips. Follows the ARIA
// combobox pattern (input with a listbox popup): arrows move, Enter picks or unpicks, Backspace in an empty search
// removes the last chip, Escape clears the search and then closes the list. With chipDetail, each chip can expand to
// show more about the selected option (read-only), also when the field is disabled.
import { Check, ChevronDown, X } from "lucide-react";
import { useId, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { cx } from "./ui";

export type ComboOption = {
  value: string;
  label: string;
  /** Options with the same group are listed under one heading. */
  group?: string;
  /** A second line (type, ID). */
  detail?: string;
  /** More text the search matches (path, digest). */
  keywords?: string;
};

export function MultiCombobox({ label, options, value, onChange, placeholder = "Type to search…", disabled, filters, emptyText = "Nothing matches.", labelFor, chipDetail }: {
  /** Accessible name of the field. */
  label: string;
  options: ComboOption[];
  value: string[];
  onChange: (v: string[]) => void;
  placeholder?: string;
  disabled?: boolean;
  /** Extra controls shown above the field (a category filter). */
  filters?: ReactNode;
  emptyText?: string;
  /** The chip text for a selected value that is not among the options. */
  labelFor?: (value: string) => string;
  /** Read-only content a selected chip expands to show. */
  chipDetail?: (value: string) => ReactNode;
}) {
  const id = useId();
  const listId = `${id}-list`;
  const inputRef = useRef<HTMLInputElement>(null);
  const [query, setQuery] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const [expanded, setExpanded] = useState<string[]>([]);

  const shown = useMemo(() => {
    const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
    const hits = options.filter((o) => {
      const text = `${o.label} ${o.detail ?? ""} ${o.keywords ?? ""} ${o.value}`.toLowerCase();
      return terms.every((t) => text.includes(t));
    });
    // Keep groups together, in the order they first appear.
    const order = [...new Set(hits.map((o) => o.group ?? ""))];
    return order.flatMap((g) => hits.filter((o) => (o.group ?? "") === g));
  }, [options, query]);

  const byValue = useMemo(() => new Map(options.map((o) => [o.value, o])), [options]);
  const selected = new Set(value);
  const activeIndex = Math.min(active, Math.max(0, shown.length - 1));
  const optionId = (i: number) => `${id}-opt-${i}`;

  const detailId = (v: string) => `${id}-detail-${value.indexOf(v)}`;
  const shownDetails = chipDetail ? value.filter((v) => expanded.includes(v)) : [];
  const toggleDetail = (v: string) => setExpanded((x) => (x.includes(v) ? x.filter((y) => y !== v) : [...x, v]));
  const toggle = (v: string) => onChange(selected.has(v) ? value.filter((x) => x !== v) : [...value, v]);

  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        if (!open) setOpen(true);
        else setActive(Math.min(activeIndex + 1, shown.length - 1));
        break;
      case "ArrowUp":
        e.preventDefault();
        setOpen(true);
        setActive(Math.max(activeIndex - 1, 0));
        break;
      case "Home":
        if (open) { e.preventDefault(); setActive(0); }
        break;
      case "End":
        if (open) { e.preventDefault(); setActive(shown.length - 1); }
        break;
      case "Enter":
        if (open && shown[activeIndex]) {
          e.preventDefault();
          toggle(shown[activeIndex]!.value);
        }
        break;
      case "Backspace":
        if (!query && value.length) onChange(value.slice(0, -1));
        break;
      case "Escape":
        if (query) setQuery("");
        else setOpen(false);
        break;
      case "Tab":
        setOpen(false);
        break;
    }
  };

  let lastGroup: string | undefined;
  return (
    <div className="space-y-2">
      {filters}
      <div
        className={cx(
          "relative rounded-md border border-ink-200 bg-white px-2 py-1 shadow-sm focus-within:border-brand-500 focus-within:ring-2 focus-within:ring-brand-500/20",
          disabled && "bg-ink-50 shadow-none",
        )}
        onBlur={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setOpen(false);
        }}
      >
        {value.length > 0 && (
          <ul aria-label={`${label}: selected`} className="flex flex-wrap gap-1.5 pb-1">
            {value.map((v) => {
              const text = byValue.get(v)?.label ?? labelFor?.(v) ?? v;
              return (
                <li key={v} className="inline-flex items-center gap-1 rounded bg-ink-100 px-1.5 py-0.5 text-[12.5px] text-ink-800">
                  {text}
                  {chipDetail && (
                    <button type="button" aria-expanded={expanded.includes(v)} aria-controls={expanded.includes(v) ? detailId(v) : undefined}
                      aria-label={`${expanded.includes(v) ? "Hide" : "Show"} what ${text} does`} title={`${expanded.includes(v) ? "Hide" : "Show"} its content`}
                      className="rounded text-ink-400 hover:text-ink-800" onClick={() => toggleDetail(v)}>
                      <ChevronDown className={cx("size-3 transition-transform", expanded.includes(v) && "rotate-180")} aria-hidden />
                    </button>
                  )}
                  {!disabled && (
                    <button type="button" aria-label={`Remove ${text}`} className="rounded text-ink-400 hover:text-ink-800" onClick={() => { toggle(v); inputRef.current?.focus(); }}>
                      <X className="size-3" aria-hidden />
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
        {shownDetails.map((v) => (
          <section key={v} id={detailId(v)} aria-label={byValue.get(v)?.label ?? labelFor?.(v) ?? v} className="mb-1.5 rounded-md border border-ink-200 bg-ink-50/60 px-2.5 py-1.5">
            <p className="mb-1 text-[12.5px] font-medium text-ink-800">{byValue.get(v)?.label ?? labelFor?.(v) ?? v}</p>
            {chipDetail!(v)}
          </section>
        ))}
        <input
          ref={inputRef}
          type="text"
          role="combobox"
          aria-label={label}
          aria-expanded={open}
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={open && shown.length ? optionId(activeIndex) : undefined}
          disabled={disabled}
          value={query}
          placeholder={value.length ? "Add more…" : placeholder}
          onChange={(e) => { setQuery(e.target.value); setOpen(true); setActive(0); }}
          onFocus={() => setOpen(true)}
          onClick={() => setOpen(true)}
          onKeyDown={onKey}
          className="w-full bg-transparent py-1 text-sm placeholder:text-ink-400 focus:outline-none disabled:cursor-not-allowed"
        />
        {open && !disabled && (
          <ul
            id={listId}
            role="listbox"
            aria-label={label}
            aria-multiselectable="true"
            className="absolute right-0 left-0 z-30 mt-1 max-h-72 overflow-y-auto rounded-lg border border-ink-200 bg-white p-1 shadow-pop"
          >
            {shown.length === 0 && <li role="presentation" className="px-2.5 py-2 text-[13px] text-ink-500">{emptyText}</li>}
            {shown.map((o, i) => {
              const heading = o.group && o.group !== lastGroup ? o.group : null;
              lastGroup = o.group;
              const isSel = selected.has(o.value);
              return (
                <li key={o.value} role="presentation">
                  {heading && <div role="presentation" className="px-2.5 pt-2 pb-1 text-[11px] font-semibold tracking-wide text-ink-400 uppercase">{heading}</div>}
                  <div
                    id={optionId(i)}
                    role="option"
                    aria-selected={isSel}
                    tabIndex={-1}
                    onMouseDown={(e) => e.preventDefault()}
                    onMouseEnter={() => setActive(i)}
                    onClick={() => toggle(o.value)}
                    className={cx("flex cursor-pointer items-start gap-2 rounded-md px-2.5 py-1.5 text-sm", i === activeIndex ? "bg-ink-100" : "")}
                  >
                    <span className={cx("mt-0.5 flex size-4 shrink-0 items-center justify-center rounded border", isSel ? "border-brand-600 bg-brand-600" : "border-ink-300 bg-white")}>
                      {isSel && <Check className="size-3 text-white" strokeWidth={3} aria-hidden />}
                    </span>
                    <span className="min-w-0">
                      <span className="block text-ink-900">{o.label}</span>
                      {o.detail && <span className="block text-[12px] text-ink-500">{o.detail}</span>}
                    </span>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </div>
      <p className="sr-only" aria-live="polite">{open ? `${shown.length} result${shown.length === 1 ? "" : "s"}, ${value.length} selected` : ""}</p>
    </div>
  );
}
