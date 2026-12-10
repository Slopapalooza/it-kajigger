// Search-select controls: pick one or several records of a related NetBox type, a tenant, or a value from a long choice list.
import * as Popover from "@radix-ui/react-popover";
import { useQuery } from "@tanstack/react-query";
import { Check, ChevronDown, Search, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { cx, Spinner, useDebounced } from "@/components/ui";
import { api, errorMessage, type List, type Query } from "@/lib/api";
import { objectText } from "./cells";
import { objectsPath, useTenants, type Choice, type NbRecord, type RegistryEntry } from "./registry";

export type Option = { id: number | string; display: string; sub?: string };

type PickerProps = {
  /** Text shown on the closed control. */
  label: ReactNode;
  placeholder?: string;
  options: Option[];
  loading?: boolean;
  error?: unknown;
  q: string;
  setQ: (v: string) => void;
  onOpenChange?: (open: boolean) => void;
  onPick: (o: Option) => void;
  isSelected: (o: Option) => boolean;
  /** Shows a clear button when set. */
  onClear?: () => void;
  /** Keep the list open after picking (multi-select). */
  keepOpen?: boolean;
  disabled?: boolean;
  invalid?: boolean;
  /** Smaller control for filter bars. */
  compact?: boolean;
  hint?: ReactNode;
  className?: string;
  ariaLabel?: string;
};

/** The shared popover: a button that opens a search box and an option list with keyboard support. */
export function Picker({
  label, placeholder = "Select…", options, loading, error, q, setQ, onOpenChange, onPick, isSelected, onClear, keepOpen, disabled, invalid, compact, hint, className, ariaLabel,
}: PickerProps) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const listRef = useRef<HTMLDivElement>(null);
  useEffect(() => setActive(0), [q, options.length]);
  const change = (o: boolean) => {
    setOpen(o);
    onOpenChange?.(o);
    if (!o) setQ("");
  };
  const pick = (o: Option) => {
    onPick(o);
    if (!keepOpen) change(false);
  };
  return (
    <Popover.Root open={open} onOpenChange={change}>
      <div className={cx("relative", className)}>
        <Popover.Trigger asChild>
          <button
            type="button"
            disabled={disabled}
            aria-label={ariaLabel}
            className={cx(
              "flex w-full items-center gap-2 rounded-md border bg-white text-left text-sm shadow-sm focus:border-brand-500 focus:ring-2 focus:ring-brand-500/20 focus:outline-none disabled:bg-ink-50 disabled:text-ink-500",
              compact ? "h-9 pr-7 pl-2.5" : "min-h-9 py-1 pr-8 pl-3",
              invalid ? "border-red-400" : "border-ink-200",
            )}
          >
            <span className={cx("min-w-0 flex-1", compact && "truncate")}>{label || <span className="text-ink-400">{placeholder}</span>}</span>
          </button>
        </Popover.Trigger>
        {onClear && !disabled ? (
          <button type="button" aria-label="Clear" onClick={onClear} className="absolute top-1/2 right-2 -translate-y-1/2 rounded p-0.5 text-ink-400 hover:text-ink-800">
            <X className="size-3.5" />
          </button>
        ) : (
          <ChevronDown className="pointer-events-none absolute top-1/2 right-2.5 size-4 -translate-y-1/2 text-ink-400" />
        )}
      </div>
      <Popover.Portal>
        <Popover.Content
          align="start"
          sideOffset={4}
          className="animate-in z-[70] w-[max(var(--radix-popover-trigger-width),17rem)] rounded-lg border border-ink-200 bg-white shadow-pop"
        >
          <div className="relative border-b border-ink-100 p-1.5">
            <Search className="pointer-events-none absolute top-1/2 left-3.5 size-3.5 -translate-y-1/2 text-ink-400" />
            <input
              autoFocus
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(options.length - 1, a + 1)); }
                if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(0, a - 1)); }
                if (e.key === "Enter") { e.preventDefault(); if (options[active]) pick(options[active]!); }
              }}
              placeholder="Type to search…"
              className="h-8 w-full rounded-md bg-ink-50 pr-2 pl-7 text-sm placeholder:text-ink-400 focus:outline-none"
            />
          </div>
          <div ref={listRef} className="max-h-64 overflow-y-auto p-1">
            {error ? (
              <p className="px-2.5 py-3 text-[13px] text-red-700">{errorMessage(error)}</p>
            ) : loading && options.length === 0 ? (
              <div className="flex justify-center py-4"><Spinner className="size-4" /></div>
            ) : options.length === 0 ? (
              <p className="px-2.5 py-3 text-center text-[13px] text-ink-500">{q ? "No matches." : "Nothing to choose from yet."}</p>
            ) : (
              options.map((o, i) => (
                <button
                  key={o.id}
                  type="button"
                  onMouseEnter={() => setActive(i)}
                  onClick={() => pick(o)}
                  className={cx("flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-sm", i === active ? "bg-ink-100" : "")}
                >
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-ink-900">{o.display}</span>
                    {o.sub && <span className="block truncate text-[12px] text-ink-500">{o.sub}</span>}
                  </span>
                  {isSelected(o) && <Check className="size-4 shrink-0 text-brand-600" />}
                </button>
              ))
            )}
          </div>
          {hint && <div className="border-t border-ink-100 px-2.5 py-1.5 text-[11.5px] text-ink-500">{hint}</div>}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

/** Second line of an option: where the record lives, or its description. */
function subText(o: NbRecord): string | undefined {
  const own = o.display ?? o.name;
  const parts = [o.device?.display, o.virtual_machine?.display, o.manufacturer?.display, o.site?.display, o.provider?.display, o.description]
    .filter((p) => typeof p === "string" && p && p !== own);
  return parts.length ? parts.slice(0, 2).join(" · ") : undefined;
}

export type RelationValue = { id: number; display: string };

/** Turns a nested NetBox object into the value a relation control holds. */
export function toRelation(o: unknown): RelationValue | null {
  if (!o || typeof o !== "object") return typeof o === "number" ? { id: o, display: `#${o}` } : null;
  const r = o as Record<string, any>;
  return typeof r.id === "number" ? { id: r.id, display: objectText(r) } : null;
}

const PAGE = 30;

/** Options of a related type, loaded while the picker is open. */
function useOptions(type: RegistryEntry, clientId: number | undefined, extraQuery: Query | undefined, q: string, open: boolean) {
  // Tenant-owned types are searched inside the client's tenant; the shared catalog comes from the global route.
  const path = objectsPath(type.scope === "global" ? undefined : clientId, type.endpoint);
  const dq = useDebounced(q, 200);
  const query = { ...extraQuery, q: dq, brief: true, limit: PAGE };
  const res = useQuery({
    queryKey: ["netbox-options", path, query],
    queryFn: ({ signal }) => api.get<List<NbRecord>>(path, query, signal),
    enabled: open,
    staleTime: 30_000,
    placeholderData: (prev) => prev,
  });
  const options = useMemo<Option[]>(() => (res.data?.items ?? []).map((o) => ({ id: o.id, display: objectText(o), sub: subText(o) })), [res.data]);
  const more = (res.data?.total ?? 0) > options.length;
  return { options, loading: res.isFetching, error: res.error, more, total: res.data?.total ?? 0 };
}

type RelationProps = {
  /** Registry entry of the related type. */
  type: RegistryEntry;
  clientId?: number;
  /** Extra list filters, for example `{site_id: 3}` to offer only racks of the chosen site. */
  extraQuery?: Query;
  placeholder?: string;
  disabled?: boolean;
  invalid?: boolean;
  compact?: boolean;
  className?: string;
  ariaLabel?: string;
};

/** Async search-select over the list of a related type. Shows each record's `display`. */
export function RelationSelect({ value, onChange, type, clientId, extraQuery, ...rest }: RelationProps & { value: RelationValue | null; onChange: (v: RelationValue | null) => void }) {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const { options, loading, error, more, total } = useOptions(type, clientId, extraQuery, q, open);
  return (
    <Picker
      {...rest}
      label={value?.display}
      options={options}
      loading={loading}
      error={error}
      q={q}
      setQ={setQ}
      onOpenChange={setOpen}
      onPick={(o) => onChange({ id: Number(o.id), display: o.display })}
      isSelected={(o) => o.id === value?.id}
      onClear={value ? () => onChange(null) : undefined}
      hint={more ? `Showing ${options.length} of ${total.toLocaleString()}. Type to narrow the list.` : undefined}
    />
  );
}

/** Multi-select variant for list relations such as tags or tagged VLANs. */
export function MultiRelationSelect({ value, onChange, type, clientId, extraQuery, ...rest }: RelationProps & { value: RelationValue[]; onChange: (v: RelationValue[]) => void }) {
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const { options, loading, error, more, total } = useOptions(type, clientId, extraQuery, q, open);
  const toggle = (o: Option) => {
    const id = Number(o.id);
    onChange(value.some((v) => v.id === id) ? value.filter((v) => v.id !== id) : [...value, { id, display: o.display }]);
  };
  return (
    <Picker
      {...rest}
      keepOpen
      label={value.length ? (
        <span className="flex flex-wrap gap-1">
          {value.map((v) => (
            <span key={v.id} className="inline-flex items-center gap-1 rounded bg-ink-100 px-1.5 py-0.5 text-[12.5px] text-ink-800">
              {v.display}
              <span
                role="button"
                tabIndex={-1}
                aria-label={`Remove ${v.display}`}
                className="text-ink-400 hover:text-ink-800"
                onClick={(e) => { e.preventDefault(); e.stopPropagation(); onChange(value.filter((x) => x.id !== v.id)); }}
              >
                ×
              </span>
            </span>
          ))}
        </span>
      ) : null}
      options={options}
      loading={loading}
      error={error}
      q={q}
      setQ={setQ}
      onOpenChange={setOpen}
      onPick={toggle}
      isSelected={(o) => value.some((v) => v.id === o.id)}
      hint={more ? `Showing ${options.length} of ${total.toLocaleString()}. Type to narrow the list.` : undefined}
    />
  );
}

/** Picks a NetBox tenant (all-clients view only; client-scoped routes force the tenant). */
export function TenantSelect({ value, onChange, onlyUnlinked, ...rest }: {
  value: RelationValue | null; onChange: (v: RelationValue | null) => void; onlyUnlinked?: boolean;
  placeholder?: string; disabled?: boolean; invalid?: boolean; compact?: boolean; className?: string; ariaLabel?: string;
}) {
  const [q, setQ] = useState("");
  const tenants = useTenants();
  const options = useMemo<Option[]>(() => {
    const needle = q.trim().toLowerCase();
    return (tenants.data?.items ?? [])
      .filter((t) => (!onlyUnlinked || t.client_id === null) && (!needle || t.name.toLowerCase().includes(needle) || t.slug.includes(needle)))
      .slice(0, 100)
      .map((t) => ({ id: t.id, display: t.name, sub: t.client_name ? `Client: ${t.client_name}` : "Not linked to a client" }));
  }, [tenants.data, q, onlyUnlinked]);
  return (
    <Picker
      {...rest}
      label={value?.display}
      options={options}
      loading={tenants.isLoading}
      error={tenants.error}
      q={q}
      setQ={setQ}
      onPick={(o) => onChange({ id: Number(o.id), display: o.display })}
      isSelected={(o) => o.id === value?.id}
      onClear={value ? () => onChange(null) : undefined}
    />
  );
}

/** Searchable select over a fixed list, for choice fields with too many options for a native menu. */
export function ChoiceSelect({ value, onChange, choices, multiple, ...rest }: {
  value: (string | number)[]; onChange: (v: (string | number)[]) => void; choices: Choice[]; multiple?: boolean;
  placeholder?: string; disabled?: boolean; invalid?: boolean; compact?: boolean; className?: string; ariaLabel?: string;
}) {
  const [q, setQ] = useState("");
  const options = useMemo<Option[]>(() => {
    const needle = q.trim().toLowerCase();
    return choices
      .filter((c) => !needle || c.label.toLowerCase().includes(needle) || String(c.value).toLowerCase().includes(needle))
      .slice(0, 200)
      .map((c) => ({ id: c.value, display: c.label }));
  }, [choices, q]);
  const labels = value.map((v) => choices.find((c) => c.value === v)?.label ?? String(v));
  return (
    <Picker
      {...rest}
      keepOpen={multiple}
      label={labels.length ? labels.join(", ") : null}
      options={options}
      q={q}
      setQ={setQ}
      onPick={(o) => {
        if (!multiple) onChange([o.id]);
        else onChange(value.includes(o.id) ? value.filter((v) => v !== o.id) : [...value, o.id]);
      }}
      isSelected={(o) => value.includes(o.id)}
      onClear={value.length ? () => onChange([]) : undefined}
    />
  );
}
