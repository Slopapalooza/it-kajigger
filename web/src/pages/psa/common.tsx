// Small pieces shared by the service desk and documentation pages.
import { useQuery } from "@tanstack/react-query";
import { Archive, Check, ChevronRight, Copy, ExternalLink, MoreHorizontal, Pencil, RotateCcw, Trash2 } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, useSearchParams } from "react-router";
import type { FieldDef } from "@/components/form";
import type { Column } from "@/components/table";
import { Badge, Button, Checkbox, cx, Menu, Tooltip, useFeedback, type MenuItem, type Tone } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { copyText } from "@/lib/clipboard";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { useInvalidate, type Scope } from "@/lib/scope";

export type Row = Record<string, any>;

export const cap = (s: string) => (s ? s[0]!.toUpperCase() + s.slice(1) : s);

/** One URL search parameter as state. Used for `?open=<id>` detail drawers so links to a record work. */
export function useParamState(key: string): [string | null, (v: string | number | null) => void] {
  const [params, setParams] = useSearchParams();
  const set = (v: string | number | null) => {
    const next = new URLSearchParams(params);
    if (v === null || v === "") next.delete(key);
    else next.set(key, String(v));
    setParams(next, { replace: true });
  };
  return [params.get(key), set];
}

/** Calls `open` once when the page is reached with `?new=1` (the top bar's "New" menu), then removes the flag. */
export function useNewParam(open: () => void) {
  const [params, setParams] = useSearchParams();
  useEffect(() => {
    if (!params.get("new")) return;
    open();
    const next = new URLSearchParams(params);
    next.delete("new");
    setParams(next, { replace: true });
  }, [params]); // eslint-disable-line react-hooks/exhaustive-deps
}

/** Fetches one record for a drawer. Works for archived records and for ids that are not on the current list page. */
export function useRecord<T = Row>(path: string, id: string | number | null | undefined) {
  return useQuery({
    queryKey: ["record", path, String(id ?? "")],
    queryFn: () => api.get<T>(`${path}/${id}`),
    enabled: !!id,
  });
}

/** Relative time with the exact time in a tooltip. */
export function Ago({ ts, className }: { ts: string | null | undefined; className?: string }) {
  if (!ts) return <span className="text-ink-300">—</span>;
  return (
    <Tooltip content={fmtDateTime(ts)}>
      <span className={cx("whitespace-nowrap", className)}>{timeAgo(ts)}</span>
    </Tooltip>
  );
}

/** Compact relative time for dense tables ("5m ago", "3h ago", "2d ago"), exact time in a tooltip. */
export function ShortAgo({ ts, className }: { ts: string | null | undefined; className?: string }) {
  if (!ts) return <span className="text-ink-300">—</span>;
  const s = Math.max(0, (Date.now() - new Date(ts).getTime()) / 1000);
  const text = s < 60 ? "just now" : s < 3600 ? `${Math.floor(s / 60)}m ago` : s < 86400 ? `${Math.floor(s / 3600)}h ago` : s < 86400 * 14 ? `${Math.floor(s / 86400)}d ago`
    : s < 86400 * 60 ? `${Math.floor(s / (86400 * 7))}w ago` : s < 86400 * 365 ? `${Math.floor(s / (86400 * 30))}mo ago` : `${Math.floor(s / (86400 * 365))}y ago`;
  return (
    <Tooltip content={fmtDateTime(ts)}>
      <span className={cx("whitespace-nowrap", className)}>{text}</span>
    </Tooltip>
  );
}

export const dash = <span className="text-ink-300">—</span>;

/**
 * Column classes that drop secondary columns on narrower windows so tables do not scroll sideways at 1280 px.
 * The hidden values are always available in the record's drawer or page.
 */
export const hideBelowXl = "hidden xl:table-cell";
/** Secondary columns left out on phones, so a list fits a 390 px screen without scrolling sideways. */
export const phoneHidden = "max-sm:hidden";
export const hideBelow1400 = "hidden min-[1400px]:table-cell";
export const hideBelow1536 = "hidden 2xl:table-cell";

/** A date-only API value (midnight UTC) as a local Date on the same calendar day. */
function utcDay(v: string): Date {
  const d = new Date(v);
  return new Date(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate());
}

export function fmtDay(v: string | null | undefined): string {
  if (!v) return "";
  return utcDay(v).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/** Expiry for date-only fields (domains, licenses). Same look as the shared Expiry, but shows the UTC calendar day. */
export function ExpiryDay({ date }: { date: string | null | undefined }) {
  if (!date) return dash;
  const today = new Date();
  const start = new Date(today.getFullYear(), today.getMonth(), today.getDate());
  const days = Math.round((utcDay(date).getTime() - start.getTime()) / 86400000);
  const tone: Tone = days <= 14 ? "red" : days <= 45 ? "yellow" : "gray";
  const text = days < 0 ? `Expired ${-days}d ago` : days === 0 ? "Expires today" : `${days}d left`;
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5">
      <span className="whitespace-nowrap text-ink-800">{fmtDay(date)}</span>
      {tone !== "gray" && <Badge tone={tone}>{text}</Badge>}
    </span>
  );
}

export function CopyButton({ text, label = "Copy", iconOnly, ariaLabel }: { text: string; label?: string; iconOnly?: boolean; ariaLabel?: string }) {
  const { toast } = useFeedback();
  const [done, setDone] = useState(false);
  useEffect(() => {
    if (!done) return;
    const t = setTimeout(() => setDone(false), 1600);
    return () => clearTimeout(t);
  }, [done]);
  const copy = async () => {
    if (await copyText(text)) setDone(true);
    else toast("The browser blocked clipboard access. Select the text and copy it manually.", "error");
  };
  if (iconOnly) {
    return (
      <Tooltip content={done ? "Copied" : label}>
        <Button size="sm" variant="ghost" icon={done ? Check : Copy} aria-label={label} onClick={() => void copy()} className={done ? "text-emerald-600!" : undefined} />
      </Tooltip>
    );
  }
  return (
    <Button size="sm" variant="ghost" icon={done ? Check : Copy} aria-label={done ? "Copied" : ariaLabel} onClick={() => void copy()} className={done ? "text-emerald-600!" : undefined}>
      {done ? "Copied" : label}
    </Button>
  );
}

/** Titled block inside a drawer. */
export function Section({ title, actions, children, className }: { title: ReactNode; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cx("mt-5 first:mt-0", className)}>
      <div className="mb-2 flex items-center justify-between gap-2 border-b border-ink-100 pb-1">
        <h4 className="text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{title}</h4>
        <div className="flex items-center gap-1">{actions}</div>
      </div>
      {children}
    </section>
  );
}

/** Collapsed-by-default block for long raw content (registration data, PEM). */
export function Collapsible({ title, children, actions }: { title: ReactNode; children: ReactNode; actions?: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-lg border border-ink-200">
      <div className="flex items-center gap-2 px-3 py-2">
        <button type="button" aria-expanded={open} onClick={() => setOpen(!open)} className="flex flex-1 items-center gap-1.5 text-left text-[13px] font-medium text-ink-700 hover:text-ink-900">
          <ChevronRight className={cx("size-4 text-ink-400 transition-transform", open && "rotate-90")} />
          {title}
        </button>
        {actions}
      </div>
      {open && <div className="border-t border-ink-100 p-3">{children}</div>}
    </div>
  );
}

export function Pre({ children }: { children: ReactNode }) {
  return <pre className="max-h-80 overflow-auto rounded-md bg-ink-50 p-2.5 font-mono text-[12px] leading-relaxed break-all whitespace-pre-wrap text-ink-800">{children}</pre>;
}

/** Newline-separated API lists (name servers, TXT records) as rows. */
export function Lines({ value, empty = "None recorded." }: { value: string | null | undefined; empty?: string }) {
  const lines = (value ?? "").split("\n").map((l) => l.trim()).filter(Boolean);
  if (!lines.length) return <p className="text-[13px] text-ink-400">{empty}</p>;
  return (
    <ul className="space-y-1">
      {lines.map((l, i) => <li key={i} className="rounded bg-ink-50 px-2 py-1 font-mono text-[12px] break-all text-ink-800">{l}</li>)}
    </ul>
  );
}

export function ExternalUrl({ url, className }: { url: string | null | undefined; className?: string }) {
  if (!url) return dash;
  const safe = /^https?:\/\//i.test(url) ? url : /^[a-z][a-z0-9+.-]*:/i.test(url) ? null : `https://${url}`;
  if (!safe) return <span className={cx("break-all text-ink-800", className)}>{url}</span>;
  return (
    <a href={safe} target="_blank" rel="noreferrer" className={cx("inline-flex max-w-full items-center gap-1 text-brand-700 hover:underline", className)}>
      <span className="truncate">{url.replace(/^https?:\/\//i, "")}</span>
      <ExternalLink className="size-3 shrink-0" />
    </a>
  );
}

export function RowMenu({ label, items }: { label: string; items: MenuItem[] }) {
  if (!items.length) return null;
  // Menu items render in a portal, but React still bubbles their clicks to the table row. Stop them here so
  // choosing "Edit" or "Archive" does not also trigger the row's own click (open drawer / navigate).
  return (
    <span data-noclick onClick={(e) => e.stopPropagation()}>
      <Menu trigger={<Button variant="ghost" size="sm" icon={MoreHorizontal} aria-label={`Actions for ${label}`} />} items={items} />
    </span>
  );
}

export function ArchivedToggle({ value, onChange }: { value: boolean; onChange: (v: boolean) => void }) {
  return <Checkbox checked={value} onChange={onChange} label="Show archived" />;
}

/** Archive / restore / delete-for-good for the archivable record types, with confirmation and toasts. */
export function useArchiveActions(path: string, noun: string, after?: () => void) {
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const done = (msg: string) => {
    toast(msg);
    invalidate("list", "record", "lookup", "nav-counts", "client-overview");
    after?.();
  };
  const archive = async (row: Row, label: string = row.name) => {
    if (!(await confirm({ title: `Archive ${label}?`, message: `The ${noun} is hidden from lists but not deleted. You can restore it from "Show archived".`, confirmLabel: "Archive", danger: true }))) return false;
    try {
      await api.del(`${path}/${row.id}`);
      done(`${cap(noun)} archived`);
      return true;
    } catch (e) {
      toast(errorMessage(e), "error");
      return false;
    }
  };
  const restore = async (row: Row) => {
    try {
      await api.post(`${path}/${row.id}/restore`);
      done(`${cap(noun)} restored`);
      return true;
    } catch (e) {
      toast(errorMessage(e), "error");
      return false;
    }
  };
  const remove = async (row: Row, label: string = row.name) => {
    if (!(await confirm({ title: `Delete ${label} permanently?`, message: `This removes the ${noun} for good. It cannot be undone.`, confirmLabel: "Delete permanently", danger: true }))) return false;
    try {
      await api.del(`${path}/${row.id}`, { permanent: 1 });
      done(`${cap(noun)} deleted`);
      return true;
    } catch (e) {
      toast(errorMessage(e), "error");
      return false;
    }
  };
  /** Standard row menu: edit and archive for active records, restore and delete for archived ones. */
  const menu = (row: Row, onEdit?: () => void, extra: MenuItem[] = [], label: string = row.name): MenuItem[] =>
    row.archived_at
      ? [
          { label: "Restore", icon: RotateCcw, onSelect: () => void restore(row) },
          "separator",
          { label: "Delete permanently", icon: Trash2, danger: true, onSelect: () => void remove(row, label) },
        ]
      : [
          ...(onEdit ? [{ label: "Edit", icon: Pencil, onSelect: onEdit } as MenuItem] : []),
          ...extra,
          ...(onEdit || extra.length ? ["separator" as const] : []),
          { label: "Archive", icon: Archive, danger: true, onSelect: () => void archive(row, label) },
        ];
  return { archive, restore, remove, menu };
}

/** "Client" column for the all-clients view; nothing when a client is selected. */
export function clientColumn<T extends Row>(scope: Scope, sortable = false): Column<T>[] {
  if (scope.clientId) return [];
  return [{
    key: "client_name", header: "Client", sort: sortable, className: `whitespace-nowrap ${phoneHidden}`,
    cell: (r) => (r.client_id ? <Link to={`/c/${r.client_id}`} title={r.client_name} className="block truncate text-ink-700 hover:text-brand-700 hover:underline max-xl:max-w-36">{r.client_name}</Link> : <span className="text-ink-400">All clients</span>),
  }];
}

/** Form field that asks for the client first when a client-owned record is created from the all-clients view. */
export const clientField: FieldDef = {
  name: "client_id", label: "Client", type: "lookup", required: true, wide: true,
  lookup: { path: "/clients/", query: { sort: "name" } },
};

/** Fields for a create/edit form: prepends the client picker when creating outside a client scope. */
export function withClient(fields: FieldDef[], scope: Scope, editing: boolean): FieldDef[] {
  return !editing && !scope.clientId ? [clientField, ...fields] : fields;
}

/** Value for <input type="datetime-local"> from an API timestamp. */
export function toLocalInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** RFC 3339 timestamp from a datetime-local value, or null when empty. */
export function fromLocalInput(v: string): string | null {
  if (!v) return null;
  const d = new Date(v);
  return isNaN(d.getTime()) ? null : d.toISOString();
}

export function ArchivedBadge({ row }: { row: Row }) {
  return row.archived_at ? <Badge tone="gray">Archived</Badge> : null;
}

/** Banner shown at the top of a drawer for an archived record. */
export function ArchivedNote({ row, noun, onRestore }: { row: Row; noun: string; onRestore?: () => void }) {
  if (!row.archived_at) return null;
  return (
    <div className="mb-4 flex items-center gap-2 rounded-md border border-ink-200 bg-ink-50 px-3 py-2 text-[13px] text-ink-700">
      <Archive className="size-4 shrink-0 text-ink-400" />
      <span className="flex-1">This {noun} was archived {timeAgo(row.archived_at)}.</span>
      {onRestore && <Button size="sm" icon={RotateCcw} onClick={onRestore}>Restore</Button>}
    </div>
  );
}
