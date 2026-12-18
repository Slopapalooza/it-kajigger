// Server-driven list table: search, sort, paging, row selection. Pair with useList().
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight, Search, X } from "lucide-react";
import { useEffect, useMemo, useState, type DragEvent, type ReactNode } from "react";
import { useNavigate } from "react-router";
import { api, type List, type Query } from "@/lib/api";
import { Button, Checkbox, cx, EmptyState, ErrorNote, HelpTip, Spinner, useDebounced } from "./ui";

export type Column<T> = {
  key: string;
  header: ReactNode;
  /** A "?" after the header that explains the column (see HelpTip); kept outside the sort button. */
  help?: ReactNode;
  cell?: (row: T) => ReactNode;
  /** Server sort field. true = use key. */
  sort?: string | boolean;
  className?: string;
  /** Hide below the lg breakpoint. */
  wide?: boolean;
};

export type ListState<T> = {
  rows: T[];
  total: number;
  loading: boolean;
  fetching: boolean;
  error: unknown;
  q: string;
  setQ: (v: string) => void;
  sort: string;
  setSort: (v: string) => void;
  page: number;
  setPage: (v: number) => void;
  pageSize: number;
  refetch: () => void;
};

/** Fetches a standard `{items,total}` list with search, sort, and paging state. */
export function useList<T = Record<string, any>>(path: string, query: Query = {}, opts: {
  pageSize?: number; refetchInterval?: number; enabled?: boolean; sort?: string;
  /** Opt-in: when this value changes (a page's tab), the sort goes back to `sort`, the default for that view. */
  resetSortOn?: string;
} = {}): ListState<T> {
  const pageSize = opts.pageSize ?? 50;
  const [q, setQ] = useState("");
  const [sort, setSort] = useState(opts.sort ?? "");
  const [sortView, setSortView] = useState(opts.resetSortOn);
  if (opts.resetSortOn !== sortView) {
    setSortView(opts.resetSortOn);
    setSort(opts.sort ?? "");
  }
  const [page, setPage] = useState(0);
  const dq = useDebounced(q);
  const queryKey = JSON.stringify(query);
  useEffect(() => setPage(0), [dq, sort, queryKey, path]);
  const full = { ...query, q: dq, sort, limit: pageSize, offset: page * pageSize };
  const res = useQuery({
    queryKey: ["list", path, full],
    queryFn: ({ signal }) => api.get<List<T>>(path, full, signal),
    placeholderData: keepPreviousData,
    refetchInterval: opts.refetchInterval,
    enabled: opts.enabled ?? true,
  });
  return {
    rows: res.data?.items ?? [], total: res.data?.total ?? 0, loading: res.isLoading, fetching: res.isFetching, error: res.error,
    q, setQ, sort, setSort, page, setPage, pageSize, refetch: () => void res.refetch(),
  };
}

export function SearchInput({ value, onChange, placeholder = "Search…", className }: { value: string; onChange: (v: string) => void; placeholder?: string; className?: string }) {
  return (
    <div className={cx("relative", className ?? "w-72")}>
      <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-ink-400" />
      <input
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className="h-9 w-full rounded-md border border-ink-200 bg-white pr-8 pl-8 text-sm shadow-sm placeholder:text-ink-400 focus:border-brand-500 focus:ring-2 focus:ring-brand-500/20 focus:outline-none"
      />
      {value && (
        <button aria-label="Clear search" onClick={() => onChange("")} className="absolute top-1/2 right-2 -translate-y-1/2 rounded p-0.5 text-ink-400 hover:text-ink-700">
          <X className="size-3.5" />
        </button>
      )}
    </div>
  );
}

type TableProps<T> = {
  columns: Column<T>[];
  list: ListState<T>;
  rowKey?: (row: T) => string | number;
  /** Navigate to this path when a row is clicked. */
  rowHref?: (row: T) => string | undefined;
  onRowClick?: (row: T) => void;
  toolbar?: ReactNode;
  /** Shown on the right of the toolbar. */
  actions?: ReactNode;
  searchPlaceholder?: string;
  hideSearch?: boolean;
  empty?: ReactNode;
  selected?: Set<string | number>;
  onSelect?: (s: Set<string | number>) => void;
  /** Rendered in place of the toolbar when rows are selected. */
  bulk?: ReactNode;
  dense?: boolean;
  /** Makes rows draggable: called when a row starts being dragged. */
  onRowDragStart?: (row: T, e: DragEvent<HTMLTableRowElement>) => void;
  /** Extra classes for a row, such as a tint for a row that needs attention. */
  rowClassName?: (row: T) => string | undefined;
  /** What a row is called, for its selection checkbox ("Select <name>"). Defaults to the row's name-like field. */
  rowLabel?: (row: T) => string;
};

const labelFields = ["display_name", "hostname", "device_name", "subject", "title", "name", "kb", "match"];

function defaultRowLabel(row: Record<string, any>): string {
  for (const f of labelFields) if (typeof row[f] === "string" && row[f].trim()) return row[f];
  return "row";
}

export function DataTable<T extends Record<string, any>>({
  columns, list, rowKey = (r) => r.id, rowHref, onRowClick, toolbar, actions, searchPlaceholder, hideSearch, empty, selected, onSelect, bulk, dense, onRowDragStart, rowClassName,
  rowLabel = defaultRowLabel,
}: TableProps<T>) {
  const navigate = useNavigate();
  const sortField = list.sort.replace(/^-/, "");
  const sortDesc = list.sort.startsWith("-");
  const allKeys = useMemo(() => list.rows.map(rowKey), [list.rows]); // eslint-disable-line react-hooks/exhaustive-deps
  const allSelected = !!selected && allKeys.length > 0 && allKeys.every((k) => selected.has(k));
  const clickable = !!rowHref || !!onRowClick;

  const toggleSort = (col: Column<T>) => {
    const f = col.sort === true ? col.key : (col.sort as string);
    list.setSort(sortField === f ? (sortDesc ? "" : "-" + f) : f);
  };

  return (
    <div className="overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card">
      {(!hideSearch || toolbar || actions || (selected && selected.size > 0)) && (
        <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
          {selected && selected.size > 0 && bulk ? (
            <>
              <span className="rounded-md bg-brand-50 px-2 py-1 text-[13px] font-medium text-brand-700">{selected.size} selected</span>
              {bulk}
              <Button size="sm" variant="ghost" onClick={() => onSelect?.(new Set())}>Clear</Button>
            </>
          ) : (
            <>
              {!hideSearch && <SearchInput value={list.q} onChange={list.setQ} placeholder={searchPlaceholder} />}
              {toolbar}
            </>
          )}
          <div className="ml-auto flex items-center gap-2">
            {list.fetching && !list.loading && <Spinner className="size-4" />}
            {actions}
          </div>
        </div>
      )}
      {list.error ? (
        <div className="p-4"><ErrorNote error={list.error} /></div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                {onSelect && (
                  <th className="w-9 py-2 pl-3">
                    <Checkbox checked={allSelected} ariaLabel="Select all rows on this page" onChange={(v) => onSelect(new Set(v ? allKeys : []))} />
                  </th>
                )}
                {columns.map((c) => (
                  <th key={c.key} className={cx("px-3 py-2 font-semibold whitespace-nowrap", c.wide && "hidden lg:table-cell", c.className)}>
                    {c.sort ? (
                      <button className="inline-flex items-center gap-1 uppercase hover:text-ink-800" onClick={() => toggleSort(c)}>
                        {c.header}
                        {sortField === (c.sort === true ? c.key : c.sort) && (sortDesc ? <ArrowDown className="size-3" /> : <ArrowUp className="size-3" />)}
                      </button>
                    ) : (
                      c.header
                    )}
                    {c.help && <HelpTip className="ml-1">{c.help}</HelpTip>}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {list.rows.map((row) => {
                const k = rowKey(row);
                const isSel = selected?.has(k) ?? false;
                return (
                  <tr
                    key={k}
                    draggable={!!onRowDragStart}
                    onDragStart={onRowDragStart ? (e) => onRowDragStart(row, e) : undefined}
                    onClick={clickable ? (e) => {
                      // Clicks inside portals (menus, dialogs) bubble here through React but are not inside the row.
                      if (!e.currentTarget.contains(e.target as Node)) return;
                      if ((e.target as HTMLElement).closest("a,button,input,label,[data-noclick]")) return;
                      const href = rowHref?.(row);
                      if (href) navigate(href);
                      else onRowClick?.(row);
                    } : undefined}
                    className={cx("border-b border-ink-100 last:border-0", clickable && "cursor-pointer hover:bg-ink-50", isSel && "bg-brand-50/50", rowClassName?.(row))}
                  >
                    {onSelect && (
                      <td className="py-2 pl-3">
                        <Checkbox
                          checked={isSel}
                          ariaLabel={`Select ${rowLabel(row)}`}
                          onChange={(v) => {
                            const next = new Set(selected);
                            if (v) next.add(k);
                            else next.delete(k);
                            onSelect(next);
                          }}
                        />
                      </td>
                    )}
                    {columns.map((c) => (
                      <td key={c.key} className={cx("px-3 align-middle", dense ? "py-1.5" : "py-2.5", c.wide && "hidden lg:table-cell", c.className)}>
                        {c.cell ? c.cell(row) : (row[c.key] ?? <span className="text-ink-300">—</span>)}
                      </td>
                    ))}
                  </tr>
                );
              })}
            </tbody>
          </table>
          {list.loading && <div className="flex justify-center py-12"><Spinner /></div>}
          {!list.loading && list.rows.length === 0 && (empty ?? <EmptyState title={list.q ? "No matches" : "Nothing here yet"}>{list.q ? "Try a different search." : undefined}</EmptyState>)}
        </div>
      )}
      <Pager page={list.page} pageSize={list.pageSize} total={list.total} setPage={list.setPage} />
    </div>
  );
}

/** "1–10 of 34 · Page 1 of 4" with previous and next buttons, under a list. Renders nothing when one page holds it all. */
export function Pager({ page, pageSize, total, setPage }: { page: number; pageSize: number; total: number; setPage: (p: number) => void }) {
  if (total <= pageSize) return null;
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="flex items-center justify-between border-t border-ink-100 px-3 py-2 text-[13px] text-ink-500">
      <span>
        {(page * pageSize + 1).toLocaleString()}–{Math.min(total, (page + 1) * pageSize).toLocaleString()} of {total.toLocaleString()}
      </span>
      <div className="flex items-center gap-1">
        <Button size="sm" variant="ghost" icon={ChevronLeft} disabled={page === 0} onClick={() => setPage(page - 1)} aria-label="Previous page" />
        <span className="px-1">Page {page + 1} of {pages}</span>
        <Button size="sm" variant="ghost" icon={ChevronRight} disabled={page >= pages - 1} onClick={() => setPage(page + 1)} aria-label="Next page" />
      </div>
    </div>
  );
}
