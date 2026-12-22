// Reports: the catalog, and one report with its filters, table or summary, CSV export, and printing.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { BarChart3, ChevronLeft, Download, Printer } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { Link, Route, useParams, useSearchParams } from "react-router";
import { Button, Card, cx, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, PageHeader, Select } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, type List } from "@/lib/api";
import { fmtDate } from "@/lib/format";
import { useIsAdmin, useScope } from "@/lib/scope";
import { useBillingSettings } from "@/pages/billing/common";
import { fmtMoney } from "@/pages/billing/money";
import { ClientSelect } from "@/pages/psa/pickers";

type Option = { value: string; label: string };
type ReportDef = { key: string; title: string; description: string; category: string; groups?: Option[]; dated: boolean; needs_client: boolean };
type Column = { key: string; label: string; kind: "text" | "number" | "hours" | "money" | "percent" };
type Row = Record<string, unknown>;
type Section = { title: string; stats?: { label: string; value: unknown; kind: Column["kind"] }[]; columns?: Column[]; rows?: Row[] };
type Result = {
  key: string; title: string; from?: string; to?: string; group?: string; columns?: Column[]; rows: Row[]; totals?: Row; sections?: Section[]; notes?: string[];
};

const CATEGORY_ORDER = ["Service desk", "Billing", "Devices", "Clients"];

function useCatalog() {
  return useQuery({ queryKey: ["reports", "catalog"], queryFn: () => api.get<List<ReportDef>>("/reports"), staleTime: 300_000 });
}

function iso(d: Date): string {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

const PRESETS: { id: string; label: string; range: () => [Date, Date] }[] = [
  { id: "this_month", label: "This month", range: () => { const n = new Date(); return [new Date(n.getFullYear(), n.getMonth(), 1), n]; } },
  { id: "last_month", label: "Last month", range: () => { const n = new Date(); return [new Date(n.getFullYear(), n.getMonth() - 1, 1), new Date(n.getFullYear(), n.getMonth(), 0)]; } },
  { id: "this_quarter", label: "This quarter", range: () => { const n = new Date(); return [new Date(n.getFullYear(), Math.floor(n.getMonth() / 3) * 3, 1), n]; } },
  { id: "last_quarter", label: "Last quarter", range: () => { const n = new Date(); const q = Math.floor(n.getMonth() / 3) * 3; return [new Date(n.getFullYear(), q - 3, 1), new Date(n.getFullYear(), q, 0)]; } },
  { id: "ytd", label: "Year to date", range: () => { const n = new Date(); return [new Date(n.getFullYear(), 0, 1), n]; } },
  { id: "last_12", label: "Last 12 months", range: () => { const n = new Date(); return [new Date(n.getFullYear() - 1, n.getMonth(), n.getDate() + 1), n]; } },
];

function ReportsHome() {
  const scope = useScope();
  const { data, error, isLoading } = useCatalog();
  const groups = useMemo(() => {
    const m = new Map<string, ReportDef[]>();
    for (const r of data?.items ?? []) m.set(r.category, [...(m.get(r.category) ?? []), r]);
    return [...m.entries()].sort((a, b) => CATEGORY_ORDER.indexOf(a[0]) - CATEGORY_ORDER.indexOf(b[0]));
  }, [data]);
  return (
    <>
      <PageHeader icon={BarChart3} title="Reports" subtitle={<ScopeNote />} />
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : groups.length === 0 ? (
        <EmptyState icon={BarChart3} title="No reports available">Your role has no access to the data the reports use.</EmptyState>
      ) : (
        <div className="space-y-6">
          {groups.map(([category, items]) => (
            <section key={category}>
              <h2 className="mb-2 text-[12px] font-semibold tracking-wider text-ink-500 uppercase">{category}</h2>
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {items.map((r) => (
                  <Link key={r.key} to={scope.to(`/reports/${r.key}`)} className="rounded-xl border border-ink-200 bg-white p-4 shadow-card transition-colors hover:border-brand-300 hover:bg-brand-50/30">
                    <div className="font-medium text-ink-900">{r.title}</div>
                    <p className="mt-1 text-[13px] leading-snug text-ink-500">{r.description}</p>
                  </Link>
                ))}
              </div>
            </section>
          ))}
        </div>
      )}
    </>
  );
}

function useFormat() {
  const { data } = useBillingSettings();
  const currency = (data as { currency?: string } | undefined)?.currency || "usd";
  return (v: unknown, kind: Column["kind"]): ReactNode => {
    if (v === null || v === undefined || v === "") return <span className="text-ink-300">—</span>;
    const n = Number(v);
    switch (kind) {
      case "money": return fmtMoney(n, currency);
      case "hours": return n > 0 && n < 1 ? `${Math.max(1, Math.round(n * 60))} min` : `${n.toLocaleString(undefined, { maximumFractionDigits: 2 })} h`;
      case "percent": return `${n.toLocaleString(undefined, { maximumFractionDigits: 1 })}%`;
      case "number": return n.toLocaleString();
      default: return String(v);
    }
  };
}

function Table({ columns, rows, totals, bar }: { columns: Column[]; rows: Row[]; totals?: Row; bar?: string }) {
  const fmt = useFormat();
  const max = bar ? Math.max(0, ...rows.map((r) => Number(r[bar]) || 0)) : 0;
  const numeric = (c: Column) => c.kind !== "text";
  // Many columns of words (the compliance report by device): headers wrap, so the last column, a sentence, gets the room.
  const dense = columns.filter((c) => !numeric(c)).length > 6;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-[13.5px]">
        <thead><tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
          {columns.map((c) => <th key={c.key} className={cx("py-2", dense ? "px-2.5 first:pl-4 last:pr-4" : "px-4", (!dense || numeric(c)) && "whitespace-nowrap", numeric(c) && "text-right")}>{c.label}</th>)}
        </tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-b border-ink-100 last:border-0">
              {columns.map((c) => (
                <td key={c.key} className={cx("py-2", dense ? "px-2.5 first:pl-4 first:whitespace-nowrap last:min-w-56 last:pr-4" : "px-4", numeric(c) ? "text-right whitespace-nowrap tabular-nums" : "text-ink-900")}>
                  {c.key === bar && max > 0 ? (
                    <span className="flex items-center justify-end gap-2">
                      <span className="hidden h-1.5 w-24 overflow-hidden rounded-full bg-ink-100 sm:block print:block"><span className="block h-full rounded-full bg-brand-500" style={{ width: `${Math.max(2, (Number(r[c.key]) / max) * 100)}%` }} /></span>
                      {fmt(r[c.key], c.kind)}
                    </span>
                  ) : fmt(r[c.key], c.kind)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
        {totals && rows.length > 1 && (
          <tfoot><tr className="border-t-2 border-ink-200 font-semibold">
            {columns.map((c) => <td key={c.key} className={cx("px-4 py-2", numeric(c) && "text-right whitespace-nowrap tabular-nums")}>{fmt(totals[c.key], c.kind)}</td>)}
          </tr></tfoot>
        )}
      </table>
    </div>
  );
}

function Summary({ result }: { result: Result }) {
  const fmt = useFormat();
  return (
    <div className="space-y-4">
      {result.sections!.map((s) => (
        <Card key={s.title} title={s.title} className="break-inside-avoid">
          {s.stats && (
            <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
              {s.stats.map((st) => (
                <div key={st.label} className="rounded-lg border border-ink-200 px-3 py-2.5">
                  <div className="text-lg font-semibold text-ink-900 tabular-nums">{fmt(st.value, st.kind)}</div>
                  <div className="text-[12px] text-ink-500">{st.label}</div>
                </div>
              ))}
            </div>
          )}
          {s.columns && (s.rows?.length ?? 0) > 0 && <div className="mt-4 -mx-4 -mb-4 border-t border-ink-100"><Table columns={s.columns} rows={s.rows!} /></div>}
        </Card>
      ))}
    </div>
  );
}

function ReportView() {
  const { key = "" } = useParams();
  const scope = useScope();
  const isAdmin = useIsAdmin();
  const [sp, setSp] = useSearchParams();
  const { data: catalog } = useCatalog();
  const def = catalog?.items.find((r) => r.key === key);
  const [preset, setPreset] = useState(sp.get("from") ? "custom" : "this_month");
  const initial = PRESETS[0].range();
  const from = sp.get("from") ?? iso(initial[0]);
  const to = sp.get("to") ?? iso(initial[1]);
  const group = sp.get("group") ?? def?.groups?.[0]?.value ?? "";
  const [pickedClient, setPickedClient] = useState<number | null>(null);
  const clientId = scope.clientId ?? pickedClient ?? undefined;
  const set = (p: Record<string, string>) => setSp({ ...Object.fromEntries(sp), ...p }, { replace: true });
  const query = { from: def?.dated ? from : undefined, to: def?.dated ? to : undefined, group: group || undefined, client_id: clientId };
  const ready = !!def && (!def.needs_client || !!clientId);
  const { data, error, isFetching } = useQuery({
    queryKey: ["reports", key, query], enabled: ready,
    queryFn: ({ signal }) => api.get<Result>(`/reports/${key}`, query, signal),
    placeholderData: keepPreviousData,
  });
  const csv = `/api/v1/reports/${key}?${new URLSearchParams(Object.entries({ ...query, format: "csv" }).filter(([, v]) => v !== undefined && v !== "").map(([k, v]) => [k, String(v)])).toString()}`;
  const firstNumeric = data?.columns?.find((c) => c.kind !== "text" && c.kind !== "percent")?.key;

  if (catalog && !def) return <ErrorNote error={new Error("This report does not exist, or your role can't run it.")} />;
  return (
    <>
      <div className="mb-2 print:hidden"><Link to={scope.to("/reports")} className="inline-flex items-center gap-1 text-[13px] text-ink-500 hover:text-brand-700"><ChevronLeft className="size-3.5" />Reports</Link></div>
      <PageHeader icon={BarChart3}
        // What the report covers is on the catalog cards; a report opened from a link keeps it behind the "?".
        title={<>{def?.title ?? "Report"}{def?.description && <HelpTip className="ml-2 print:hidden" side="bottom">{def.description}</HelpTip>}</>}
        subtitle={<>
          {data?.sections && data.notes?.[0] ? <span className="font-medium text-ink-700">{data.notes[0]}</span> : <ScopeNote />}
          {def?.dated && data?.from && <span>{fmtDate(data.from)} to {fmtDate(data.to)}</span>}
        </>}
        actions={<span className="flex gap-2 print:hidden">
          {data && !data.sections && <a href={csv}><Button icon={Download}>Export CSV</Button></a>}
          {data && <Button icon={Printer} onClick={() => window.print()}>Print</Button>}
        </span>} />
      <Card className="mb-4 print:hidden">
        <div className="grid grid-cols-2 items-end gap-3 sm:flex sm:flex-wrap">
          {def?.dated && (
            <>
              <Field label="Period" className="col-span-2 sm:w-44">
                <Select value={preset} onChange={(e) => {
                  setPreset(e.target.value);
                  const p = PRESETS.find((x) => x.id === e.target.value);
                  if (p) { const [a, b] = p.range(); set({ from: iso(a), to: iso(b) }); }
                }}>
                  {PRESETS.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
                  <option value="custom">Custom</option>
                </Select>
              </Field>
              <Field label="From"><Input type="date" value={from} onChange={(e) => { setPreset("custom"); if (e.target.value) set({ from: e.target.value }); }} /></Field>
              <Field label="To"><Input type="date" value={to} onChange={(e) => { setPreset("custom"); if (e.target.value) set({ to: e.target.value }); }} /></Field>
            </>
          )}
          {def?.groups && def.groups.length > 1 && (
            <Field label="Group by" className="col-span-2 sm:w-44">
              <Select value={group} onChange={(e) => set({ group: e.target.value })}>
                {def.groups.map((g) => <option key={g.value} value={g.value}>{g.label}</option>)}
              </Select>
            </Field>
          )}
          {!scope.clientId && (
            <Field label="Client" className="col-span-2 sm:w-64">
              <ClientSelect value={pickedClient} onChange={setPickedClient} placeholder={def?.needs_client ? "Choose a client" : "All clients"} />
            </Field>
          )}
          {isFetching && <span className="col-span-2 pb-2 text-[12.5px] text-ink-400">Updating…</span>}
        </div>
      </Card>
      {def?.description && <p className="mb-3 hidden text-[13px] text-ink-600 print:block">{def.description}</p>}
      {!ready ? (
        <EmptyState icon={BarChart3} title="Choose a client">This report covers one client.</EmptyState>
      ) : error ? <ErrorNote error={error} /> : !data ? <Loading /> : data.sections ? <Summary result={data} /> : (
        <Card pad={false}>
          {data.rows.length === 0
            ? <p className="px-4 py-10 text-center text-[13px] text-ink-500">{def?.dated ? "Nothing to report for this period." : "Nothing to report."}</p>
            : <Table columns={data.columns ?? []} rows={data.rows} totals={data.totals} bar={firstNumeric} />}
        </Card>
      )}
      {data?.notes && !data.sections && data.notes.map((n) => <p key={n} className="mt-3 text-[12.5px] text-ink-500">{n}</p>)}
      {/* The working day behind utilization is a setting (Administration › Settings › Tickets and time). */}
      {isAdmin && key === "time" && data && !data.sections && (
        <p className="mt-1 text-[12.5px] print:hidden"><Link to={scope.to("/admin/settings?tab=tickets")} className="text-brand-700 hover:underline">Change the working day</Link></p>
      )}
    </>
  );
}

/** Routes for this area, mounted both at "/" and "/c/:clientId". */
export function reportRoutes() {
  return (
    <>
      <Route path="reports" element={<ReportsHome />} />
      <Route path="reports/:key" element={<ReportView />} />
    </>
  );
}
