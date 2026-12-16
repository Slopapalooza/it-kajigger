// Invoice list: headline numbers, status tabs, search.
import { useQuery } from "@tanstack/react-query";
import { Plus, Receipt, Repeat, X } from "lucide-react";
import { Link, useSearchParams } from "react-router";
import { Stat } from "@/components/bits";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, EmptyState, ErrorNote, PageHeader, Tabs } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, type Query } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCanEdit, useScope } from "@/lib/scope";
import { clientColumn, fmtDay } from "@/pages/psa/common";
import { InvoiceStatusBadge, isOpenInvoice, Money, useBillingSettings, type BillingSummary, type Invoice } from "./common";
import { fmtMoney } from "./money";

const TABS: { id: string; label: string; status?: string; empty: string }[] = [
  { id: "all", label: "All", empty: "No invoices yet." },
  { id: "draft", label: "Draft", status: "draft", empty: "No draft invoices." },
  { id: "open", label: "Open", status: "open", empty: "No invoices are waiting for payment." },
  { id: "overdue", label: "Overdue", status: "overdue", empty: "Nothing is overdue." },
  { id: "paid", label: "Paid", status: "paid", empty: "No paid invoices yet." },
  { id: "void", label: "Void", status: "void", empty: "No void invoices." },
];

export function useBillingSummary(query: Query) {
  return useQuery({
    queryKey: ["billing-summary", query.client_id ?? 0],
    queryFn: () => api.get<BillingSummary>("/billing/summary", query),
    refetchInterval: 60_000,
  });
}

export default function Invoices() {
  const scope = useScope();
  const canWrite = useCanEdit("billing.edit");
  const [params, setParams] = useSearchParams();
  const tab = TABS.find((t) => t.id === params.get("status")) ?? TABS[0]!;
  const recurringId = Number(params.get("recurring_id")) || undefined;
  const list = useList<Invoice>("/billing/invoices", { ...scope.query, status: tab.status, recurring_id: recurringId });
  const summary = useBillingSummary(scope.query);
  // Currency for the headline tiles: every invoice is issued in the one configured currency.
  const settings = useBillingSettings();
  const cur = settings.data?.currency ?? "usd";
  const recurring = useQuery({
    queryKey: ["recurring", recurringId],
    queryFn: () => api.get<{ id: number; name: string }>(`/billing/recurring/${recurringId}`),
    enabled: !!recurringId,
  });

  const setParam = (key: string, value: string | null) => {
    const next = new URLSearchParams(params);
    if (value === null) next.delete(key);
    else next.set(key, value);
    setParams(next, { replace: true });
  };
  const s = summary.data;
  const newHref = scope.to("/invoices/new") + (scope.clientId ? `?client_id=${scope.clientId}` : "");
  const newButton = canWrite && <Link to={newHref}><Button variant="primary" icon={Plus}>New invoice</Button></Link>;
  const statusHref = (id: string) => scope.to(`/invoices?status=${id}`);

  const columns: Column<Invoice>[] = [
    {
      key: "number", header: "Number", sort: true, className: "w-28",
      cell: (r) => <Link to={scope.to(`/invoices/${r.id}`)} className="font-medium whitespace-nowrap text-ink-900 tabular-nums hover:text-brand-700">{r.display_number}</Link>,
    },
    ...clientColumn<Invoice>(scope).map((c) => ({ ...c, sort: "client" })),
    { key: "issue_date", header: "Issued", sort: true, className: "max-xl:hidden", cell: (r) => <span className="whitespace-nowrap text-ink-700">{fmtDay(r.issue_date)}</span> },
    {
      key: "due_date", header: "Due", sort: true,
      cell: (r) => (
        <span className={r.overdue ? "font-medium whitespace-nowrap text-red-600" : r.status === "paid" || r.status === "void" ? "whitespace-nowrap text-ink-400" : "whitespace-nowrap text-ink-700"}>
          {fmtDay(r.due_date)}
        </span>
      ),
    },
    { key: "total", header: "Total", sort: true, className: "text-right max-sm:hidden", cell: (r) => <Money value={r.total} currency={r.currency} className={r.status === "void" ? "text-ink-400 line-through" : "text-ink-900"} /> },
    {
      key: "balance", header: "Balance", help: "What is still owed: the total less payments received. Refunds add back to it.", sort: true, className: "text-right",
      cell: (r) => (r.status === "void" ? <span className="text-ink-300">—</span>
        : <Money value={r.balance} currency={r.currency} className={Number(r.balance) > 0 && isOpenInvoice(r.status) ? (r.overdue ? "font-semibold text-red-600" : "font-semibold text-ink-900") : "text-ink-400"} />),
    },
    { key: "status", header: "Status", sort: true, cell: (r) => <InvoiceStatusBadge invoice={r} /> },
  ];

  const filtered = !!list.q || !!recurringId;
  return (
    <>
      <PageHeader
        icon={Receipt}
        title="Invoices"
        subtitle={<ScopeNote />}
        actions={newButton}
      />
      {summary.error ? <ErrorNote error={summary.error} className="mb-4" /> : (
        <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Stat label="Outstanding" value={s ? fmtMoney(s.outstanding, cur) : "—"} sub={s ? plural(Number(s.open_count), "open invoice") : " "} to={statusHref("open")} />
          <Stat label="Overdue" value={s ? fmtMoney(s.overdue, cur) : "—"} tone={s && Number(s.overdue) > 0 ? "red" : "gray"} sub={s ? (Number(s.overdue_count) ? plural(Number(s.overdue_count), "invoice") + " past due" : "Nothing past due") : " "} to={statusHref("overdue")} />
          <Stat
            label="Paid, last 30 days" value={s ? fmtMoney(s.paid_30d, cur) : "—"} tone="green"
            sub={s ? (Number(s.payments_pending) ? `${plural(Number(s.payments_pending), "payment")} still processing` : "Net of refunds") : " "} to={scope.to("/payments")}
          />
          <Stat label="Drafts" value={s ? Number(s.draft_count).toLocaleString() : "—"} sub={s ? "Not sent yet" : " "} to={statusHref("draft")} />
        </div>
      )}
      {s && (Number(s.unbilled_materials) > 0 || Number(s.parts_to_order) > 0 || Number(s.purchases_on_order) > 0 || Number(s.purchases_unpaid) > 0 || Number(s.unbilled_tickets) > 0) && (
        <div className="mb-4 flex flex-wrap items-center gap-2 text-[13px]">
          {([
            [Number(s.unbilled_tickets), (n: number) => `${n === 1 ? "ticket" : "tickets"} with unbilled time`, "/unbilled"],
            [Number(s.unbilled_materials), (n: number) => `${n === 1 ? "material" : "materials"} to bill`, "/unbilled"],
            [Number(s.parts_to_order), (n: number) => `${n === 1 ? "part" : "parts"} to order`, "/purchases?view=parts"],
            [Number(s.purchases_on_order), (n: number) => `${n === 1 ? "purchase" : "purchases"} on order`, "/purchases"],
            // A sum of money, not a count: what is still to be paid to vendors.
            [Number(s.purchases_unpaid), () => "of purchases unpaid", "/purchases?view=all", true],
          ] as [number, (n: number) => string, string, boolean?][]).filter(([n]) => n > 0).map(([n, text, path, money]) => (
            <Link key={text(n)} to={scope.to(path)} className="inline-flex items-center gap-1.5 rounded-full border border-ink-200 bg-white px-3 py-1 text-ink-700 shadow-sm hover:border-ink-300 hover:text-ink-900">
              <span className="font-semibold text-ink-900 tabular-nums">{money ? fmtMoney(n, cur) : n.toLocaleString()}</span>{text(n)}
            </Link>
          ))}
        </div>
      )}
      <div className="[&_[role=tablist]]:overflow-y-hidden">
        <Tabs
          value={tab.id}
          onChange={(v) => setParam("status", v === "all" ? null : v)}
          tabs={TABS.map((t) => ({ id: t.id, label: t.label, count: s ? (t.id === "draft" ? Number(s.draft_count) : t.id === "open" ? Number(s.open_count) : t.id === "overdue" ? Number(s.overdue_count) : null) : null }))}
        />
      </div>
      <DataTable
        columns={columns}
        list={list}
        rowHref={(r) => scope.to(`/invoices/${r.id}`)}
        searchPlaceholder="Search invoices…"
        toolbar={recurringId ? (
          <span className="inline-flex items-center gap-1.5 rounded-full bg-brand-50 py-1 pr-1 pl-2.5 text-[13px] font-medium text-brand-800">
            <Repeat className="size-3.5" />
            From {recurring.data?.name ?? "a recurring invoice"}
            <button type="button" aria-label="Clear recurring invoice filter" onClick={() => setParam("recurring_id", null)} className="rounded-full p-0.5 hover:bg-brand-100"><X className="size-3.5" /></button>
          </span>
        ) : undefined}
        empty={
          <EmptyState icon={Receipt} title={filtered ? "No invoices match" : tab.empty} action={!filtered && tab.id === "all" ? newButton || undefined : undefined}>
            {filtered ? "Try a different search or clear the filter." : tab.id === "all" ? "Create an invoice from scratch, from unbilled ticket time, or on a schedule with a recurring invoice." : undefined}
          </EmptyState>
        }
      />
    </>
  );
}
