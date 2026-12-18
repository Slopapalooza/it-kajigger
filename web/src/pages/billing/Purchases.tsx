// Purchases from vendors, and the list of ticket parts that still have to be ordered.
import { useQuery } from "@tanstack/react-query";
import { Paperclip, Plus, ShoppingCart, Wrench } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Checkbox, cx, EmptyState, ErrorNote, Loading, PageHeader, Tabs, useDebounced, type Tone } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCanEdit, useMode, useScope } from "@/lib/scope";
import { clientColumn, dash, fmtDay, ShortAgo } from "@/pages/psa/common";
import { Money, useBillingSettings, type Material } from "./common";
import { useBillingSummary } from "./Invoices";
import { fmtMoney, fmtQty } from "./money";

export type PurchaseStatus = "draft" | "ordered" | "received" | "canceled";

export type PurchaseRow = {
  id: number; number: number; po_number: string; vendor_id: number | null; vendor_name: string | null; vendor: string | null;
  client_id: number | null; client_name: string | null; ticket_id: number | null; ticket_number: number | null; ticket_subject: string | null;
  status: PurchaseStatus; order_date: string | null; expected_date: string | null; received_date: string | null;
  payment_method_id: number | null; payment_method_name: string | null; payment_method_kind: string | null; payment_method_last4: string | null;
  paid: boolean; paid_date: string | null; reference: string | null; tracking: string | null;
  subtotal: number; shipping: number; tax: number; total: number; notes: string | null; item_count: number; receipt_count: number;
  created_by_name: string | null; created_at: string;
};

export const purchaseTone: Record<PurchaseStatus, Tone> = { draft: "gray", ordered: "blue", received: "green", canceled: "gray" };
export const purchaseLabel: Record<PurchaseStatus, string> = { draft: "Draft", ordered: "Ordered", received: "Received", canceled: "Canceled" };

const TABS = [
  { id: "open", label: "Open", status: "open", empty: "Nothing is on order or waiting to be ordered." },
  { id: "received", label: "Received", status: "received", empty: "No received purchases yet." },
  { id: "canceled", label: "Canceled", status: "canceled", empty: "No canceled purchases." },
  { id: "all", label: "All", status: undefined, empty: "No purchases yet." },
  { id: "parts", label: "Parts to order", status: undefined, empty: "" },
];

function PartsToOrder({ canWrite }: { canWrite: boolean }) {
  const scope = useScope();
  const navigate = useNavigate();
  const cur = useBillingSettings().data?.currency ?? "usd";
  const { data, error, isLoading } = useQuery({
    queryKey: ["materials", "unordered", scope.clientId ?? 0],
    queryFn: () => api.get<List<Material>>("/billing/materials", { ...scope.query, unordered: 1, limit: 500 }),
  });
  const [off, setOff] = useState<Set<number>>(new Set());
  const items = data?.items ?? [];
  const chosen = items.filter((m) => !off.has(m.id));
  const th = "px-3 py-2 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase";
  if (error) return <ErrorNote error={error} />;
  if (isLoading) return <Loading />;
  return (
    <div className="overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card">
      <div className="flex flex-wrap items-center gap-3 border-b border-ink-100 px-4 py-2.5">
        <p className="min-w-0 flex-1 text-[13px] text-ink-600">Parts requested on tickets that are not on a purchase yet.</p>
        {canWrite && items.length > 0 && (
          <Button variant="primary" icon={ShoppingCart} disabled={chosen.length === 0} onClick={() => navigate(scope.to(`/purchases/new?materials=${chosen.map((m) => m.id).join(",")}`))}>
            Create purchase{chosen.length ? ` (${plural(chosen.length, "part")})` : ""}
          </Button>
        )}
      </div>
      {items.length === 0 ? (
        <EmptyState icon={Wrench} title="No parts to order" />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 bg-ink-50/60">
                {canWrite && <th className="w-9 py-2 pl-4"><Checkbox checked={chosen.length === items.length} ariaLabel="Order all parts" onChange={(v) => setOff(v ? new Set() : new Set(items.map((m) => m.id)))} /></th>}
                <th className={cx(th, "w-full", !canWrite && "pl-4")}>Part</th>
                <th className={th}>Ticket</th>
                {!scope.clientId && <th className={th}>Client</th>}
                <th className={cx(th, "text-right")}>Quantity</th>
                <th className={cx(th, "text-right")}>Est. cost</th>
                <th className={cx(th, "text-right")}>Bill price</th>
                <th className={cx(th, "pr-4")}>Requested</th>
              </tr>
            </thead>
            <tbody>
              {items.map((m) => (
                <tr key={m.id} className="border-b border-ink-100 last:border-0">
                  {canWrite && (
                    <td className="py-2.5 pl-4">
                      <Checkbox checked={!off.has(m.id)} ariaLabel={`Order ${m.description}`} onChange={(v) => { const next = new Set(off); if (v) next.delete(m.id); else next.add(m.id); setOff(next); }} />
                    </td>
                  )}
                  <td className={cx("max-w-0 px-3 py-2.5", !canWrite && "pl-4")}>
                    <div className="truncate text-ink-900">{m.description}</div>
                    {(m.sku || m.notes) && <div className="truncate text-[12px] text-ink-500">{[m.sku ? `SKU ${m.sku}` : null, m.notes].filter(Boolean).join(" · ")}</div>}
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap">
                    <Link to={scope.forClient(m.client_id, `/tickets/${m.ticket_id}`)} className="font-medium text-ink-600 tabular-nums hover:text-brand-700 hover:underline">#{m.ticket_number}</Link>
                  </td>
                  {!scope.clientId && <td className="px-3 py-2.5 whitespace-nowrap text-ink-700">{m.client_name}</td>}
                  <td className="px-3 py-2.5 text-right whitespace-nowrap tabular-nums">{fmtQty(m.quantity)}</td>
                  <td className="px-3 py-2.5 text-right whitespace-nowrap tabular-nums">{m.unit_cost === null ? dash : fmtMoney(m.unit_cost, cur)}</td>
                  <td className="px-3 py-2.5 text-right whitespace-nowrap tabular-nums">{Number(m.unit_price) ? fmtMoney(m.unit_price, cur) : <span className="text-ink-400">Cost + markup</span>}</td>
                  <td className="py-2.5 pr-4 pl-3 whitespace-nowrap text-ink-600"><ShortAgo ts={m.created_at} />{m.added_by_name ? <span className="text-ink-400"> · {m.added_by_name}</span> : null}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export default function Purchases() {
  const scope = useScope();
  const canWrite = useCanEdit("billing.edit");
  const [params, setParams] = useSearchParams();
  // Ticket parts are billed to clients, so single company mode has no "Parts to order".
  const { single } = useMode();
  const tabs = single ? TABS.filter((t) => t.id !== "parts") : TABS;
  const tab = tabs.find((t) => t.id === params.get("view")) ?? tabs[0]!;
  const [unpaid, setUnpaid] = useState(false);
  const cur = useBillingSettings().data?.currency ?? "usd";
  const summary = useBillingSummary(scope.query);
  const query = { ...scope.query, status: tab.status, paid: unpaid ? 0 : undefined };
  const list = useList<PurchaseRow>("/billing/purchases", query, { sort: "-number", enabled: tab.id !== "parts" });
  const dq = useDebounced(list.q);
  // Totals for the whole filtered set, not just the page shown.
  const sums = useQuery({
    queryKey: ["list", "/billing/purchases", "sums", query, dq],
    queryFn: () => api.get<{ sum_total: number; sum_unpaid: number; total: number }>("/billing/purchases", { ...query, q: dq, limit: 1 }),
    enabled: tab.id !== "parts",
  });

  const columns: Column<PurchaseRow>[] = [
    { key: "po_number", header: "PO number", sort: true, cell: (p) => <Link to={scope.to(`/purchases/${p.id}`)} className="font-medium whitespace-nowrap text-ink-900 tabular-nums hover:text-brand-700">{p.po_number}</Link> },
    {
      key: "vendor", header: single ? "Supplier" : "Vendor", sort: true, className: "w-full max-w-0 min-w-[140px]",
      cell: (p) => (
        <div className="min-w-0">
          <div className="truncate text-ink-900">{p.vendor || <span className="text-ink-400">{single ? "No supplier" : "No vendor"}</span>}</div>
          <div className="truncate text-[12px] text-ink-500">{[plural(Number(p.item_count) || 0, "line"), p.reference ? `Ref ${p.reference}` : null, p.ticket_number ? `Ticket #${p.ticket_number}` : null].filter(Boolean).join(" · ")}</div>
        </div>
      ),
    },
    ...clientColumn<PurchaseRow>(scope).map((c) => ({ ...c, sort: "client", className: `${c.className} max-xl:max-w-40 max-xl:truncate`, cell: (p: PurchaseRow) => (p.client_id ? <Link to={`/c/${p.client_id}`} className="whitespace-nowrap text-ink-700 hover:text-brand-700 hover:underline">{p.client_name}</Link> : <span className="text-ink-400">Internal</span>) })),
    { key: "status", header: "Status", sort: true, cell: (p) => <Badge tone={purchaseTone[p.status] ?? "gray"} dot={p.status !== "canceled"}>{purchaseLabel[p.status] ?? p.status}</Badge> },
    { key: "order_date", header: "Ordered", sort: true, className: "hidden min-[1400px]:table-cell", cell: (p) => (p.order_date ? <span className="whitespace-nowrap text-ink-700">{fmtDay(p.order_date)}</span> : dash) },
    { key: "total", header: "Total", sort: true, className: "text-right", cell: (p) => <Money value={p.total} currency={cur} className={p.status === "canceled" ? "text-ink-400 line-through" : "font-medium text-ink-900"} /> },
    {
      key: "paid", header: "Paid",
      cell: (p) => (p.status === "canceled" ? dash : (
        <div className="whitespace-nowrap">
          {p.paid ? <Badge tone="green">Paid</Badge> : <Badge tone="yellow">Unpaid</Badge>}
          {p.payment_method_name && <div className="mt-0.5 max-w-28 truncate text-[12px] text-ink-500 xl:max-w-44">{p.payment_method_name}{p.payment_method_last4 ? ` ··${p.payment_method_last4}` : ""}</div>}
        </div>
      )),
    },
    {
      key: "receipt_count", header: "Receipts", className: "text-right hidden min-[1400px]:table-cell",
      cell: (p) => (Number(p.receipt_count) ? <span className="inline-flex items-center gap-1 text-ink-600 tabular-nums"><Paperclip className="size-3.5 text-ink-400" />{p.receipt_count}</span> : <span className="text-ink-300">0</span>),
    },
  ];
  const newButton = canWrite && <Link to={scope.to("/purchases/new")}><Button variant="primary" icon={Plus}>New purchase</Button></Link>;
  const s = summary.data;

  return (
    <>
      <PageHeader
        icon={ShoppingCart}
        title="Purchases"
        subtitle={<ScopeNote />}
        actions={newButton}
      />
      <div className="[&_[role=tablist]]:overflow-y-hidden">
        <Tabs
          value={tab.id}
          onChange={(v) => setParams(v === "open" ? {} : { view: v }, { replace: true })}
          tabs={tabs.map((t) => ({ id: t.id, label: t.label, count: t.id === "parts" ? Number(s?.parts_to_order) || null : t.id === "open" ? Number(s?.purchases_on_order) || null : null }))}
        />
      </div>
      {tab.id === "parts" ? <PartsToOrder canWrite={canWrite} /> : (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-x-6 gap-y-1 text-[13px] text-ink-600">
            <span>{sums.data ? plural(Number(sums.data.total), "purchase") : "…"}</span>
            <span>Total <span className="font-semibold text-ink-900 tabular-nums">{sums.data ? fmtMoney(sums.data.sum_total, cur) : "…"}</span></span>
            <span>Unpaid <span className={cx("font-semibold tabular-nums", sums.data && Number(sums.data.sum_unpaid) > 0 ? "text-amber-700" : "text-ink-900")}>{sums.data ? fmtMoney(sums.data.sum_unpaid, cur) : "…"}</span></span>
          </div>
          <DataTable
            columns={columns}
            list={list}
            rowHref={(p) => scope.to(`/purchases/${p.id}`)}
            searchPlaceholder="Search purchases…"
            toolbar={<Checkbox checked={unpaid} onChange={setUnpaid} label="Unpaid only" />}
            empty={
              <EmptyState icon={ShoppingCart} title={list.q || unpaid ? "No purchases match" : tab.empty} action={!list.q && !unpaid && tab.id === "all" ? newButton || undefined : undefined}>
                {list.q || unpaid ? "Try a different search or clear the filter." : tab.id === "all" ? (single ? "Record what you order from suppliers and keep the receipts with it." : "Record what you order from vendors, link it to ticket parts, and keep the receipts with it.") : undefined}
              </EmptyState>
            }
          />
        </>
      )}
    </>
  );
}
