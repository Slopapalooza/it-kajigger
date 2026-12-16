// Payments received across invoices: manual, online, and autopay.
import { CreditCard } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, EmptyState, PageHeader, Select, Tooltip } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { fmtDateTime, plural } from "@/lib/format";
import { useScope } from "@/lib/scope";
import { clientColumn } from "@/pages/psa/common";
import { useBillingSettings, Money, PaymentMethod, paymentStatusLabel, paymentTone, sourceLabel, type Payment } from "./common";
import { useBillingSummary } from "./Invoices";

export default function Payments() {
  const scope = useScope();
  const [status, setStatus] = useState("");
  const list = useList<Payment>("/billing/payments", { ...scope.query, status: status || undefined });
  const summary = useBillingSummary(scope.query);
  const cur = useBillingSettings().data?.currency ?? "usd";
  const pending = Number(summary.data?.payments_pending) || 0;

  const columns: Column<Payment>[] = [
    {
      key: "paid_at", header: "Date",
      cell: (p) => <Tooltip content={fmtDateTime(p.paid_at)}><span className="whitespace-nowrap text-ink-800">{new Date(p.paid_at).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })}</span></Tooltip>,
    },
    ...clientColumn<Payment>(scope).map((c) => ({ ...c, className: `${c.className} max-xl:max-w-40 max-xl:truncate` })),
    {
      key: "invoice_number", header: "Invoice",
      cell: (p) => <Link to={scope.to(`/invoices/${p.invoice_id}`)} className="font-medium whitespace-nowrap text-ink-900 tabular-nums hover:text-brand-700 hover:underline">{p.invoice_number ?? `Invoice ${p.invoice_id}`}</Link>,
    },
    { key: "method", header: "Method", className: "max-w-36 xl:max-w-52", cell: (p) => <PaymentMethod payment={p} /> },
    { key: "amount", header: "Amount", className: "text-right", cell: (p) => <Money value={p.amount} currency={cur} className={p.status === "succeeded" ? "font-medium text-ink-900" : "text-ink-500"} /> },
    { key: "fee_amount", header: "Card fee", help: "The processing fee the client paid on top of the amount, when the card fee is on in Receivables settings.", className: "text-right max-xl:hidden", cell: (p) => <Money value={p.fee_amount} currency={cur} dashZero /> },
    { key: "refunded_amount", header: "Refunded", className: "text-right max-xl:hidden", cell: (p) => <Money value={p.refunded_amount} currency={cur} dashZero negative /> },
    {
      key: "status", header: "Status",
      cell: (p) => (
        <div>
          <Badge tone={paymentTone[p.status] ?? "gray"} dot>{paymentStatusLabel[p.status] ?? p.status}</Badge>
          {p.failure_message && <div className="mt-1 max-w-44 text-[12px] text-red-700 xl:max-w-60">{p.failure_message}</div>}
        </div>
      ),
    },
    {
      key: "source", header: "Source", help: "Online: paid by the client on the invoice's payment page. Autopay: charged to the client's saved method. Manual: recorded by a technician.", className: "hidden min-[1400px]:table-cell",
      cell: (p) => (
        <div className="whitespace-nowrap text-ink-600">
          {sourceLabel[p.source] ?? p.source}
          {p.source === "manual" && p.created_by_name && <div className="text-[12px] text-ink-400">{p.created_by_name}</div>}
        </div>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        icon={CreditCard}
        title="Payments"
        subtitle={<><ScopeNote />{pending > 0 && <Badge tone="yellow">{plural(pending, "payment")} processing</Badge>}</>}
      />
      <DataTable
        columns={columns}
        list={list}
        rowHref={(p) => scope.to(`/invoices/${p.invoice_id}`)}
        searchPlaceholder="Search payments…"
        toolbar={
          <Select className="w-44" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="Status filter">
            <option value="">Any status</option>
            <option value="succeeded">Succeeded</option>
            <option value="pending">Processing</option>
            <option value="failed">Failed</option>
            <option value="canceled">Canceled</option>
          </Select>
        }
        empty={
          <EmptyState icon={CreditCard} title={list.q || status ? "No payments match" : "No payments yet"}>
            {list.q || status ? "Try a different search or clear the filter." : "Payments appear here when a client pays online or you record one on an invoice. To refund or correct a payment, open its invoice."}
          </EmptyState>
        }
      />
    </>
  );
}
