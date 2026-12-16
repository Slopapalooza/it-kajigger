// Types and small display pieces shared by the billing pages.
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Badge, cx, Input, type Tone } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { titleCase } from "@/lib/format";
import { fmtMoney } from "./money";

export type InvoiceStatus = "draft" | "sent" | "viewed" | "partial" | "paid" | "void";

export type Invoice = {
  id: number; number: number; prefix: string; display_number: string; client_id: number; client_name: string;
  status: InvoiceStatus; issue_date: string; due_date: string; currency: string;
  subtotal: number; tax_total: number; total: number; amount_paid: number; balance: number; overdue: boolean;
  recurring_id: number | null; sent_at: string | null; viewed_at: string | null; paid_at: string | null; voided_at: string | null; created_at: string;
};

export type InvoiceItem = {
  id: number; position: number; kind: "item" | "time" | "material"; product_id: number | null; ticket_id: number | null; ticket_number: number | null; material_id?: number | null;
  time_entry_ids?: number[] | null; work_type_id?: number | null;
  description: string; quantity: number; unit_price: number; unit: string | null;
  tax_rate_id: number | null; tax_percent: number; amount: number; tax_amount: number;
};

export type MethodDetail = { type?: string; brand?: string | null; last4?: string | null; funding?: string | null; bank_name?: string | null };

export type Payment = {
  id: number; invoice_id: number; invoice_number: string | null; client_id: number; client_name: string | null;
  amount: number; fee_amount: number; refunded_amount: number;
  method: "card" | "ach" | "check" | "cash" | "bank_transfer" | "other"; status: "pending" | "succeeded" | "failed" | "canceled";
  source: "manual" | "online" | "autopay"; reference: string | null; note: string | null; paid_at: string;
  method_detail: MethodDetail | null; failure_message: string | null; online: boolean; created_by_name: string | null;
};

export type InvoiceDetail = Invoice & {
  notes: string | null; internal_note: string | null; public_url: string; editable: boolean;
  billing_email: string | null; client_email: string | null; tax_exempt: boolean; card_fee_exempt: boolean;
  has_autopay: boolean; autopay_method: MethodDetail | null; created_by_name: string | null; recurring_name: string | null;
  items: InvoiceItem[]; payments: Payment[];
};

export type BillingSettings = {
  currency: string; invoice_prefix: string; net_days: number; invoice_footer: string; payment_terms: string;
  card_enabled: boolean; ach_enabled: boolean; card_fee_enabled: boolean; card_fee_percent: number; card_fee_fixed: number; card_fee_credit_only: boolean;
  stripe_publishable_key: string;
  default_hourly_rate: number; time_increment_minutes: number; labor_tax_rate_id: number | null; materials_bill_on: "received" | "ordered";
  material_markup_percent: number; purchase_prefix: string; quote_prefix?: string; quote_valid_days?: number;
  stripe_configured: boolean; stripe_mode: "test" | "live" | ""; has_webhook_secret: boolean; webhook_url: string; mail_configured: boolean; public_url_is_loopback: boolean;
};

export type BillingSummary = {
  outstanding: number; overdue: number; open_count: number; overdue_count: number; draft_count: number; paid_30d: number; payments_pending: number; unbilled_tickets: number;
  unbilled_materials?: number; parts_to_order?: number; purchases_on_order?: number; purchases_unpaid?: number;
};

export type TaxRate = { id: number; name: string; percent: number; archived_at: string | null };

export type Product = {
  id: number; name: string; description: string | null; category: string | null; unit: string | null; unit_price: number;
  taxable: boolean; tax_rate_id: number | null; tax_rate_name: string | null; tax_percent: number | null; archived_at: string | null;
  kind: "service" | "part"; sku: string | null; cost: number | null; is_stocked: boolean; stock_qty: number;
};

export type MaterialStatus = "requested" | "ordered" | "received" | "used";

/** A part or other item used on a ticket (see "Ticket materials" in docs/api/billing.md). */
export type Material = {
  id: number; ticket_id: number; ticket_number: number | null; ticket_subject: string | null; ticket_status: string | null; client_id: number; client_name: string | null;
  product_id: number | null; product_name: string | null; sku: string | null; is_stocked: boolean | null; stock_qty: number | null;
  description: string; quantity: number; unit_cost: number | null; unit_price: number | null; amount: number; cost_amount: number | null;
  tax_rate_id: number | null; tax_percent: number | null; billable: boolean; from_stock: boolean; status: MaterialStatus;
  purchase_item_id: number | null; purchase_id: number | null; po_number: string | null; purchase_status: string | null;
  invoice_id: number | null; invoice_number: string | null; notes: string | null; added_by_name: string | null; created_at: string;
  /** Only on the unbilled list: its status makes it ready to bill. */
  ready?: boolean;
};

export const materialTone: Record<string, Tone> = { requested: "yellow", ordered: "blue", received: "green", used: "gray" };
export const materialLabel: Record<string, string> = { requested: "To order", ordered: "On order", received: "Received", used: "Used" };

export type ClientProfile = {
  client_id: number; client_name: string; billing_email: string | null; tax_exempt: boolean; card_fee_exempt: boolean;
  net_days: number | null; effective_net_days: number; default_net_days: number;
  payment_terms: string | null; effective_payment_terms: string; default_payment_terms: string;
  hourly_rate: number | null; effective_hourly_rate: number; default_hourly_rate: number;
  autopay_method: MethodDetail | null; has_autopay: boolean;
  auto_bill: "off" | "daily" | "weekly" | "monthly" | "quarterly"; auto_bill_time: boolean; auto_bill_materials: boolean; auto_bill_resolved_only: boolean;
  auto_bill_send: boolean; auto_bill_autopay: boolean; auto_bill_next: string | null; auto_bill_last: string | null;
  unbilled_minutes: number; unbilled_materials: number; unbilled_materials_amount: number; outstanding: number;
};

export const autoBillLabel: Record<string, string> = { off: "Off", daily: "Daily", weekly: "Weekly", monthly: "Monthly", quarterly: "Quarterly" };

export function useClientProfile(clientId: number | null | undefined) {
  return useQuery({
    queryKey: ["billing-profile", clientId],
    queryFn: () => api.get<ClientProfile>(`/billing/clients/${clientId}`),
    enabled: !!clientId,
  });
}

/** Billing fields the server adds to a client record. */
export type ClientBilling = {
  id: number; name: string; billing_email: string | null; net_days: number | null; tax_exempt: boolean; card_fee_exempt: boolean;
  autopay_method: MethodDetail | null; hourly_rate: number | null;
};

export function useBillingSettings() {
  return useQuery({ queryKey: ["billing-settings"], queryFn: () => api.get<BillingSettings>("/billing/settings"), staleTime: 30_000 });
}

/** Active tax rates. Shares the "lookup" cache prefix so saving a rate refreshes it. */
export function useTaxRates() {
  return useQuery({
    queryKey: ["lookup", "/billing/tax-rates", "all"],
    queryFn: () => api.get<List<TaxRate>>("/billing/tax-rates/", { limit: 500, sort: "name" }),
    staleTime: 30_000,
  });
}

export function useClientBilling(clientId: number | null | undefined) {
  return useQuery({
    queryKey: ["client", clientId, "billing"],
    queryFn: () => api.get<ClientBilling>(`/clients/${clientId}`),
    enabled: !!clientId,
    staleTime: 15_000,
  });
}

export const invoiceTone: Record<InvoiceStatus, Tone> = { draft: "gray", sent: "blue", viewed: "purple", partial: "yellow", paid: "green", void: "gray" };
export const invoiceLabel: Record<InvoiceStatus, string> = { draft: "Draft", sent: "Sent", viewed: "Viewed", partial: "Partially paid", paid: "Paid", void: "Void" };
export const isOpenInvoice = (s: InvoiceStatus) => s === "sent" || s === "viewed" || s === "partial";

export function InvoiceStatusBadge({ invoice }: { invoice: Pick<Invoice, "status" | "overdue"> }) {
  return (
    <span className="inline-flex flex-wrap items-center gap-x-1.5 gap-y-1">
      <Badge tone={invoiceTone[invoice.status] ?? "gray"} dot={invoice.status !== "void"}>{invoiceLabel[invoice.status] ?? titleCase(invoice.status)}</Badge>
      {invoice.overdue && <Badge tone="red">Overdue</Badge>}
    </span>
  );
}

export const paymentTone: Record<string, Tone> = { pending: "yellow", succeeded: "green", failed: "red", canceled: "gray" };
export const paymentStatusLabel: Record<string, string> = { pending: "Processing", succeeded: "Succeeded", failed: "Failed", canceled: "Canceled" };
export const methodLabel: Record<string, string> = { card: "Card", ach: "Bank (ACH)", check: "Check", cash: "Cash", bank_transfer: "Bank transfer", other: "Other" };
export const sourceLabel: Record<string, string> = { manual: "Manual", online: "Online", autopay: "Autopay" };
export const frequencyLabel: Record<string, string> = { weekly: "Weekly", monthly: "Monthly", quarterly: "Quarterly", semiannual: "Every 6 months", annual: "Yearly" };

/** "Visa ending 4242", "Chase account ending 6789". */
export function describeMethod(d: MethodDetail | null | undefined, fallback = "Saved payment method"): string {
  if (!d) return fallback;
  if (d.bank_name || d.type === "ach") return `${d.bank_name || "Bank"} account${d.last4 ? ` ending ${d.last4}` : ""}`;
  if (d.brand || d.last4) {
    const funding = d.funding && d.funding !== "unknown" ? ` ${d.funding}` : "";
    return `${titleCase(d.brand || "card")}${funding}${d.last4 ? ` ending ${d.last4}` : ""}`;
  }
  return fallback;
}

/** Payment method with the card or bank details under it. */
export function PaymentMethod({ payment }: { payment: Pick<Payment, "method" | "method_detail" | "reference"> }) {
  const detail = payment.method_detail ? describeMethod(payment.method_detail, "") : "";
  const sub = [detail, payment.reference].filter(Boolean).join(" · ");
  return (
    <div className="min-w-0">
      <div className="whitespace-nowrap text-ink-900">{methodLabel[payment.method] ?? titleCase(payment.method)}</div>
      {sub && <div className="truncate text-[12px] text-ink-500">{sub}</div>}
    </div>
  );
}

/** Right-aligned amount in tabular figures. Zero can be shown as a dash. */
export function Money({ value, currency, className, dashZero, negative }: { value: number | string | null | undefined; currency?: string; className?: string; dashZero?: boolean; negative?: boolean }) {
  const n = Number(value) || 0;
  if (dashZero && n === 0) return <span className="text-ink-300">—</span>;
  return <span className={cx("whitespace-nowrap tabular-nums", negative && "text-red-700", className)}>{fmtMoney(value, currency)}</span>;
}

/**
 * Text input for a decimal amount. Keeps what the user typed (so "1." or "-" can be entered) and reports the text;
 * parse it with money.parseScaled. Right-aligned, tabular figures.
 */
export function DecimalInput({ value, onChange, invalid, disabled, placeholder, ariaLabel, className, prefix, suffix, id, autoFocus, onBlur }: {
  value: string; onChange: (v: string) => void; invalid?: boolean; disabled?: boolean; placeholder?: string; ariaLabel?: string; className?: string;
  prefix?: ReactNode; suffix?: ReactNode; id?: string; autoFocus?: boolean; onBlur?: () => void;
}) {
  return (
    <span className={cx("relative inline-block", className ?? "w-full")}>
      {prefix && <span className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-[13px] text-ink-400">{prefix}</span>}
      <Input
        id={id}
        inputMode="decimal"
        autoComplete="off"
        autoFocus={autoFocus}
        aria-label={ariaLabel}
        aria-invalid={invalid || undefined}
        disabled={disabled}
        placeholder={placeholder}
        value={value}
        onBlur={onBlur}
        onChange={(e) => {
          const v = e.target.value;
          if (/^-?[\d,]*\.?\d*$/.test(v)) onChange(v);
        }}
        className={cx("text-right tabular-nums", prefix && "pl-6!", suffix && "pr-9!", invalid && "border-red-400! focus:border-red-500! focus:ring-red-500/20!")}
      />
      {suffix && <span className="pointer-events-none absolute top-1/2 right-2.5 -translate-y-1/2 text-[13px] text-ink-400">{suffix}</span>}
    </span>
  );
}

/** Today's date as YYYY-MM-DD in the local time zone. */
export function todayInput(): string {
  const d = new Date();
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** Adds days to a YYYY-MM-DD date. */
export function addDays(date: string, days: number): string {
  const [y, m, d] = date.split("-").map(Number);
  const dt = new Date(Date.UTC(y!, (m ?? 1) - 1, (d ?? 1) + days));
  return dt.toISOString().slice(0, 10);
}

/** Currency symbol for input prefixes ("$"). */
export function currencySymbol(currency: string): string {
  try {
    const parts = new Intl.NumberFormat(undefined, { style: "currency", currency: (currency || "usd").toUpperCase() }).formatToParts(0);
    return parts.find((p) => p.type === "currency")?.value ?? "";
  } catch {
    return "";
  }
}

/** Small note box used for explanations inside cards and dialogs. */
export function Note({ tone = "gray", children, className }: { tone?: "gray" | "yellow" | "red" | "blue" | "green"; children: ReactNode; className?: string }) {
  const styles = {
    gray: "border-ink-200 bg-ink-50 text-ink-700", yellow: "border-amber-200 bg-amber-50 text-amber-900", red: "border-red-200 bg-red-50 text-red-800",
    blue: "border-sky-200 bg-sky-50 text-sky-900", green: "border-emerald-200 bg-emerald-50 text-emerald-900",
  }[tone];
  return <div className={cx("rounded-md border px-3 py-2 text-[13px] leading-relaxed", styles, className)}>{children}</div>;
}
