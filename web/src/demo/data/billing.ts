// Billing: settings, catalog, invoices and payments, unbilled work, agreements, recurring invoices, quotes, ticket
// materials, and purchases.
//
// Money is kept in cents and returned as decimal numbers, the way the server's numeric columns arrive. Invoice totals
// are always computed from the lines (round(quantity x price, 2), then tax per line), so every page agrees.
// Invoices INV-1001..1012 have ids 1..12. Time lines bill psa.ts time entries: billing a line sets the entries'
// `invoice_id`, and voiding or removing the line clears it again, so the unbilled list stays consistent.
// Anything that would email, charge a card, or talk to Stripe or accounting answers `unavailable(...)`.

import { clients, devices, me, userName } from "./base";
import { contactOf, contacts, HVD_AGREEMENT, isUnbilled, projects, quoteNumbers, resource, ticketById, timeEntries, vendors, without, workTypes, type TimeEntry } from "./psa";
import { DemoError, day, find, get, iso, list, newId, notSaved, on, unavailable, type Ctx } from "../server";

// A real (self-signed, demo-only) certificate, so "Download certificate" gives a file that opens.
export const DEMO_CERT = "-----BEGIN CERTIFICATE-----\nMIIDDDCCAfSgAwIBAgIIGPJcAYvQ63wwDQYJKoZIhvcNAQELBQAwNTEzMDEGA1UE\nAxMqSVQtS2FqaWdnZXIga2FqaWdnZXIuYnJpZ2h0bGluZS1pdC5leGFtcGxlMB4X\nDTI2MDkxNDE1MDAwMFoXDTI4MDkxMzE1MDAwMFowNTEzMDEGA1UEAxMqSVQtS2Fq\naWdnZXIga2FqaWdnZXIuYnJpZ2h0bGluZS1pdC5leGFtcGxlMIIBIjANBgkqhkiG\n9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxcfkjeKlcgpN3pclWWc1KITxpR3smL0/Oj+n\nMw2/DF0v6Qn0kZcB/BrM5FpAc9dAXSXNQ1VMT4QOx8tC8OyLOkiVUMs2+qqsF5J4\njRgjpKSQVYeo/fc/7CUhxRsYWFFKi/Uk/NeVj6Q5pI/ujHZP0oqEuw82NQsyoqqS\n2ioC62OpkQGo08I32tPXDE09+oT2EDuokTgb9dZxX/qDXnFR2mZy6BFJp4XKL96w\n+8QK+8c6B3MXi15PDiVFqn87p4lfjbVrgU5AdkAcave/ouMRlp6QZK98wMAYzfky\n074B7QqAj+RFvt0s4b9Lauw4U4sW/D5zw8zD8lgaPekRfBlDxQIDAQABoyAwHjAO\nBgNVHQ8BAf8EBAMCB4AwDAYDVR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOCAQEA\nO+QEEnaMKolYkjODeYXqgXonImXfcGDLqUbkRAdBUhmKQexQbUbEIAmWyV2cePO5\nGBpn+HKeFvnSIvQ1CwBQHJ22oe2ftlvM8TS+EpgiIM/vn7d3SI0thyyeAUt2Q2ON\nBpMT82muBXrHOQ6gMisAbQgvGHPQLhUfeKrwogrSAJUA2zK7JZH8o2qchR0CYi+l\n4VkG3OhknxHBXtHgNRHTZKUy8Vp0rhJSgJbPeK3NpmPDArLMNJhitQ/6ETqn2NcI\nVcGQrMpj6ecZLmL3vE5UNlgwAbIaxN6peVvO3s9jqFZaSweUqXvxEXU6SYysBQXg\ninuIW6CEsU/UlLYoN4Jyyw==\n-----END CERTIFICATE-----\n";

type Row = Record<string, any>;

// ---------------------------------------------------------------- money and dates

function roundDiv(n: number, d: number) {
  const a = Math.abs(n);
  const q = Math.floor(a / d);
  const out = (a - q * d) * 2 >= d ? q + 1 : q;
  return n < 0 ? -out : out;
}
const toCents = (v: unknown) => Math.round((Number(v) || 0) * 100);
const money = (c: number) => c / 100;
/** round(quantity x price, 2) in cents. */
const lineCents = (qty: number, price: number) => roundDiv(Math.round(qty * 1000) * Math.round(price * 100), 1000);
/** round(amount x percent / 100, 2) in cents. */
const taxCents = (amount: number, percent: number) => roundDiv(amount * Math.round(percent * 1000), 100000);

const nowIso = () => new Date().toISOString();
const today = () => day(0);
/** YYYY-MM-DD as the server returns a date column. */
const D = (v: string | null | undefined) => (v ? `${v.slice(0, 10)}T00:00:00Z` : null);
const ymd = (v: unknown) => (typeof v === "string" && v.trim() ? v.slice(0, 10) : null);
function addDays(date: string, n: number) {
  const d = new Date(`${date}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + n);
  return d.toISOString().slice(0, 10);
}
function addMonths(date: string, n: number) {
  const d = new Date(`${date}T00:00:00Z`);
  d.setUTCMonth(d.getUTCMonth() + n);
  return d.toISOString().slice(0, 10);
}
/** The first day of the month `offset` months from now. */
function firstOfMonth(offset: number) {
  const n = new Date();
  return new Date(Date.UTC(n.getUTCFullYear(), n.getUTCMonth() + offset, 1)).toISOString().slice(0, 10);
}
const monthLabel = (date: string) => new Date(`${date}T00:00:00Z`).toLocaleString("en-US", { month: "long", year: "numeric", timeZone: "UTC" });
/** A time on a date (`daysAfter` days after it), for payment and send timestamps. */
const at = (date: string, daysAfter = 0, hour = 15) => new Date(`${addDays(date, daysAfter)}T${String(hour).padStart(2, "0")}:12:00Z`).toISOString();

const clientRow = (id: number) => clients.find((c) => c.id === id) as Row | undefined;
const clientName = (id: number | null | undefined) => (id ? clientRow(id)?.name ?? null : null);

// ---------------------------------------------------------------- settings, tax rates, client billing fields

const settings: Row = {
  currency: "usd", invoice_prefix: "INV-", net_days: 30, invoice_footer: "Brightline IT · 1550 Wynkoop St, Denver, CO 80202 · (303) 555-0100 · billing@brightline-it.example",
  payment_terms: "Payment is due within 30 days. Pay online by card or bank transfer from the invoice link, or by check to Brightline IT.",
  card_enabled: true, ach_enabled: true, card_fee_enabled: true, card_fee_percent: 3, card_fee_fixed: 0.3, card_fee_credit_only: true, stripe_publishable_key: "",
  default_hourly_rate: 140, time_increment_minutes: 15, labor_tax_rate_id: null, materials_bill_on: "received", material_markup_percent: 25,
  purchase_prefix: "PO-", quote_prefix: "Q-", quote_valid_days: 30,
  stripe_configured: true, stripe_mode: "test", has_webhook_secret: true, webhook_url: "https://help.brightline-it.example/api/v1/stripe/webhook",
  mail_configured: true, public_url_is_loopback: false,
};

const taxRates: Row[] = [
  { id: 1, name: "Denver sales tax", percent: 8.81 },
  { id: 2, name: "Tacoma sales tax", percent: 10.3 },
  { id: 3, name: "Savannah sales tax", percent: 7 },
].map((r) => ({ ...r, archived_at: null, created_at: iso(-400 * 86400), updated_at: iso(-90 * 86400) }));
const taxPercent = (id: number | null | undefined) => taxRates.find((r) => r.id === id)?.percent ?? 0;
/** Each client's local sales tax, for parts. Labor and managed services are not taxed. */
const clientTax: Record<number, number> = { 1: 1, 2: 2, 3: 3 };

const ACH = { type: "ach", brand: null, last4: "6789", funding: null, bank_name: "First Example Bank" };
const VISA = { type: "card", brand: "visa", last4: "4242", funding: "credit", bank_name: null };

// The billing fields live on the shared client rows, so `/clients/:id` and the billing pages agree.
const billingFields: Record<number, Row> = {
  1: { billing_email: "ap@summitridge-cpa.example", net_days: null, autopay_method: null, auto_bill: "monthly", auto_bill_send: false, auto_bill_next: firstOfMonth(1), auto_bill_last: firstOfMonth(0) },
  2: { billing_email: "billing@harborviewdental.example", net_days: null, autopay_method: ACH, auto_bill: "off", auto_bill_send: false, auto_bill_next: null, auto_bill_last: null },
  3: { billing_email: "accounts.payable@bluewater-logistics.example", net_days: 15, autopay_method: VISA, auto_bill: "off", auto_bill_send: false, auto_bill_next: null, auto_bill_last: null },
};
for (const c of clients) {
  Object.assign(c, {
    payment_terms: null, tax_exempt: false, card_fee_exempt: false, auto_bill_time: true, auto_bill_materials: true, auto_bill_resolved_only: true, auto_bill_autopay: false,
    ...billingFields[c.id],
  });
  (c as Row).has_autopay = !!(c as Row).autopay_method;
}

const rateOf = (clientId: number) => Number(clientRow(clientId)?.hourly_rate ?? settings.default_hourly_rate) || settings.default_hourly_rate;
const netDays = (clientId: number) => clientRow(clientId)?.net_days ?? settings.net_days;
const taxExempt = (clientId: number) => !!clientRow(clientId)?.tax_exempt;

// ---------------------------------------------------------------- catalog

const products: Row[] = [
  { id: 1, name: "Managed workstation", kind: "service", category: "Managed services", unit: "device", unit_price: 65, cost: null, sku: "MS-WS", description: "Monitoring, patching, antivirus, and remote support for one workstation." },
  { id: 2, name: "Managed server", kind: "service", category: "Managed services", unit: "device", unit_price: 175, cost: null, sku: "MS-SRV", description: "Monitoring, patching, and backup checks for one server." },
  { id: 3, name: "Cloud backup (per server)", kind: "service", category: "Backup", unit: "month", unit_price: 95, cost: 38, sku: "BK-SRV", description: null },
  { id: 4, name: "Email security (per user)", kind: "service", category: "Security", unit: "user", unit_price: 4.5, cost: 1.8, sku: "SEC-EM", description: null },
  { id: 5, name: "14-inch business laptop", kind: "part", category: "Hardware", unit: "each", unit_price: 1249, cost: 1040, sku: "LT-14-BIZ", description: "Core Ultra 5, 16 GB, 512 GB SSD, 3-year warranty." },
  { id: 6, name: "USB-C dock", kind: "part", category: "Hardware", unit: "each", unit_price: 189, cost: 142, sku: "DOCK-USBC", description: null, is_stocked: true, stock_qty: 3 },
  { id: 7, name: "Cat6 patch cable, 10 ft", kind: "part", category: "Cabling", unit: "each", unit_price: 9.5, cost: 2.8, sku: "CAB-C6-10", description: null, is_stocked: true, stock_qty: 21 },
  { id: 8, name: "Business desktop, small form factor", kind: "part", category: "Hardware", unit: "each", unit_price: 949, cost: 790, sku: "DT-SFF", description: "Core i5, 16 GB, 512 GB SSD, 3-year warranty." },
  { id: 9, name: "16 GB DDR5 memory module", kind: "part", category: "Hardware", unit: "each", unit_price: 89, cost: 52, sku: "MEM-16-D5", description: null, is_stocked: true, stock_qty: 0 },
  { id: 10, name: "Onsite visit fee", kind: "service", category: "Labor", unit: "visit", unit_price: 95, cost: null, sku: "SVC-VISIT", description: null },
  { id: 11, name: "Hardware setup and imaging", kind: "service", category: "Labor", unit: "each", unit_price: 150, cost: null, sku: "SVC-SETUP", description: "Imaging, enrollment, profile migration, and delivery for one computer." },
  { id: 12, name: "Ceiling-mount wireless access point", kind: "part", category: "Networking", unit: "each", unit_price: 289, cost: 205, sku: "AP-CEIL", description: null },
  { id: 13, name: "Firewall remote access license (25 users)", kind: "service", category: "Security", unit: "year", unit_price: 240, cost: 180, sku: "FW-VPN-25", description: null },
].map((p) => ({ is_stocked: false, stock_qty: 0, ...p, taxable: p.kind === "part", tax_rate_id: null, archived_at: null, created_at: iso(-300 * 86400), updated_at: iso(-30 * 86400) }));
const productOf = (id: number | null | undefined) => products.find((p) => p.id === id) ?? null;

const purchaseMethods: Row[] = [
  { id: 1, name: "Company Visa", kind: "card", last4: "1881", notes: null },
  { id: 2, name: "Operating account (ACH)", kind: "ach", last4: "3020", notes: null },
  { id: 3, name: "Larkspur net 30", kind: "terms", last4: null, notes: "Invoice from Larkspur Distribution, due 30 days after shipping." },
].map((m) => ({ ...m, archived_at: null, created_at: iso(-300 * 86400), updated_at: iso(-300 * 86400) }));

// ---------------------------------------------------------------- materials (parts used on tickets)

const materials: Row[] = [
  { id: 1, ticket_id: 2, product_id: 5, description: "14-inch business laptop", quantity: 1, unit_cost: 1040, unit_price: 1249, tax_rate_id: 3, billable: true, from_stock: false, status: "received", purchase_item_id: 1, notes: "For Ana Diaz", added_by: 4, age: 27 },
  { id: 2, ticket_id: 2, product_id: 6, description: "USB-C dock", quantity: 1, unit_cost: 142, unit_price: 189, tax_rate_id: 3, billable: true, from_stock: false, status: "received", purchase_item_id: 2, notes: null, added_by: 4, age: 27 },
  { id: 3, ticket_id: 11, product_id: 7, description: "Cat6 patch cable, 10 ft", quantity: 1, unit_cost: 2.8, unit_price: 9.5, tax_rate_id: 3, billable: true, from_stock: true, status: "used", purchase_item_id: null, notes: "Replaced the crushed cable at the dock.", added_by: 4, age: 0.1 },
  { id: 4, ticket_id: 4, product_id: 8, description: "Business desktop, small form factor", quantity: 3, unit_cost: 790, unit_price: 949, tax_rate_id: 1, billable: false, from_stock: false, status: "ordered", purchase_item_id: 5, notes: "Billed through quote Q-1001.", added_by: 4, age: 3 },
  { id: 5, ticket_id: 15, product_id: 9, description: "16 GB DDR5 memory module", quantity: 2, unit_cost: 52, unit_price: 89, tax_rate_id: 2, billable: true, from_stock: false, status: "requested", purchase_item_id: null, notes: "Memory upgrade for HVD-APP01 (needs a maintenance window).", added_by: 1, age: 0.05 },
].map(({ age, ...m }) => ({ ...m, invoice_id: null as number | null, created_at: iso(-age * 86400), updated_at: iso(-age * 86400) }));

// ---------------------------------------------------------------- purchases

const purchases: Row[] = [
  {
    id: 1, number: 1001, vendor_id: 1, vendor_name: null, client_id: 3, ticket_id: 2, status: "received", order_date: day(-26), expected_date: day(-24), received_date: day(-24),
    payment_method_id: 1, paid: true, paid_date: day(-24), reference: "LD-558213", tracking: null, shipping: 18, tax: 82.74, notes: null,
    items: [{ id: 1, product_id: 5, description: "14-inch business laptop", quantity: 1, unit_cost: 1040, ticket_material_id: 1 }, { id: 2, product_id: 6, description: "USB-C dock", quantity: 1, unit_cost: 142, ticket_material_id: 2 }],
  },
  {
    id: 2, number: 1002, vendor_id: 1, vendor_name: null, client_id: null, ticket_id: null, status: "received", order_date: day(-41), expected_date: day(-38), received_date: day(-38),
    payment_method_id: 2, paid: true, paid_date: day(-37), reference: "LD-551907", tracking: null, shipping: 0, tax: 23.8, notes: "Shelf stock.",
    items: [{ id: 3, product_id: 7, description: "Cat6 patch cable, 10 ft", quantity: 20, unit_cost: 2.8, ticket_material_id: null }, { id: 4, product_id: 6, description: "USB-C dock", quantity: 2, unit_cost: 142, ticket_material_id: null }],
  },
  {
    id: 3, number: 1003, vendor_id: 1, vendor_name: null, client_id: 1, ticket_id: 4, status: "ordered", order_date: day(-2), expected_date: day(3), received_date: null,
    payment_method_id: 3, paid: false, paid_date: null, reference: "LD-561044", tracking: "1Z-DEMO-4471", shipping: 35, tax: 208.8, notes: "Desktops for the Windows 11 refresh (Q-1001).",
    items: [{ id: 5, product_id: 8, description: "Business desktop, small form factor", quantity: 3, unit_cost: 790, ticket_material_id: 4 }],
  },
  {
    id: 4, number: 1004, vendor_id: null, vendor_name: "Office supply store", client_id: null, ticket_id: null, status: "draft", order_date: null, expected_date: null, received_date: null,
    payment_method_id: 1, paid: false, paid_date: null, reference: null, tracking: null, shipping: 0, tax: 0, notes: "Toner for the office printer.",
    items: [{ id: 6, product_id: null, description: "Toner cartridge, high yield", quantity: 2, unit_cost: 84, ticket_material_id: null }],
  },
].map((p, i) => ({ ...p, created_by: 1, created_at: iso(-(41 - i * 12) * 86400), updated_at: iso(-(20 - i * 5) * 86400) }));

const purchaseOfItem = (itemId: number | null | undefined) => purchases.find((p) => p.items.some((it: Row) => it.id === itemId)) ?? null;

function materialStatus(m: Row) {
  const p = purchaseOfItem(m.purchase_item_id);
  if (!p) return m.status;
  return p.status === "ordered" ? "ordered" : p.status === "received" ? (m.status === "used" ? "used" : "received") : "requested";
}
const materialReady = (m: Row) => {
  const s = materialStatus(m);
  return s === "received" || s === "used" || (settings.materials_bill_on === "ordered" && s === "ordered");
};

function materialView(m: Row) {
  const t = ticketById(m.ticket_id);
  const p = productOf(m.product_id);
  const purchase = purchaseOfItem(m.purchase_item_id);
  const inv = invoices.find((x) => x.id === m.invoice_id);
  const pct = m.tax_rate_id ? taxPercent(m.tax_rate_id) : null;
  return {
    id: m.id, ticket_id: m.ticket_id, ticket_number: t?.number ?? null, ticket_subject: t?.subject ?? null, ticket_status: t?.status ?? null,
    client_id: t?.client_id ?? null, client_name: clientName(t?.client_id), product_id: m.product_id, product_name: p?.name ?? null, sku: p?.sku ?? null,
    is_stocked: p ? !!p.is_stocked : null, stock_qty: p ? p.stock_qty : null, description: m.description, quantity: m.quantity, unit_cost: m.unit_cost, unit_price: m.unit_price,
    amount: money(lineCents(m.quantity, m.unit_price ?? 0)), cost_amount: m.unit_cost == null ? null : money(lineCents(m.quantity, m.unit_cost)),
    tax_rate_id: m.tax_rate_id, tax_percent: pct, billable: m.billable, from_stock: m.from_stock, status: materialStatus(m),
    purchase_item_id: m.purchase_item_id, purchase_id: purchase?.id ?? null, po_number: purchase ? `${settings.purchase_prefix}${purchase.number}` : null, purchase_status: purchase?.status ?? null,
    invoice_id: m.invoice_id, invoice_number: inv ? displayNumber(inv) : null, notes: m.notes, added_by_name: userName(m.added_by), created_at: m.created_at, updated_at: m.updated_at,
  };
}

function purchaseTotals(p: Row) {
  const subtotal = p.items.reduce((n: number, it: Row) => n + lineCents(it.quantity, it.unit_cost), 0);
  return { subtotal, total: subtotal + toCents(p.shipping) + toCents(p.tax) };
}

function purchaseRow(p: Row): Row {
  const { items, ...rest } = p;
  const method = purchaseMethods.find((m) => m.id === p.payment_method_id);
  const t = ticketById(p.ticket_id);
  const tot = purchaseTotals(p);
  return {
    ...rest, po_number: `${settings.purchase_prefix}${p.number}`, vendor: vendors.find((v) => v.id === p.vendor_id)?.name ?? p.vendor_name ?? null,
    vendor_name: vendors.find((v) => v.id === p.vendor_id)?.name ?? p.vendor_name ?? null,
    client_name: clientName(p.client_id), ticket_number: t?.number ?? null, ticket_subject: t?.subject ?? null,
    order_date: D(p.order_date), expected_date: D(p.expected_date), received_date: D(p.received_date), paid_date: D(p.paid_date),
    payment_method_name: method?.name ?? null, payment_method_kind: method?.kind ?? null, payment_method_last4: method?.last4 ?? null,
    subtotal: money(tot.subtotal), total: money(tot.total), item_count: items.length, receipt_count: 0, created_by_name: userName(p.created_by),
  };
}

function purchaseDetail(p: Row) {
  return {
    ...purchaseRow(p),
    items: p.items.map((it: Row, i: number) => {
      const prod = productOf(it.product_id);
      const m = materials.find((x) => x.id === it.ticket_material_id);
      const t = ticketById(m?.ticket_id);
      const inv = invoices.find((x) => x.id === m?.invoice_id);
      return {
        ...it, position: i + 1, product_name: prod?.name ?? null, sku: prod?.sku ?? null, is_stocked: prod ? !!prod.is_stocked : null, amount: money(lineCents(it.quantity, it.unit_cost)),
        ticket_id: t?.id ?? null, ticket_number: t?.number ?? null, client_name: clientName(t?.client_id), material_status: m ? materialStatus(m) : null,
        material_unit_price: m?.unit_price ?? null, material_billable: m ? m.billable : null, invoice_id: inv?.id ?? null, invoice_number: inv ? displayNumber(inv) : null,
      };
    }),
    receipts: [],
  };
}

// ---------------------------------------------------------------- invoices and payments

type Item = {
  id: number; kind: "item" | "time" | "material"; product_id: number | null; ticket_id: number | null; material_id: number | null;
  time_entry_ids: number[] | null; work_type_id: number | null; description: string; quantity: number; unit_price: number; tax_rate_id: number | null;
};
type Invoice = {
  id: number; number: number; client_id: number; status: string; issue_date: string; due_date: string; notes: string | null; internal_note: string | null;
  recurring_id: number | null; agreement_id: number | null; quote_id: number | null; sent_at: string | null; viewed_at: string | null; paid_at: string | null;
  voided_at: string | null; created_by: number | null; created_at: string; updated_at: string; key: string; items: Item[];
};

export const invoices: Invoice[] = [];
const payments: Row[] = [];
let nextInvoiceNumber = 1001;
let nextItem = 1;

const displayNumber = (inv: { number: number }) => `${settings.invoice_prefix}${inv.number}`;

function itemCents(inv: Invoice, it: Item) {
  const amount = lineCents(it.quantity, it.unit_price);
  const pct = it.tax_rate_id && !taxExempt(inv.client_id) ? taxPercent(it.tax_rate_id) : 0;
  return { amount, tax: taxCents(amount, pct), pct };
}
function invoiceCents(inv: Invoice) {
  let subtotal = 0;
  let tax = 0;
  for (const it of inv.items) {
    const c = itemCents(inv, it);
    subtotal += c.amount;
    tax += c.tax;
  }
  const paid = payments.filter((p) => p.invoice_id === inv.id && p.status === "succeeded").reduce((n, p) => n + toCents(p.amount) - toCents(p.refunded_amount), 0);
  return { subtotal, tax, total: subtotal + tax, paid, balance: subtotal + tax - paid };
}
const isOpenInvoice = (inv: Invoice) => ["sent", "viewed", "partial"].includes(inv.status);
const isOverdue = (inv: Invoice) => isOpenInvoice(inv) && inv.due_date < today();

function invoiceRow(inv: Invoice) {
  const c = invoiceCents(inv);
  return {
    id: inv.id, number: inv.number, prefix: settings.invoice_prefix, display_number: displayNumber(inv), client_id: inv.client_id, client_name: clientName(inv.client_id),
    status: inv.status, issue_date: D(inv.issue_date), due_date: D(inv.due_date), currency: settings.currency,
    subtotal: money(c.subtotal), tax_total: money(c.tax), total: money(c.total), amount_paid: money(c.paid), balance: money(c.balance), overdue: isOverdue(inv),
    recurring_id: inv.recurring_id, sent_at: inv.sent_at, viewed_at: inv.viewed_at, paid_at: inv.paid_at, voided_at: inv.voided_at, created_at: inv.created_at, updated_at: inv.updated_at,
  };
}

function itemView(inv: Invoice, it: Item, position: number) {
  const c = itemCents(inv, it);
  return {
    ...it, position, ticket_number: ticketById(it.ticket_id)?.number ?? null, unit: productOf(it.product_id)?.unit ?? (it.kind === "time" ? "hour" : null),
    tax_percent: c.pct, amount: money(c.amount), tax_amount: money(c.tax),
  };
}

function paymentView(p: Row): Row {
  const inv = invoices.find((x) => x.id === p.invoice_id);
  return { ...p, invoice_number: inv ? displayNumber(inv) : null, client_name: clientName(p.client_id), online: p.source !== "manual", created_by_name: userName(p.created_by) };
}

const publicUrl = (key: string) => `${window.location.origin}/pay/${key}`;

function invoiceDetail(inv: Invoice) {
  const c = clientRow(inv.client_id) ?? {};
  return {
    ...invoiceRow(inv), notes: inv.notes, internal_note: inv.internal_note, public_url: publicUrl(inv.key),
    editable: inv.status !== "void" && !payments.some((p) => p.invoice_id === inv.id && ["pending", "succeeded"].includes(p.status)),
    billing_email: c.billing_email ?? null, client_email: c.email ?? null, tax_exempt: !!c.tax_exempt, card_fee_exempt: !!c.card_fee_exempt,
    has_autopay: !!c.autopay_method, autopay_method: c.autopay_method ?? null,
    client_address: c.address ?? null, client_city: c.city ?? null, client_state: c.state ?? null, client_postal_code: c.postal_code ?? null, client_country: c.country ?? null,
    created_by_name: userName(inv.created_by), recurring_name: recurring.find((r) => r.id === inv.recurring_id)?.name ?? null,
    items: inv.items.map((it, i) => itemView(inv, it, i + 1)),
    payments: payments.filter((p) => p.invoice_id === inv.id).sort((a, b) => b.paid_at.localeCompare(a.paid_at)).map(paymentView),
  };
}

const item = (it: Partial<Item> & { description: string; quantity: number; unit_price: number }): Item => ({
  id: nextItem++, kind: "item", product_id: null, ticket_id: null, material_id: null, time_entry_ids: null, work_type_id: null, tax_rate_id: null, ...it,
});

/** Marks the time and materials an invoice's lines bill as billed by it. */
function bindWork(inv: Invoice) {
  for (const it of inv.items) {
    if (it.kind === "time") for (const e of timeEntries) if (it.time_entry_ids?.includes(e.id)) { e.invoice_id = inv.id; e.invoice_number = displayNumber(inv); }
    if (it.kind === "material") { const m = materials.find((x) => x.id === it.material_id); if (m) m.invoice_id = inv.id; }
  }
}
/** Returns an invoice's time and materials to the unbilled list (all of it, or what `keep` no longer bills). */
function releaseWork(inv: Invoice, keep: Item[] = []) {
  const keptEntries = new Set(keep.flatMap((it) => (it.kind === "time" ? it.time_entry_ids ?? [] : [])));
  const keptMaterials = new Set(keep.filter((it) => it.kind === "material").map((it) => it.material_id));
  for (const e of timeEntries) if (e.invoice_id === inv.id && !keptEntries.has(e.id)) { e.invoice_id = null; e.invoice_number = null; }
  for (const m of materials) if (m.invoice_id === inv.id && !keptMaterials.has(m.id)) m.invoice_id = null;
}

/** Drops keys whose value is undefined, so they do not override defaults when spread. */
const defined = <T extends Row>(o: T): T => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as T;

function createInvoice(input: Partial<Invoice> & { client_id: number; items: Item[] }, seedId?: number): Invoice {
  const o = defined(input);
  const issue = o.issue_date ?? today();
  const number = nextInvoiceNumber++;
  const inv: Invoice = {
    id: seedId ?? newId(), number, status: "draft", issue_date: issue, due_date: o.due_date ?? addDays(issue, netDays(o.client_id)), notes: null, internal_note: null,
    recurring_id: null, agreement_id: null, quote_id: null, sent_at: null, viewed_at: null, paid_at: null, voided_at: null, created_by: me.id,
    created_at: o.created_at ?? nowIso(), updated_at: o.updated_at ?? o.created_at ?? nowIso(), key: `demo-${number}-${Math.random().toString(36).slice(2, 10)}`,
    ...o, items: o.items,
  };
  invoices.push(inv);
  bindWork(inv);
  return inv;
}

// ---------------------------------------------------------------- time and material lines

type Group = { clientId: number; ticketId: number | null; workTypeId: number | null; entries: TimeEntry[] };

function groupTime(entries: TimeEntry[]): Group[] {
  const groups = new Map<string, Group>();
  for (const e of entries) {
    const t = ticketById(e.ticket_id);
    const clientId = t?.client_id ?? e.client_id!;
    const key = `${clientId}:${e.ticket_id ?? "-"}:${e.work_type_id ?? "-"}`;
    if (!groups.has(key)) groups.set(key, { clientId, ticketId: e.ticket_id, workTypeId: e.work_type_id, entries: [] });
    groups.get(key)!.entries.push(e);
  }
  const num = (g: Group) => ticketById(g.ticketId)?.number ?? Number.MAX_SAFE_INTEGER;
  return [...groups.values()].sort((a, b) => a.clientId - b.clientId || num(a) - num(b) || (a.workTypeId ?? 0) - (b.workTypeId ?? 0));
}

/** Hours billed for a group: its minutes rounded up to the billing increment. */
function groupHours(minutes: number) {
  const inc = settings.time_increment_minutes;
  const billed = inc > 0 ? Math.ceil(minutes / inc) * inc : minutes;
  return Math.round((billed / 60) * 100) / 100;
}
function groupRate(g: Group) {
  const wt = workTypes.find((w) => w.id === g.workTypeId);
  return wt?.rate != null ? Number(wt.rate) : Math.round(rateOf(g.clientId) * Number(wt?.rate_multiplier ?? 1) * 100) / 100;
}

/** Invoice lines for unbilled time (per ticket and work type) followed by each ticket's materials. */
function workLines(entries: TimeEntry[], mats: Row[]): Item[] {
  const groups = groupTime(entries);
  const perTicket = new Map<number | null, number>();
  for (const g of groups) perTicket.set(g.ticketId, (perTicket.get(g.ticketId) ?? 0) + 1);
  const out: Item[] = [];
  const ticketIds = [...new Set([...groups.map((g) => g.ticketId), ...mats.map((m) => m.ticket_id as number)])]
    .sort((a, b) => (ticketById(a)?.number ?? Number.MAX_SAFE_INTEGER) - (ticketById(b)?.number ?? Number.MAX_SAFE_INTEGER));
  for (const tid of ticketIds) {
    const t = ticketById(tid);
    for (const g of groups.filter((x) => x.ticketId === tid)) {
      const wt = workTypes.find((w) => w.id === g.workTypeId);
      let description = t ? `Ticket #${t.number}: ${t.subject}` : `Time without a ticket${wt ? `: ${wt.name}` : ""}`;
      if (t && wt && (!wt.is_default || (perTicket.get(tid) ?? 0) > 1)) description += ` (${wt.name})`;
      out.push(item({
        kind: "time", ticket_id: tid, description, quantity: groupHours(g.entries.reduce((n, e) => n + e.minutes, 0)), unit_price: groupRate(g),
        tax_rate_id: settings.labor_tax_rate_id, time_entry_ids: g.entries.map((e) => e.id).sort((a, b) => a - b), work_type_id: g.workTypeId,
      }));
    }
    for (const m of mats.filter((x) => x.ticket_id === tid)) {
      out.push(item({ kind: "material", ticket_id: tid, material_id: m.id, product_id: m.product_id, description: m.description, quantity: m.quantity, unit_price: m.unit_price ?? 0, tax_rate_id: m.tax_rate_id }));
    }
  }
  return out;
}

// ---------------------------------------------------------------- agreements

type AgreementItem = { kind: "fixed" | "per_device" | "per_contact"; description: string; quantity: number; unit_price: number; device_role: "any" | "workstation" | "server"; product_id: number | null; tax_rate_id: number | null };
const agreements: Row[] = [
  {
    id: HVD_AGREEMENT.id, client_id: 2, name: HVD_AGREEMENT.name, status: "active", starts_on: firstOfMonth(-8), ends_on: null, frequency: "monthly", next_bill_on: firstOfMonth(1), last_billed_on: firstOfMonth(0),
    auto_send: true, autopay: false, covers_time: true, covered_work_type_ids: [1, 2], included_minutes: 360, notes: "Includes six hours of remote and onsite support a month; after-hours work is billed separately.",
    items: [
      { kind: "per_device", description: "Managed workstations", quantity: 1, unit_price: 65, device_role: "workstation", product_id: 1, tax_rate_id: null },
      { kind: "per_device", description: "Managed servers", quantity: 1, unit_price: 175, device_role: "server", product_id: 2, tax_rate_id: null },
      { kind: "fixed", description: "Email security and cloud backup", quantity: 1, unit_price: 120, device_role: "any", product_id: null, tax_rate_id: null },
    ] as AgreementItem[],
  },
  {
    id: 2, client_id: 3, name: "Managed services", status: "active", starts_on: firstOfMonth(-14), ends_on: null, frequency: "monthly", next_bill_on: firstOfMonth(1), last_billed_on: firstOfMonth(0),
    auto_send: false, autopay: false, covers_time: false, covered_work_type_ids: [], included_minutes: null, notes: "Support time is billed hourly at the client's rate.",
    items: [
      { kind: "per_device", description: "Managed workstations", quantity: 1, unit_price: 60, device_role: "workstation", product_id: 1, tax_rate_id: null },
      { kind: "per_device", description: "Managed servers", quantity: 1, unit_price: 160, device_role: "server", product_id: 2, tax_rate_id: null },
      { kind: "per_contact", description: "Help desk seats", quantity: 1, unit_price: 15, device_role: "any", product_id: null, tax_rate_id: null },
    ] as AgreementItem[],
  },
  {
    id: 3, client_id: 1, name: "Managed services 2027", status: "draft", starts_on: firstOfMonth(1), ends_on: null, frequency: "monthly", next_bill_on: firstOfMonth(1), last_billed_on: null,
    auto_send: true, autopay: false, covers_time: false, covered_work_type_ids: [], included_minutes: null, notes: "Replaces the monthly recurring invoice once Dana signs.",
    items: [
      { kind: "per_device", description: "Managed workstations", quantity: 1, unit_price: 62, device_role: "workstation", product_id: 1, tax_rate_id: null },
      { kind: "per_device", description: "Managed servers", quantity: 1, unit_price: 165, device_role: "server", product_id: 2, tax_rate_id: null },
      { kind: "fixed", description: "Cloud backup", quantity: 1, unit_price: 95, device_role: "any", product_id: 3, tax_rate_id: null },
    ] as AgreementItem[],
  },
].map((a) => ({ ...a, created_at: iso(-200 * 86400), updated_at: iso(-20 * 86400) }));

const advance = (date: string, freq: string) => addMonths(date, freq === "quarterly" ? 3 : freq === "annual" ? 12 : 1);
function periodLabel(start: string, freq: string) {
  if (freq === "monthly") return monthLabel(start);
  const end = addDays(advance(start, freq), -1);
  return `${monthLabel(start)} to ${monthLabel(end)}`;
}
function agreementCount(a: Row, it: AgreementItem) {
  if (it.kind === "per_device") return devices.filter((d) => d.client_id === a.client_id && (it.device_role === "any" || d.role === it.device_role)).length;
  if (it.kind === "per_contact") return contacts.filter((c) => c.client_id === a.client_id && !c.archived_at).length;
  return 1;
}
function agreementLines(a: Row, periodStart: string): Item[] {
  const label = periodLabel(periodStart, a.frequency);
  return (a.items as AgreementItem[]).map((it) => item({
    product_id: it.product_id, description: `${it.description} (${label})`, quantity: agreementCount(a, it) * it.quantity, unit_price: it.unit_price, tax_rate_id: it.tax_rate_id,
  }));
}
const periodCents = (a: Row) => (a.items as AgreementItem[]).reduce((n, it) => n + lineCents(agreementCount(a, it) * it.quantity, it.unit_price), 0);

function agreementRow(a: Row): Row {
  const { items: _i, ...rest } = a;
  return {
    ...rest, client_name: clientName(a.client_id), starts_on: D(a.starts_on), ends_on: D(a.ends_on), next_bill_on: D(a.next_bill_on), last_billed_on: D(a.last_billed_on),
    device_count: devices.filter((d) => d.client_id === a.client_id).length, contact_count: contacts.filter((c) => c.client_id === a.client_id && !c.archived_at).length,
    period_amount: money(periodCents(a)), invoice_count: invoices.filter((i) => i.agreement_id === a.id).length,
    invoiced_through: a.last_billed_on ? D(addDays(a.next_bill_on, -1)) : null,
    still_covering: a.status === "ended" && a.covers_time && !!a.ends_on && a.ends_on > today() && (a.next_bill_on ?? a.starts_on) <= a.ends_on,
  };
}
function agreementDetail(a: Row) {
  const start = firstOfMonth(0);
  const covered = timeEntries.filter((e) => e.agreement_id === a.id && e.started_at >= `${start}T00:00:00`).reduce((n, e) => n + e.minutes, 0);
  return {
    ...agreementRow(a), items: a.items,
    invoices: invoices.filter((i) => i.agreement_id === a.id).sort((x, y) => y.issue_date.localeCompare(x.issue_date)).slice(0, 24)
      .map((i) => ({ id: i.id, number: displayNumber(i), status: i.status, issue_date: D(i.issue_date), total: money(invoiceCents(i).total) })),
    usage: a.covers_time ? {
      period_start: D(start), period_end: D(addDays(advance(start, a.frequency), -1)), included_minutes: a.included_minutes,
      covered_minutes: a.included_minutes == null ? covered : Math.min(covered, a.included_minutes), billable_minutes: a.included_minutes == null ? 0 : Math.max(0, covered - a.included_minutes),
    } : undefined,
  };
}

// ---------------------------------------------------------------- recurring invoices

const recurring: Row[] = [
  {
    id: 1, client_id: 1, name: "Monthly managed services", frequency: "monthly", next_run: firstOfMonth(1), last_run: firstOfMonth(0), net_days: null, auto_send: true, autopay: false, enabled: true,
    notes: "Thank you for your business.",
    items: [
      { product_id: 1, description: "Managed workstations", quantity: 5, unit_price: 55, tax_rate_id: null },
      { product_id: 2, description: "Managed servers", quantity: 3, unit_price: 150, tax_rate_id: null },
      { product_id: 3, description: "Cloud backup", quantity: 1, unit_price: 95, tax_rate_id: null },
    ],
  },
  {
    id: 2, client_id: 3, name: "Offsite backup storage", frequency: "quarterly", next_run: day(20), last_run: null, net_days: null, auto_send: false, autopay: false, enabled: true, notes: null,
    items: [{ product_id: null, description: "Offsite backup storage, 2 TB", quantity: 1, unit_price: 149, tax_rate_id: null }],
  },
  {
    id: 3, client_id: 2, name: "Domain and website hosting", frequency: "annual", next_run: firstOfMonth(3), last_run: null, net_days: null, auto_send: false, autopay: false, enabled: false,
    notes: "Paused while the practice decides on the new website.",
    items: [{ product_id: null, description: "Domain registration and website hosting (12 months)", quantity: 1, unit_price: 240, tax_rate_id: null }],
  },
].map((r) => ({ ...r, created_at: iso(-260 * 86400), updated_at: iso(-30 * 86400) }));

function recurringView(r: Row) {
  const c = clientRow(r.client_id) ?? {};
  return {
    ...r, next_run: D(r.next_run), last_run: D(r.last_run), client_name: clientName(r.client_id), client_has_autopay: !!c.autopay_method, autopay_method: c.autopay_method ?? null,
    invoice_count: invoices.filter((i) => i.recurring_id === r.id).length, amount: money(r.items.reduce((n: number, it: Row) => n + lineCents(Number(it.quantity), Number(it.unit_price)), 0)),
  };
}
const recurringLines = (r: Row) => r.items.map((it: Row) => item({ product_id: it.product_id ?? null, description: it.description, quantity: Number(it.quantity), unit_price: Number(it.unit_price), tax_rate_id: it.tax_rate_id ?? null }));

// ---------------------------------------------------------------- quotes

type Quote = Row & { items: Item[] };
const quotes: Quote[] = [];
let nextQuoteNumber = 1001;

function quoteCents(q: Quote) {
  let subtotal = 0;
  let tax = 0;
  for (const it of q.items) {
    const amount = lineCents(it.quantity, it.unit_price);
    subtotal += amount;
    tax += it.tax_rate_id && !taxExempt(q.client_id) ? taxCents(amount, taxPercent(it.tax_rate_id)) : 0;
  }
  return { subtotal, tax, total: subtotal + tax };
}
const quoteNumber = (q: Row) => `${settings.quote_prefix}${q.number}`;
function quoteRow(q: Quote): Row {
  const { items: _i, key: _k, intro: _in, terms: _t, internal_note: _n, ...rest } = q;
  const c = quoteCents(q);
  const inv = invoices.find((i) => i.id === q.invoice_id);
  return {
    ...rest, prefix: settings.quote_prefix, display_number: quoteNumber(q), client_name: clientName(q.client_id), contact_name: contactOf(q.contact_id)?.name ?? null,
    issue_date: D(q.issue_date), expires_on: D(q.expires_on), currency: settings.currency, subtotal: money(c.subtotal), tax_total: money(c.tax), total: money(c.total),
    invoice_number: inv ? displayNumber(inv) : null, project_name: projects.find((p) => p.id === q.project_id)?.name ?? null,
    expired: !!q.expires_on && q.expires_on < today() && ["draft", "sent"].includes(q.status),
  };
}
function quoteDetail(q: Quote) {
  const fake = { client_id: q.client_id } as Invoice;
  return {
    ...quoteRow(q), intro: q.intro, terms: q.terms, internal_note: q.internal_note, public_url: `${window.location.origin}/quote/${q.key}`, tax_exempt: taxExempt(q.client_id),
    items: q.items.map((it, i) => itemView(fake, it, i + 1)),
  };
}
function createQuote(input: Row & { client_id: number; title: string; items: Item[] }, seedId?: number): Quote {
  const o = defined(input);
  const number = nextQuoteNumber++;
  const issue = o.issue_date ?? today();
  const q: Quote = {
    id: seedId ?? newId(), number, contact_id: null, status: "draft", issue_date: issue, expires_on: addDays(issue, settings.quote_valid_days), intro: null,
    terms: settings.payment_terms, internal_note: null, sent_at: null, viewed_at: null, accepted_at: null, accepted_by: null, declined_at: null, decline_reason: null,
    invoice_id: null, project_id: null, key: `quote-${number}-${Math.random().toString(36).slice(2, 10)}`, created_at: nowIso(), updated_at: nowIso(), ...o,
  };
  quotes.push(q);
  quoteNumbers[q.id] = quoteNumber(q);
  return q;
}

// ---------------------------------------------------------------- the seeded books

{
  const lines = (clientId: number, list: [productId: number | null, description: string, quantity: number, price: number, taxed?: boolean][]) =>
    list.map(([product_id, description, quantity, unit_price, taxed]) => item({ product_id, description, quantity, unit_price, tax_rate_id: taxed ? clientTax[clientId]! : null }));
  const recurringInvoice = (month: number, seedId: number, extra: Partial<Invoice>) => {
    const issue = firstOfMonth(month);
    return createInvoice({ client_id: 1, issue_date: issue, recurring_id: 1, items: recurringLines(recurring[0]!), notes: recurring[0]!.notes, created_at: at(issue, 0, 7), ...extra }, seedId);
  };
  const agreementInvoice = (agreementId: number, month: number, seedId: number, extra: Partial<Invoice>) => {
    const a = agreements.find((x) => x.id === agreementId)!;
    const issue = firstOfMonth(month);
    return createInvoice({ client_id: a.client_id, issue_date: issue, agreement_id: a.id, items: agreementLines(a, issue), created_at: at(issue, 0, 7), ...extra }, seedId);
  };
  const entriesOf = (ticketId: number) => timeEntries.filter((e) => e.ticket_id === ticketId && isUnbilled(e));

  const i1 = recurringInvoice(-2, 1, { status: "sent", sent_at: at(firstOfMonth(-2), 0, 7) });
  const i2 = agreementInvoice(1, -2, 2, { status: "sent", sent_at: at(firstOfMonth(-2), 0, 7), viewed_at: at(firstOfMonth(-2), 2) });
  const i3 = agreementInvoice(2, -2, 3, { status: "sent", sent_at: at(firstOfMonth(-2), 1), viewed_at: at(firstOfMonth(-2), 3) });
  const i4 = createInvoice({
    client_id: 1, issue_date: day(-29), created_at: iso(-29 * 86400), status: "sent", sent_at: iso(-29 * 86400), viewed_at: iso(-28 * 86400),
    items: [...workLines(entriesOf(1), []), ...lines(1, [[13, "Firewall remote access license (25 users), 12 months", 1, 240]])],
    notes: "Busy-season remote access fix and license renewal.",
  }, 4);
  const i5 = createInvoice({
    client_id: 3, issue_date: day(-19), created_at: iso(-19 * 86400), status: "viewed", sent_at: iso(-19 * 86400), viewed_at: iso(-17 * 86400),
    items: workLines(entriesOf(2), materials.filter((m) => m.ticket_id === 2)),
    internal_note: "Megan said the card on file was replaced; follow up if the retry fails.",
  }, 5);
  const i6 = recurringInvoice(-1, 6, { status: "sent", sent_at: at(firstOfMonth(-1), 0, 7) });
  const i7 = agreementInvoice(1, -1, 7, { status: "sent", sent_at: at(firstOfMonth(-1), 0, 7), viewed_at: at(firstOfMonth(-1), 1) });
  const i8 = agreementInvoice(2, -1, 8, { status: "sent", sent_at: at(firstOfMonth(-1), 2), viewed_at: at(firstOfMonth(-1), 4) });
  recurringInvoice(0, 9, { status: "sent", sent_at: at(firstOfMonth(0), 0, 7) });
  agreementInvoice(1, 0, 10, { status: "viewed", sent_at: at(firstOfMonth(0), 0, 7), viewed_at: at(firstOfMonth(0), 1) });
  agreementInvoice(2, 0, 11, { status: "draft", internal_note: "Check the device count before sending: one dispatch PC is offline." });
  recurringInvoice(0, 12, {
    status: "void", sent_at: at(firstOfMonth(0), 0, 7), voided_at: at(firstOfMonth(0), 0, 9), recurring_id: null,
    internal_note: "Created twice by mistake; voided. The real one is INV-1009.",
  });

  const pay = (inv: Invoice, p: Row) => {
    const amount = p.amount ?? money(invoiceCents(inv).balance);
    const fee = p.method === "card" && p.status !== "failed" && settings.card_fee_enabled ? money(roundDiv(toCents(amount) * Math.round(settings.card_fee_percent * 1000), 100000) + toCents(settings.card_fee_fixed)) : 0;
    payments.push({
      id: payments.length + 1, invoice_id: inv.id, client_id: inv.client_id, amount, fee_amount: fee, refunded_amount: 0, status: "succeeded", reference: null, note: null,
      method_detail: null, failure_message: null, created_by: p.source === "manual" ? 1 : null, ...p,
    });
  };
  pay(i1, { method: "check", source: "manual", reference: "Check 4417", paid_at: at(i1.issue_date, 12) });
  pay(i2, { method: "ach", source: "online", method_detail: ACH, paid_at: at(i2.issue_date, 9) });
  pay(i3, { method: "card", source: "online", method_detail: VISA, paid_at: at(i3.issue_date, 6) });
  pay(i4, { method: "check", source: "manual", reference: "Check 4452", paid_at: iso(-16 * 86400) });
  pay(i5, { method: "card", source: "online", method_detail: VISA, status: "failed", failure_message: "Your card was declined.", amount: money(invoiceCents(i5).total), paid_at: iso(-3 * 86400) });
  pay(i6, { method: "bank_transfer", source: "manual", reference: "Transfer from operating account", paid_at: at(i6.issue_date, 14) });
  pay(i7, { method: "ach", source: "online", method_detail: ACH, amount: 500, note: "Partial payment; the practice will pay the rest with next month's.", paid_at: at(i7.issue_date, 10) });
  pay(i8, { method: "card", source: "online", method_detail: VISA, paid_at: at(i8.issue_date, 5) });
  for (const inv of invoices) settle(inv);

  createQuote({
    client_id: 1, contact_id: 1, title: "Replace three Windows 10 desktops", status: "accepted", issue_date: day(-12), expires_on: day(18), sent_at: iso(-12 * 86400), viewed_at: iso(-11 * 86400),
    accepted_at: iso(-10 * 86400), accepted_by: "Dana Warren", project_id: 1,
    intro: "Three new small form factor desktops for the tax and audit desks, set up and delivered with everyone's files and settings moved over.",
    items: lines(1, [[8, "Business desktop, small form factor", 3, 949, true], [11, "Hardware setup and imaging", 3, 150]]),
  }, 1);
  createQuote({
    client_id: 3, contact_id: 10, title: "Warehouse wireless upgrade", status: "sent", issue_date: day(-3), expires_on: day(27), sent_at: iso(-3 * 86400), viewed_at: iso(-2 * 86400),
    intro: "Full wireless coverage for the warehouse floor and all four loading docks, so scanners stay connected between bays.",
    items: lines(3, [[12, "Ceiling-mount wireless access point", 6, 289, true], [null, "Wireless site survey and heat map", 1, 450], [null, "Installation and configuration (hours)", 12, 140]]),
  }, 2);
  createQuote({
    client_id: 2, contact_id: 7, title: "Second imaging workstation", issue_date: day(-1),
    items: lines(2, [[8, "Business desktop, small form factor", 1, 949, true], [11, "Hardware setup and imaging", 1, 150], [null, "Imaging sensor driver installation and testing", 1, 95]]),
  }, 3);
  createQuote({
    client_id: 2, contact_id: 6, title: "After-hours server maintenance plan", status: "declined", issue_date: day(-30), expires_on: day(0), sent_at: iso(-30 * 86400), viewed_at: iso(-29 * 86400),
    declined_at: iso(-20 * 86400), decline_reason: "We'll revisit after the holidays.",
    items: lines(2, [[null, "After-hours maintenance window (monthly)", 12, 180]]),
  }, 4);
}

/** Moves an open invoice to partial or paid from its payments. */
function settle(inv: Invoice) {
  if (inv.status === "draft" || inv.status === "void") return;
  const c = invoiceCents(inv);
  const ok = payments.filter((p) => p.invoice_id === inv.id && p.status === "succeeded");
  if (c.paid >= c.total && c.total > 0) {
    inv.status = "paid";
    inv.paid_at = ok.map((p) => p.paid_at).sort().pop() ?? nowIso();
  } else if (c.paid > 0) inv.status = "partial";
}

// ---------------------------------------------------------------- unbilled work and client profiles

function unbilled(clientId: number | null, resolvedOnly: boolean) {
  const inScope = (cid: number | null | undefined) => !clientId || cid === clientId;
  const entries = timeEntries.filter((e) => {
    if (!isUnbilled(e)) return false;
    const t = ticketById(e.ticket_id);
    if (!inScope(t?.client_id ?? e.client_id)) return false;
    return !resolvedOnly || !t || ["resolved", "closed"].includes(t.status);
  });
  const groups = groupTime(entries);
  const byTicket = new Map<string, Group[]>();
  for (const g of groups) {
    const k = `${g.clientId}:${g.ticketId ?? "-"}`;
    byTicket.set(k, [...(byTicket.get(k) ?? []), g]);
  }
  const items = [...byTicket.values()].map((gs) => {
    const t = ticketById(gs[0]!.ticketId);
    const clientId = gs[0]!.clientId;
    const parts = gs.map((g) => {
      const minutes = g.entries.reduce((n, e) => n + e.minutes, 0);
      const hours = groupHours(minutes);
      const rate = groupRate(g);
      return { work_type_id: g.workTypeId, name: workTypes.find((w) => w.id === g.workTypeId)?.name ?? null, minutes, hours, rate, amount: lineCents(hours, rate) };
    });
    const minutes = parts.reduce((n, p) => n + p.minutes, 0);
    const hours = parts.reduce((n, p) => n + p.hours, 0);
    const amount = parts.reduce((n, p) => n + p.amount, 0);
    return {
      ticket_id: t?.id ?? null, number: t?.number ?? null, subject: t?.subject ?? "Time without a ticket", client_id: clientId, client_name: clientName(clientId),
      status: t?.status ?? null, resolved: !!t && ["resolved", "closed"].includes(t.status), minutes, hours: Math.round(hours * 100) / 100,
      hourly_rate: rateOf(clientId), rate: hours ? Math.round((money(amount) / hours) * 100) / 100 : 0, amount: money(amount),
      last_worked_at: gs.flatMap((g) => g.entries).map((e) => e.started_at).sort().pop() ?? null,
      entry_ids: gs.flatMap((g) => g.entries.map((e) => e.id)).sort((a, b) => a - b), bill_by_hand: false,
      work_types: parts.map((p) => ({ ...p, hours: p.hours.toFixed(2), rate: p.rate.toFixed(2), amount: money(p.amount).toFixed(2) })),
    };
  });
  const mats = materials.filter((m) => m.billable && !m.invoice_id).map(materialView)
    .filter((m) => inScope(m.client_id) && (!resolvedOnly || ["resolved", "closed"].includes(m.ticket_status ?? "")))
    .map((m) => ({ ...m, ready: materialReady(materials.find((x) => x.id === m.id)!) }));
  const clientIds = [...new Set([...items.map((i) => i.client_id), ...mats.map((m) => m.client_id as number)])].sort((a, b) => a - b);
  const rollup = clientIds.map((cid) => {
    const own = items.filter((i) => i.client_id === cid);
    const ownMats = mats.filter((m) => m.client_id === cid);
    const ready = ownMats.filter((m) => m.ready);
    const timeAmount = own.reduce((n, i) => n + toCents(i.amount), 0);
    const matAmount = ready.reduce((n, m) => n + toCents(m.amount), 0);
    const minutes = own.reduce((n, i) => n + i.minutes, 0);
    const hours = own.reduce((n, i) => n + i.hours, 0);
    const c = clientRow(cid) ?? {};
    return {
      client_id: cid, client_name: clientName(cid), tickets: own.filter((i) => i.ticket_id).length, minutes, hours: Math.round(hours * 100) / 100,
      rate: hours ? Math.round((money(timeAmount) / hours) * 100) / 100 : rateOf(cid), time_amount: money(timeAmount),
      materials: ownMats.length, materials_ready: ready.length, materials_amount: money(matAmount), amount: money(timeAmount + matAmount),
      auto_bill: c.auto_bill ?? "off", auto_bill_next: D(c.auto_bill_next), auto_bill_last: D(c.auto_bill_last),
    };
  });
  return { items, materials: mats, clients: rollup, total: items.length, entries };
}

function profile(clientId: number) {
  const c = clientRow(clientId);
  if (!c) throw new DemoError(404, "client not found", "not_found");
  const u = unbilled(clientId, false);
  const outstanding = invoices.filter((i) => i.client_id === clientId && isOpenInvoice(i)).reduce((n, i) => n + invoiceCents(i).balance, 0);
  return {
    client_id: clientId, client_name: c.name, billing_email: c.billing_email ?? null, tax_exempt: !!c.tax_exempt, card_fee_exempt: !!c.card_fee_exempt,
    net_days: c.net_days ?? null, effective_net_days: netDays(clientId), default_net_days: settings.net_days,
    payment_terms: c.payment_terms ?? null, effective_payment_terms: c.payment_terms || settings.payment_terms, default_payment_terms: settings.payment_terms,
    hourly_rate: c.hourly_rate == null ? null : Number(c.hourly_rate), effective_hourly_rate: rateOf(clientId), default_hourly_rate: settings.default_hourly_rate,
    autopay_method: c.autopay_method ?? null, has_autopay: !!c.autopay_method,
    auto_bill: c.auto_bill ?? "off", auto_bill_time: c.auto_bill_time ?? true, auto_bill_materials: c.auto_bill_materials ?? true, auto_bill_resolved_only: c.auto_bill_resolved_only ?? true,
    auto_bill_send: !!c.auto_bill_send, auto_bill_autopay: !!c.auto_bill_autopay, auto_bill_next: D(c.auto_bill_next), auto_bill_last: D(c.auto_bill_last),
    unbilled_minutes: u.items.reduce((n, i) => n + i.minutes, 0), unbilled_materials: u.materials.length,
    unbilled_materials_amount: money(u.materials.reduce((n, m) => n + toCents(m.amount), 0)), outstanding: money(outstanding),
  };
}

/** A draft invoice for unbilled work of one client. */
function billWork(clientId: number, entries: TimeEntry[], mats: Row[]) {
  if (!entries.length && !mats.length) throw new DemoError(409, "Nothing in the selection is unbilled.", "nothing_to_bill");
  const inv = createInvoice({ client_id: clientId, items: workLines(entries, mats) });
  return { invoice_id: inv.id, id: inv.id, tickets: new Set(entries.map((e) => e.ticket_id).filter(Boolean)).size, materials: mats.length };
}

function summary(c: Ctx) {
  const cid = Number(c.query.get("client_id")) || null;
  const mine = (r: { client_id?: number | null }) => !cid || r.client_id === cid;
  const inv = invoices.filter(mine);
  const open = inv.filter(isOpenInvoice);
  const overdue = open.filter(isOverdue);
  const sum = (rows: Invoice[]) => money(rows.reduce((n, i) => n + invoiceCents(i).balance, 0));
  const pays = payments.filter(mine);
  const u = unbilled(cid, false);
  const mats = materials.map(materialView).filter((m) => !cid || m.client_id === cid);
  const purch = purchases.filter((p) => !cid || p.client_id === cid);
  return {
    outstanding: sum(open), overdue: sum(overdue), open_count: open.length, overdue_count: overdue.length, draft_count: inv.filter((i) => i.status === "draft").length,
    paid_30d: money(pays.filter((p) => p.status === "succeeded" && Date.parse(p.paid_at) > Date.now() - 30 * 86400_000).reduce((n, p) => n + toCents(p.amount) - toCents(p.refunded_amount), 0)),
    payments_pending: pays.filter((p) => p.status === "pending").length,
    unbilled_tickets: u.items.length, unbilled_materials: mats.filter((m) => m.billable && !m.invoice_id).length,
    parts_to_order: mats.filter((m) => m.status === "requested" && !m.purchase_item_id && !m.from_stock).length,
    purchases_on_order: purch.filter((p) => p.status === "ordered").length,
    purchases_unpaid: money(purch.filter((p) => p.status !== "canceled" && !p.paid).reduce((n, p) => n + purchaseTotals(p).total, 0)),
  };
}

// ---------------------------------------------------------------- request bodies

/** Invoice or quote lines from a request. Time and material lines are kept only when `existing` already billed them. */
function itemsFrom(body: unknown, existing: Item[] = []): Item[] {
  if (!Array.isArray(body)) return [];
  return body.map((raw: Row, i: number) => {
    const description = String(raw.description ?? "").trim();
    if (!description) throw new DemoError(400, `line ${i + 1} needs a description`, "validation");
    const quantity = raw.quantity == null || raw.quantity === "" ? 1 : Number(raw.quantity);
    const unit_price = Number(raw.unit_price ?? 0);
    if (!isFinite(quantity) || !isFinite(unit_price)) throw new DemoError(400, `line ${i + 1}: quantity and price must be numbers`, "validation");
    const same = existing.find((it) => it.kind !== "item" && it.kind === raw.kind && (it.kind === "time" ? JSON.stringify(it.time_entry_ids) === JSON.stringify(raw.time_entry_ids) : it.material_id === raw.material_id));
    return item({
      kind: same ? same.kind : "item", product_id: raw.product_id ?? null, ticket_id: same ? same.ticket_id : raw.ticket_id ?? null, material_id: same?.material_id ?? null,
      time_entry_ids: same?.time_entry_ids ?? null, work_type_id: same?.work_type_id ?? null, description, quantity, unit_price, tax_rate_id: raw.tax_rate_id ?? null,
    });
  });
}

const findInvoice = (id: string) => find(invoices, id, "invoice");
const ensureNoPayments = (inv: Invoice, what: string) => {
  if (payments.some((p) => p.invoice_id === inv.id && ["pending", "succeeded"].includes(p.status))) throw new DemoError(409, `${what}: the invoice has payments.`, "has_payments");
};

function sortedList(rows: Row[], c: Ctx, aliases: Record<string, string>, defaultSort: string, search: string[]) {
  const sort = c.query.get("sort") || defaultSort;
  const desc = sort.startsWith("-");
  const key = desc ? sort.slice(1) : sort;
  const query = new URLSearchParams(c.query);
  query.set("sort", (desc ? "-" : "") + (aliases[key] ?? key));
  return list(rows, { ...c, query }, { search });
}

// ---------------------------------------------------------------- routes

export function register() {
  get("/billing/settings", () => settings);
  on("PUT", "/billing/settings", (c) => {
    const { stripe_secret_key: _s, stripe_webhook_secret: _w, clear_stripe: _c, ...rest } = (c.body ?? {}) as Row;
    for (const k of Object.keys(rest)) if (k in settings && !["stripe_configured", "stripe_mode", "has_webhook_secret", "webhook_url", "mail_configured", "public_url_is_loopback"].includes(k)) settings[k] = rest[k];
    return settings;
  });
  on("POST", "/billing/stripe/test", () => { throw unavailable("Stripe"); });
  // Outgoing email through Microsoft 365, signing in with a certificate IT-Kajigger made. The SMTP fields from before the
  // switch are still saved, as they would be on a real server.
  get("/settings-mail", () => ({
    config: {
      method: "microsoft365", host: "smtp.brightline-it.example", port: 587, username: "billing@brightline-it.example", from: "billing@brightline-it.example",
      from_name: "Brightline IT", tls: "starttls", graph_tenant_id: "5d2e7c40-91ab-4f3e-8c16-0a7b3d9e2f51", graph_client_id: "c3e9a1d7-58b2-4f06-9e4a-71d2b8f05c13",
      graph_auth: "certificate", graph_sender: "notices@brightline-it.example",
    },
    method: "microsoft365", configured: true, from: "notices@brightline-it.example",
    problems: { smtp: "", microsoft365: "", google: "no Google service account key is uploaded" },
    has_password: true, has_graph_secret: false, has_google_key: false,
    graph_certificate: { thumbprint: "616601396AF41E59891D8A10AD09ECF7F8D1E3BF", subject: "IT-Kajigger kajigger.brightline-it.example", not_before: "2026-09-14T15:00:00Z", expires_at: "2028-09-13T15:00:00Z", pem: DEMO_CERT },
    graph_next_certificate: null,
    graph_mailboxes: [{ id: 1, name: "Help desk", address: "help@brightline-it.example", graph_auth: "certificate", send_via_graph: true, enabled: true }],
  }));
  on("PUT", "/settings-mail", () => { throw notSaved(); });
  on("POST", "/settings-mail/test", () => { throw unavailable("Sending email"); });
  on("POST", "/settings-mail/certificate", () => { throw notSaved(); });
  on("DELETE", "/settings-mail/certificate/next", () => { throw notSaved(); });

  resource("/billing/tax-rates", taxRates, { what: "tax rate", archivable: true, defaultSort: "name", requiredFields: ["name", "percent"] });
  resource("/billing/products", products, {
    what: "product", archivable: true, defaultSort: "name", search: ["name", "description", "sku", "category"], filters: ["kind"],
    view: (p) => ({ ...p, tax_rate_name: taxRates.find((r) => r.id === p.tax_rate_id)?.name ?? null, tax_percent: p.tax_rate_id ? taxPercent(p.tax_rate_id) : null }),
    defaults: () => ({ kind: "service", taxable: false, tax_rate_id: null, is_stocked: false, stock_qty: 0, cost: null, unit_price: 0 }),
  });
  resource("/billing/purchase-payment-methods", purchaseMethods, { what: "payment method", archivable: true, defaultSort: "name" });

  // Client billing profiles and automatic billing.
  get("/billing/clients/:id", (c) => profile(Number(c.params.id)));
  on("PATCH", "/billing/clients/:id/auto-billing", (c) => {
    const row = clientRow(Number(c.params.id));
    if (!row) throw new DemoError(404, "client not found", "not_found");
    const b = (c.body ?? {}) as Row;
    for (const k of ["auto_bill_time", "auto_bill_materials", "auto_bill_resolved_only", "auto_bill_send", "auto_bill_autopay"]) if (k in b) row[k] = !!b[k];
    if (b.auto_bill) {
      if (b.auto_bill !== "off" && !row.auto_bill_time && !row.auto_bill_materials) throw new DemoError(400, "Choose time, materials, or both to bill automatically.", "validation");
      if (b.auto_bill !== row.auto_bill && !b.auto_bill_next) row.auto_bill_next = b.auto_bill === "off" ? null : b.auto_bill === "daily" ? day(1) : firstOfMonth(b.auto_bill === "quarterly" ? 3 : 1);
      row.auto_bill = b.auto_bill;
    }
    if (b.auto_bill_next) row.auto_bill_next = ymd(b.auto_bill_next);
    if (row.auto_bill === "off") row.auto_bill_next = null;
    return profile(row.id);
  });
  on("DELETE", "/billing/clients/:id/autopay", () => { throw unavailable("Payments"); });
  on("POST", "/billing/clients/:id/sweep", (c) => {
    const clientId = Number(c.params.id);
    const p = profile(clientId);
    const b = (c.body ?? {}) as Row;
    if (b.send ?? p.auto_bill_send) throw unavailable("Sending email");
    const resolvedOnly = b.resolved_only ?? p.auto_bill_resolved_only;
    const u = unbilled(clientId, !!resolvedOnly);
    const entries = (b.time ?? p.auto_bill_time) ? u.entries : [];
    const mats = (b.materials ?? p.auto_bill_materials) ? materials.filter((m) => u.materials.some((x) => x.id === m.id && x.ready)) : [];
    if (!entries.length && !mats.length) return { invoice_id: null, tickets: 0, materials: 0 };
    return billWork(clientId, entries, mats);
  });
  on("POST", "/billing/auto-billing/run", () => { throw unavailable("Running automatic billing"); });

  // Unbilled work.
  get("/billing/unbilled", (c) => {
    const { entries: _e, ...rest } = unbilled(Number(c.query.get("client_id")) || null, c.query.get("resolved_only") === "1");
    return rest;
  });
  on("POST", "/billing/unbilled/invoice", (c) => {
    const b = (c.body ?? {}) as Row;
    const clientId = Number(b.client_id);
    if (!clientId) throw new DemoError(400, "client_id is required", "validation");
    const u = unbilled(clientId, false);
    const entryIds: number[] = b.time_entry_ids ?? [];
    const ticketIds: number[] = b.ticket_ids ?? [];
    const entries = u.entries.filter((e) => entryIds.includes(e.id) || (e.ticket_id != null && ticketIds.includes(e.ticket_id)));
    const mats = materials.filter((m) => (b.material_ids ?? []).includes(m.id) && m.billable && !m.invoice_id);
    return billWork(clientId, entries, mats);
  });

  // Invoices.
  get("/billing/summary", summary);
  get("/billing/invoices", (c) => {
    const q = c.query;
    let rows = invoices.map(invoiceRow);
    const status = q.get("status");
    if (status === "open") rows = rows.filter((r) => ["sent", "viewed", "partial"].includes(r.status));
    else if (status === "overdue") rows = rows.filter((r) => r.overdue);
    else if (status) rows = rows.filter((r) => status.split(",").includes(r.status));
    const rid = q.get("recurring_id");
    if (rid) rows = rows.filter((r) => String(r.recurring_id) === rid);
    return sortedList(rows, without(c, "status", "recurring_id"), { client: "client_name" }, "-number", ["display_number", "client_name"]);
  });
  get("/billing/invoices/:id", (c) => invoiceDetail(findInvoice(c.params.id!)));
  on("POST", "/billing/invoices", (c) => {
    const b = (c.body ?? {}) as Row;
    const clientId = Number(b.client_id);
    if (!clientRow(clientId)) throw new DemoError(400, "choose a client", "validation");
    const inv = createInvoice({ client_id: clientId, issue_date: ymd(b.issue_date) ?? undefined, due_date: ymd(b.due_date) ?? undefined, notes: b.notes || null, internal_note: b.internal_note || null, items: itemsFrom(b.items) });
    return invoiceDetail(inv);
  });
  on("PATCH", "/billing/invoices/:id", (c) => {
    const inv = findInvoice(c.params.id!);
    if (inv.status === "void") throw new DemoError(409, "The invoice is void.", "void");
    const b = (c.body ?? {}) as Row;
    if (b.items) {
      ensureNoPayments(inv, "Lines cannot change");
      const next = itemsFrom(b.items, inv.items);
      releaseWork(inv, next);
      inv.items = next;
    }
    if (b.issue_date) inv.issue_date = ymd(b.issue_date)!;
    if (b.due_date) inv.due_date = ymd(b.due_date)!;
    if ("notes" in b) inv.notes = b.notes || null;
    if ("internal_note" in b) inv.internal_note = b.internal_note || null;
    inv.updated_at = nowIso();
    return invoiceDetail(inv);
  });
  on("DELETE", "/billing/invoices/:id", (c) => {
    const inv = findInvoice(c.params.id!);
    if (inv.status !== "draft") throw new DemoError(409, "Only drafts can be deleted; void the invoice instead.", "not_draft");
    ensureNoPayments(inv, "It cannot be deleted");
    releaseWork(inv);
    invoices.splice(invoices.indexOf(inv), 1);
    return { ok: true, action: "delete" };
  });
  on("POST", "/billing/invoices/:id/send", (c) => {
    const inv = findInvoice(c.params.id!);
    if (c.body?.email !== false) throw unavailable("Sending email");
    if (inv.status === "void") throw new DemoError(409, "The invoice is void.", "void");
    if (inv.status === "draft") { inv.status = "sent"; inv.sent_at = nowIso(); inv.updated_at = nowIso(); }
    return { emailed: false };
  });
  on("POST", "/billing/invoices/:id/void", (c) => {
    const inv = findInvoice(c.params.id!);
    ensureNoPayments(inv, "Refund the payments first");
    releaseWork(inv);
    Object.assign(inv, { status: "void", voided_at: nowIso(), updated_at: nowIso() });
    return invoiceDetail(inv);
  });
  on("POST", "/billing/invoices/:id/reopen", (c) => {
    const inv = findInvoice(c.params.id!);
    if (inv.status !== "void") throw new DemoError(409, "Only a void invoice can be reopened.", "not_void");
    const taken = inv.items.some((it) => (it.kind === "time" && timeEntries.some((e) => it.time_entry_ids?.includes(e.id) && e.invoice_id)) || (it.kind === "material" && materials.some((m) => m.id === it.material_id && m.invoice_id)));
    if (taken) throw new DemoError(409, "Some of this invoice's work has since been billed on another invoice.", "rebilled");
    bindWork(inv);
    Object.assign(inv, { status: "draft", voided_at: null, sent_at: null, viewed_at: null, updated_at: nowIso() });
    return invoiceDetail(inv);
  });
  on("POST", "/billing/invoices/:id/duplicate", (c) => {
    const src = findInvoice(c.params.id!);
    const copy = createInvoice({
      client_id: src.client_id, notes: src.notes, internal_note: null,
      items: src.items.map((it) => item({ product_id: it.product_id, description: it.description, quantity: it.quantity, unit_price: it.unit_price, tax_rate_id: it.tax_rate_id })),
    });
    return { id: copy.id };
  });
  on("POST", "/billing/invoices/:id/charge", () => { throw unavailable("Payments"); });
  on("POST", "/billing/invoices/:id/payments", () => { throw unavailable("Payments"); });

  // Payments.
  get("/billing/payments", (c) => list(payments.map(paymentView), c, { search: ["invoice_number", "client_name", "reference"], filters: ["status"], defaultSort: "-paid_at" }));
  on("DELETE", "/billing/payments/:id", () => { throw unavailable("Payments"); });
  on("POST", "/billing/payments/:id/refund", () => { throw unavailable("Payments"); });

  // The client's invoice and quote pages (no sign-in). Paying online needs Stripe, which the demo does not have.
  get("/public/invoices/:key", (c) => {
    const inv = invoices.find((i) => i.key === c.params.key && i.status !== "draft");
    if (!inv) throw new DemoError(404, "invoice not found", "not_found");
    const d = invoiceDetail(inv);
    return {
      invoice: { ...d, number: d.display_number, balance_cents: invoiceCents(inv).balance },
      items: d.items, payments: d.payments.filter((p) => p.status !== "failed"),
      company: { name: "Brightline IT", phone: "(303) 555-0100", email: "billing@brightline-it.example", website: "https://brightline-it.example", address: "1550 Wynkoop St, Denver, CO 80202" },
      footer: settings.invoice_footer, terms: clientRow(inv.client_id)?.payment_terms || settings.payment_terms, pay: { enabled: false },
    };
  });
  for (const action of ["quote", "pay", "sync"]) on("POST", `/public/invoices/:key/${action}`, () => { throw unavailable("Payments"); });
  get("/public/quotes/:key", (c) => {
    const q = quotes.find((x) => x.key === c.params.key && x.status !== "draft");
    if (!q) throw new DemoError(404, "quote not found", "not_found");
    return { quote: quoteDetail(q), company: { name: "Brightline IT", phone: "(303) 555-0100", email: "sales@brightline-it.example", website: "https://brightline-it.example", address: "1550 Wynkoop St, Denver, CO 80202" } };
  });
  on("POST", "/public/quotes/:key/:answer", () => { throw notSaved(); });

  // Recurring invoices.
  get("/billing/recurring", (c) => list(recurring.map(recurringView), c, { search: ["name", "client_name"], defaultSort: "name" }));
  get("/billing/recurring/:id", (c) => recurringView(find(recurring, c.params.id!, "recurring invoice")));
  const recurringBody = (b: Row): Row => {
    const out: Row = {};
    for (const k of ["name", "frequency", "notes", "auto_send", "autopay", "enabled", "net_days"]) if (k in b) out[k] = b[k];
    if (b.next_run) out.next_run = ymd(b.next_run);
    if (Array.isArray(b.items)) out.items = itemsFrom(b.items).map((it) => ({ product_id: it.product_id, description: it.description, quantity: it.quantity, unit_price: it.unit_price, tax_rate_id: it.tax_rate_id }));
    return out;
  };
  on("POST", "/billing/recurring", (c) => {
    const b = (c.body ?? {}) as Row;
    if (!clientRow(Number(b.client_id))) throw new DemoError(400, "choose a client", "validation");
    if (!String(b.name ?? "").trim()) throw new DemoError(400, "name is required", "validation");
    const r = { frequency: "monthly", next_run: firstOfMonth(1), last_run: null, net_days: null, auto_send: false, autopay: false, enabled: true, notes: null, items: [], ...recurringBody(b), id: newId(), client_id: Number(b.client_id), created_at: nowIso(), updated_at: nowIso() };
    recurring.push(r);
    return recurringView(r);
  });
  on("PATCH", "/billing/recurring/:id", (c) => {
    const r = find(recurring, c.params.id!, "recurring invoice");
    Object.assign(r, recurringBody((c.body ?? {}) as Row), { updated_at: nowIso() });
    return recurringView(r);
  });
  on("DELETE", "/billing/recurring/:id", (c) => {
    const r = find(recurring, c.params.id!, "recurring invoice");
    recurring.splice(recurring.indexOf(r), 1);
    return { ok: true, action: "delete" };
  });
  on("POST", "/billing/recurring/:id/run", (c) => {
    const r = find(recurring, c.params.id!, "recurring invoice");
    const inv = createInvoice({ client_id: r.client_id, recurring_id: r.id, notes: r.notes, items: recurringLines(r), due_date: r.net_days != null ? addDays(today(), r.net_days) : undefined });
    r.last_run = today();
    return { invoice_id: inv.id };
  });

  // Agreements.
  get("/billing/agreements", (c) => {
    const status = c.query.get("status");
    const cid = Number(c.query.get("client_id")) || null;
    const rows = agreements.filter((a) => (!status || a.status === status) && (!cid || a.client_id === cid)).map(agreementRow)
      .filter((a) => c.query.get("still_covering") !== "1" || a.still_covering);
    const active = rows.filter((a) => a.status === "active");
    const perMonth = (a: Row) => a.period_amount / (a.frequency === "quarterly" ? 3 : a.frequency === "annual" ? 12 : 1);
    return { ...list(rows, without(c, "status", "still_covering"), { search: ["name", "client_name"], defaultSort: "client_name" }), active_count: active.length, still_covering_count: rows.filter((a) => a.still_covering).length, monthly_amount: Math.round(active.reduce((n, a) => n + perMonth(a), 0) * 100) / 100 };
  });
  get("/billing/agreements/:id", (c) => agreementDetail(find(agreements, c.params.id!, "agreement")));
  get("/billing/agreements/:id/preview", (c) => {
    const a = find(agreements, c.params.id!, "agreement");
    const start = a.next_bill_on ?? a.starts_on;
    return {
      period_start: D(start), period: periodLabel(start, a.frequency),
      items: agreementLines(a, start).map((it) => ({ description: it.description, quantity: String(it.quantity), unit_price: it.unit_price.toFixed(2), tax_rate_id: it.tax_rate_id })),
    };
  });
  on("POST", "/billing/agreements/:id/bill", (c) => {
    const a = find(agreements, c.params.id!, "agreement");
    if (a.status !== "active") throw new DemoError(409, "Only an active agreement can be billed.", "not_active");
    const start = a.next_bill_on ?? a.starts_on;
    // A new period's invoice is left as a draft in the demo, even when the agreement would email it.
    const inv = createInvoice({ client_id: a.client_id, agreement_id: a.id, issue_date: today(), items: agreementLines(a, start) });
    a.last_billed_on = start;
    a.next_bill_on = advance(start, a.frequency);
    return { invoice_id: inv.id, emailed: false };
  });

  // Quotes.
  get("/billing/quotes", (c) => {
    const status = c.query.get("status");
    const rows = quotes.map(quoteRow).filter((q) => !status || status.split(",").includes(q.status));
    return sortedList(rows, without(c, "status"), { client: "client_name", number: "number" }, "-number", ["display_number", "title", "client_name"]);
  });
  get("/billing/quotes/:id", (c) => quoteDetail(find(quotes, c.params.id!, "quote")));
  on("POST", "/billing/quotes", (c) => {
    const b = (c.body ?? {}) as Row;
    if (!clientRow(Number(b.client_id))) throw new DemoError(400, "choose a client", "validation");
    if (!String(b.title ?? "").trim()) throw new DemoError(400, "title is required", "validation");
    const q = createQuote({ client_id: Number(b.client_id), title: String(b.title).trim(), contact_id: b.contact_id || null, intro: b.intro || null, internal_note: b.internal_note || null, items: itemsFrom(b.items) });
    return quoteDetail(q);
  });
  on("PATCH", "/billing/quotes/:id", (c) => {
    const q = find(quotes, c.params.id!, "quote");
    if (!["draft", "sent"].includes(q.status)) throw new DemoError(409, "Only draft and sent quotes can change.", "locked");
    const b = (c.body ?? {}) as Row;
    if ("title" in b && String(b.title ?? "").trim()) q.title = String(b.title).trim();
    if ("contact_id" in b) q.contact_id = b.contact_id || null;
    for (const k of ["intro", "terms", "internal_note"]) if (k in b) q[k] = b[k] || null;
    if (b.issue_date) q.issue_date = ymd(b.issue_date);
    if (b.clear_expires_on) q.expires_on = null;
    else if (b.expires_on) q.expires_on = ymd(b.expires_on);
    if (Array.isArray(b.items)) q.items = itemsFrom(b.items);
    q.updated_at = nowIso();
    return quoteDetail(q);
  });
  on("DELETE", "/billing/quotes/:id", (c) => {
    const q = find(quotes, c.params.id!, "quote");
    if (!["draft", "declined"].includes(q.status)) throw new DemoError(409, "Only draft and declined quotes can be deleted.", "locked");
    quotes.splice(quotes.indexOf(q), 1);
    return { ok: true, action: "delete" };
  });
  on("POST", "/billing/quotes/:id/:action", (c) => {
    const q = find(quotes, c.params.id!, "quote");
    const b = (c.body ?? {}) as Row;
    const stamp = nowIso();
    switch (c.params.action) {
      case "send":
        if (b.email !== false) throw unavailable("Sending email");
        Object.assign(q, { status: "sent", sent_at: stamp });
        return { emailed: false };
      case "accept": {
        if (!["draft", "sent"].includes(q.status)) throw new DemoError(409, "This quote has already been answered.", "answered");
        Object.assign(q, { status: "accepted", accepted_at: stamp, accepted_by: b.name || me.name });
        if (b.create_project) {
          const p = { id: newId(), client_id: q.client_id, name: q.title, description: q.intro ?? "", status: "planned", manager_id: me.id, starts_on: null, due_on: null, budget_hours: null, budget_amount: money(quoteCents(q).subtotal), quote_id: q.id, completed_at: null, created_at: stamp, updated_at: stamp };
          projects.push(p);
          q.project_id = p.id;
        }
        return {};
      }
      case "decline":
        Object.assign(q, { status: "declined", declined_at: stamp, decline_reason: b.reason || null });
        return {};
      case "reopen":
        if (q.status === "invoiced") throw new DemoError(409, "An invoiced quote cannot be reopened.", "invoiced");
        Object.assign(q, { status: "draft", sent_at: null, accepted_at: null, accepted_by: null, declined_at: null, decline_reason: null });
        return {};
      case "invoice": {
        if (q.status !== "accepted") throw new DemoError(409, "Only an accepted quote can be invoiced.", "not_accepted");
        const inv = createInvoice({ client_id: q.client_id, quote_id: q.id, notes: q.title, items: q.items.map((it) => item({ product_id: it.product_id, description: it.description, quantity: it.quantity, unit_price: it.unit_price, tax_rate_id: it.tax_rate_id })) });
        Object.assign(q, { status: "invoiced", invoice_id: inv.id });
        return { invoice_id: inv.id };
      }
      case "duplicate": {
        const copy = createQuote({ client_id: q.client_id, title: `${q.title} (copy)`, contact_id: q.contact_id, intro: q.intro, items: q.items.map((it) => item({ product_id: it.product_id, description: it.description, quantity: it.quantity, unit_price: it.unit_price, tax_rate_id: it.tax_rate_id })) });
        return { quote_id: copy.id };
      }
    }
    throw new DemoError(404, "not found", "not_found");
  });

  // Ticket materials.
  get("/billing/materials", (c) => {
    const q = c.query;
    let rows = materials.map(materialView);
    const statuses = (q.get("status") ?? "").split(",").filter(Boolean);
    if (statuses.length) rows = rows.filter((m) => statuses.includes(m.status));
    if (q.get("unbilled") === "1") rows = rows.filter((m) => m.billable && !m.invoice_id);
    if (q.get("unordered") === "1") rows = rows.filter((m) => m.status === "requested" && !m.purchase_item_id && !m.from_stock);
    return list(rows, without(c, "status", "unbilled", "unordered"), { search: ["description", "product_name", "sku", "ticket_subject"], filters: ["ticket_id"], defaultSort: "created_at" });
  });
  on("POST", "/billing/materials", (c) => {
    const b = (c.body ?? {}) as Row;
    const t = ticketById(Number(b.ticket_id));
    if (!t) throw new DemoError(400, "ticket_id is required", "validation");
    const p = productOf(b.product_id);
    const cost = b.unit_cost ?? p?.cost ?? null;
    const price = b.unit_price ?? p?.unit_price ?? (cost != null ? Math.round(cost * (1 + settings.material_markup_percent / 100) * 100) / 100 : null);
    const fromStock = !!b.from_stock && !!p?.is_stocked;
    const qty = Number(b.quantity ?? 1);
    if (fromStock && p) p.stock_qty = Math.max(0, p.stock_qty - qty);
    const m = {
      id: newId(), ticket_id: t.id, product_id: p?.id ?? null, description: String(b.description || p?.name || "").trim(), quantity: qty, unit_cost: cost, unit_price: price,
      tax_rate_id: b.tax_rate_id ?? (p?.taxable ? clientTax[t.client_id] ?? null : null), billable: b.billable ?? true, from_stock: fromStock,
      status: fromStock ? "used" : b.status ?? "requested", purchase_item_id: null, invoice_id: null, notes: b.notes || null, added_by: me.id, created_at: nowIso(), updated_at: nowIso(),
    };
    if (!m.description) throw new DemoError(400, "description is required", "validation");
    materials.push(m);
    return materialView(m);
  });
  on("PATCH", "/billing/materials/:id", (c) => {
    const m = find(materials, c.params.id!, "material");
    const b = (c.body ?? {}) as Row;
    if (m.invoice_id && Object.keys(b).some((k) => k !== "notes")) throw new DemoError(409, "This part is on an invoice; only its notes can change.", "invoiced");
    for (const k of ["description", "quantity", "unit_cost", "unit_price", "tax_rate_id", "billable", "status", "notes"]) if (k in b) m[k] = b[k];
    if (b.clear_tax) m.tax_rate_id = null;
    m.updated_at = nowIso();
    return materialView(m);
  });
  on("DELETE", "/billing/materials/:id", (c) => {
    const m = find(materials, c.params.id!, "material");
    if (m.invoice_id) throw new DemoError(409, "This part is on an invoice.", "invoiced");
    if (m.from_stock) { const p = productOf(m.product_id); if (p) p.stock_qty += m.quantity; }
    materials.splice(materials.indexOf(m), 1);
    return { ok: true, action: "delete" };
  });

  // Purchases. Creating and editing purchase orders is not kept; status changes are.
  get("/billing/purchases", (c) => {
    const q = c.query;
    let rows = purchases;
    const status = q.get("status");
    if (status === "open") rows = rows.filter((p) => ["draft", "ordered"].includes(p.status));
    else if (status) rows = rows.filter((p) => status.split(",").includes(p.status));
    const paid = q.get("paid");
    if (paid) rows = rows.filter((p) => p.paid === (paid === "1"));
    const cid = q.get("client_id");
    if (cid) rows = rows.filter((p) => String(p.client_id) === cid || p.items.some((it: Row) => String(ticketById(materials.find((m) => m.id === it.ticket_material_id)?.ticket_id)?.client_id) === cid));
    for (const k of ["ticket_id", "vendor_id", "payment_method_id"]) {
      const v = q.get(k);
      if (v) rows = rows.filter((p) => String(p[k]) === v);
    }
    const from = q.get("from");
    const to = q.get("to");
    if (from) rows = rows.filter((p) => p.order_date && p.order_date >= from);
    if (to) rows = rows.filter((p) => p.order_date && p.order_date <= to);
    const view = rows.map(purchaseRow);
    const text = (q.get("q") ?? "").trim().toLowerCase();
    const hits = text ? view.filter((p) => [p.po_number, p.vendor, p.reference, p.client_name].some((s) => String(s ?? "").toLowerCase().includes(text))) : view;
    const live = hits.filter((p) => p.status !== "canceled");
    const res = sortedList(hits, without(c, "status", "paid", "client_id", "ticket_id", "vendor_id", "payment_method_id", "from", "to", "q"), { vendor: "vendor", client: "client_name" }, "-number", []);
    return {
      ...res, sum_total: Math.round(live.reduce((n, p) => n + p.total, 0) * 100) / 100,
      sum_unpaid: Math.round(live.filter((p) => !p.paid).reduce((n, p) => n + p.total, 0) * 100) / 100,
    };
  });
  get("/billing/purchases/:id", (c) => purchaseDetail(find(purchases, c.params.id!, "purchase")));
  on("POST", "/billing/purchases", () => { throw notSaved(); });
  on("PATCH", "/billing/purchases/:id", () => { throw notSaved(); });
  on("DELETE", "/billing/purchases/:id", () => { throw notSaved(); });
  on("POST", "/billing/purchases/:id/:action", (c) => {
    const p = find(purchases, c.params.id!, "purchase");
    const from: Record<string, [string[], string]> = { order: [["draft"], "ordered"], receive: [["draft", "ordered"], "received"], cancel: [["draft", "ordered"], "canceled"], reopen: [["canceled", "received"], ""] };
    const rule = from[c.params.action!];
    if (!rule) throw new DemoError(404, "not found", "not_found");
    if (!rule[0].includes(p.status)) throw new DemoError(409, `A ${p.status} purchase cannot do that.`, "bad_status");
    const next = rule[1] || (p.status === "canceled" ? "draft" : "ordered");
    p.status = next;
    if (next === "ordered" && !p.order_date) p.order_date = today();
    if (next === "received") p.received_date = today();
    if (next !== "received") p.received_date = null;
    p.updated_at = nowIso();
    return purchaseDetail(p);
  });

  // Accounting sync reads as "off" (not set up); connecting or changing it needs a live server.
  get("/accounting", () => ({
    settings: {
      provider: "", client_id: "", sandbox: false, xero_scopes: "", sync_from: day(0), auto_sync: false, sync_payments: true, sync_purchases: false, sync_payouts: false,
      new_customers: "wait", new_vendors: "wait", us_sales_tax: true, map: {},
    },
    catalog: { fetched_at: null, counts: {}, refresh_requested: false }, connected: false, has_client_secret: false, has_qbd_password: false,
    redirect_url: `${window.location.origin}/api/v1/accounting/callback`, qbwc_url: `${window.location.origin}/api/v1/accounting/qbwc`,
    counts: {}, pending: 0, sync_from: D(day(0)),
    checklist: { ready: false, items: [{ key: "provider", label: "Choose an accounting system", done: false, required: true, tab: "setup" }] },
    mapping: [],
    billing: { card_enabled: settings.card_enabled, ach_enabled: settings.ach_enabled, card_fee_enabled: settings.card_fee_enabled, stripe_configured: settings.stripe_configured },
    review: { client: null, vendor: null },
    connection: { company: "", connected_at: null, connected_by: "", last_pass_at: null, last_error: "", qbwc_at: null },
    company: null, new_company: null,
  }));
  get("/accounting/records", () => ({ items: [], total: 0 }));
  get("/accounting/catalog", () => ({ items: [], total: 0 }));
  on("*", "/accounting/:a", () => { throw unavailable("Accounting sync"); });
  on("*", "/accounting/:a/:b", () => { throw unavailable("Accounting sync"); });
  on("*", "/accounting/:a/:b/:c", () => { throw unavailable("Accounting sync"); });
  on("PUT", "/accounting", () => { throw unavailable("Accounting sync"); });
}
