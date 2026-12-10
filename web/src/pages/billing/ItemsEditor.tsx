// Line-item editor shared by invoices and recurring invoices, with live totals computed the way the server does.
import * as Popover from "@radix-ui/react-popover";
import { useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Package, Plus, Search, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { Badge, Button, cx, Select, Spinner, Textarea, useDebounced } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { DecimalInput, type InvoiceItem, type Product, type TaxRate } from "./common";
import { centsText, fmtCents, fmtMoney, fmtPercent, fmtQty, fromNumber, lineAmountCents, lineTaxCents, parseScaled, scaledText } from "./money";

export type Line = {
  key: string;
  /** "time" and "material" lines bill ticket work; they are sent back unchanged so the server keeps the link. */
  kind: "item" | "time" | "material";
  product_id: number | null;
  ticket_id: number | null;
  ticket_number: number | null;
  material_id: number | null;
  /** The time entries a time line bills (sent back unchanged). */
  time_entry_ids: number[] | null;
  work_type_id: number | null;
  unit: string | null;
  description: string;
  /** What the user typed; parsed with parseScaled. */
  quantity: string;
  unit_price: string;
  tax_rate_id: number | null;
  /** Percent stored on the saved line, used when its tax rate has since been archived. */
  saved_tax_percent: number | null;
};

let nextKey = 1;
const newKey = () => `l${nextKey++}`;

export function blankLine(): Line {
  return { key: newKey(), kind: "item", product_id: null, ticket_id: null, ticket_number: null, material_id: null, time_entry_ids: null, work_type_id: null, unit: null, description: "", quantity: "1", unit_price: "", tax_rate_id: null, saved_tax_percent: null };
}

type SavedItem = Partial<InvoiceItem> & { description: string };

export function linesFromItems(items: SavedItem[] | null | undefined): Line[] {
  return (items ?? []).map((it) => ({
    key: newKey(),
    kind: it.kind === "time" || it.kind === "material" ? it.kind : "item",
    product_id: it.product_id ?? null,
    ticket_id: it.ticket_id ?? null,
    ticket_number: it.ticket_number ?? null,
    material_id: it.material_id ?? null,
    time_entry_ids: it.time_entry_ids ?? null,
    work_type_id: it.work_type_id ?? null,
    unit: it.unit ?? null,
    description: it.description ?? "",
    quantity: scaledText(fromNumber(it.quantity ?? 1, 3), 3),
    unit_price: centsText(fromNumber(it.unit_price ?? 0, 2)),
    tax_rate_id: it.tax_rate_id ?? null,
    saved_tax_percent: it.tax_percent ?? null,
  }));
}

export function lineFromProduct(p: Product): Line {
  return {
    ...blankLine(),
    product_id: p.id,
    unit: p.unit,
    description: p.description ? `${p.name}: ${p.description}` : p.name,
    unit_price: centsText(fromNumber(p.unit_price, 2)),
    tax_rate_id: p.taxable ? p.tax_rate_id : null,
  };
}

export type LineMath = { qtyMilli: number | null; priceCents: number | null; percentMilli: number; amountCents: number; taxCents: number };

/** The numbers for one line. An unparseable quantity or price counts as zero so the totals stay readable while typing. */
export function lineMath(line: Line, rates: TaxRate[], taxExempt: boolean): LineMath {
  const qtyMilli = parseScaled(line.quantity, 3);
  const priceCents = line.unit_price.trim() === "" ? 0 : parseScaled(line.unit_price, 2);
  let percentMilli = 0;
  if (!taxExempt && line.tax_rate_id) {
    const rate = rates.find((r) => r.id === line.tax_rate_id);
    percentMilli = fromNumber(rate ? rate.percent : line.saved_tax_percent, 3);
  }
  const amountCents = qtyMilli !== null && priceCents !== null && qtyMilli >= 0 ? lineAmountCents(qtyMilli, priceCents) : 0;
  return { qtyMilli, priceCents, percentMilli, amountCents, taxCents: lineTaxCents(amountCents, percentMilli) };
}

export type Totals = { subtotalCents: number; taxCents: number; totalCents: number };

export function computeTotals(lines: Line[], rates: TaxRate[], taxExempt: boolean): Totals {
  let subtotalCents = 0;
  let taxCents = 0;
  for (const l of lines) {
    const m = lineMath(l, rates, taxExempt);
    subtotalCents += m.amountCents;
    taxCents += m.taxCents;
  }
  return { subtotalCents, taxCents, totalCents: subtotalCents + taxCents };
}

const lineError = (line: Line): { description?: string; quantity?: string; unit_price?: string } => {
  const out: { description?: string; quantity?: string; unit_price?: string } = {};
  if (!line.description.trim()) out.description = "needs a description";
  const q = parseScaled(line.quantity, 3);
  if (q === null) out.quantity = "needs a quantity with at most three decimal places";
  else if (q < 0) out.quantity = "cannot have a negative quantity; use a negative price for a credit";
  else if (q > 1e12) out.quantity = "has a quantity that is too large";
  if (line.unit_price.trim() !== "") {
    const p = parseScaled(line.unit_price, 2);
    if (p === null) out.unit_price = "needs a price with at most two decimal places";
    else if (Math.abs(p) > 1e11) out.unit_price = "has a price that is too large";
  }
  return out;
};

/** First problem that would stop a save, in words, or null when the lines are ready. */
export function validateLines(lines: Line[], opts: { requireOne?: boolean } = {}): string | null {
  if (opts.requireOne && lines.length === 0) return "Add at least one line.";
  for (let i = 0; i < lines.length; i++) {
    const e = lineError(lines[i]!);
    const first = e.description ?? e.quantity ?? e.unit_price;
    if (first) return `Line ${i + 1} ${first}.`;
  }
  return null;
}

/** Request body for the lines. Amounts go as plain decimals taken from the parsed integers. */
export function linesPayload(lines: Line[], opts: { template?: boolean } = {}) {
  return lines.map((l) => {
    const base = {
      product_id: l.product_id,
      description: l.description.trim(),
      quantity: Number(scaledText(parseScaled(l.quantity, 3) ?? 1000, 3)),
      unit_price: Number(centsText(l.unit_price.trim() === "" ? 0 : (parseScaled(l.unit_price, 2) ?? 0))),
      tax_rate_id: l.tax_rate_id,
    };
    return opts.template ? base : { ...base, kind: l.kind, ticket_id: l.ticket_id, material_id: l.material_id, time_entry_ids: l.time_entry_ids, work_type_id: l.work_type_id };
  });
}

/** Comparable form of the lines for dirty checks. */
export function linesSignature(lines: Line[]): string {
  return JSON.stringify(lines.map((l) => [l.kind, l.product_id, l.ticket_id, l.material_id, l.description, l.quantity, l.unit_price, l.tax_rate_id]));
}

// ---------------------------------------------------------------- product picker

/**
 * Button that opens a searchable list of catalog items. `kind` limits it to services or parts, `stockedOnly` to parts
 * kept on the shelf (the list then shows how many are on hand), and `showCost` shows what the item costs instead of its tax.
 */
export function ProductPicker({ onPick, currency, label = "Add from catalog", kind, stockedOnly, showCost, variant = "secondary" }: {
  onPick: (p: Product) => void; currency: string; label?: string; kind?: "service" | "part"; stockedOnly?: boolean; showCost?: boolean; variant?: "secondary" | "primary";
}) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);
  const dq = useDebounced(q, 150);
  const { data, isLoading, error } = useQuery({
    queryKey: ["lookup", "/billing/products", "picker", dq, kind ?? ""],
    queryFn: () => api.get<List<Product>>("/billing/products/", { q: dq, limit: 100, sort: "name", kind }),
    enabled: open,
    staleTime: 15_000,
  });
  const items = (data?.items ?? []).filter((p) => !stockedOnly || p.is_stocked);
  useEffect(() => setActive(0), [dq, items.length]);
  const pick = (p: Product) => {
    onPick(p);
    setOpen(false);
    setQ("");
  };
  return (
    <Popover.Root open={open} onOpenChange={(o) => { setOpen(o); if (!o) setQ(""); }}>
      <Popover.Trigger asChild>
        <Button size="sm" variant={variant} icon={Package}>{label}</Button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content align="start" sideOffset={6} className="animate-in z-50 w-[420px] max-w-[calc(100vw-2rem)] rounded-xl border border-ink-200 bg-white shadow-pop">
          <div className="relative border-b border-ink-100 p-2">
            <Search className="pointer-events-none absolute top-1/2 left-4.5 size-4 -translate-y-1/2 text-ink-400" />
            <input
              autoFocus
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(items.length - 1, a + 1)); }
                if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(0, a - 1)); }
                if (e.key === "Enter" && items[active]) { e.preventDefault(); pick(items[active]!); }
              }}
              placeholder="Search products and services…"
              aria-label="Search products and services"
              className="h-9 w-full rounded-md border border-ink-200 bg-white pr-3 pl-8 text-sm placeholder:text-ink-400 focus:border-brand-500 focus:ring-2 focus:ring-brand-500/20 focus:outline-none"
            />
          </div>
          <div className="max-h-72 overflow-y-auto p-1" role="listbox" aria-label="Products">
            {isLoading ? (
              <div className="flex justify-center py-6"><Spinner /></div>
            ) : error ? (
              <p className="px-3 py-5 text-center text-[13px] text-red-700">Could not load the catalog.</p>
            ) : items.length === 0 ? (
              <p className="px-3 py-5 text-center text-[13px] text-ink-500">{dq ? "No products match." : stockedOnly ? "No stocked parts in the catalog. Mark a part as a stocked item under Billing, Products." : "The catalog is empty. Add products under Billing, Products."}</p>
            ) : items.map((p, i) => (
              <button
                key={p.id}
                type="button"
                role="option"
                aria-selected={i === active}
                onMouseEnter={() => setActive(i)}
                onClick={() => pick(p)}
                className={cx("flex w-full items-center gap-3 rounded-md px-2.5 py-1.5 text-left", i === active && "bg-ink-100")}
              >
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm text-ink-900">{p.name}</span>
                  <span className="block truncate text-[12px] text-ink-500">
                    {[p.sku, p.category, p.description].filter(Boolean).join(" · ") || "No description"}
                  </span>
                </span>
                <span className="shrink-0 text-right">
                  <span className="block text-[13px] text-ink-900 tabular-nums">{fmtMoney(p.unit_price, currency)}{p.unit ? <span className="text-ink-500"> / {p.unit}</span> : null}</span>
                  <span className="block text-[12px] text-ink-500">
                    {stockedOnly
                      ? <span className={Number(p.stock_qty) > 0 ? "text-emerald-700" : "text-red-600"}>{fmtQty(p.stock_qty)} on hand</span>
                      : showCost ? (p.cost !== null && p.cost !== undefined ? `Cost ${fmtMoney(p.cost, currency)}` : "No cost on file")
                      : p.taxable && p.tax_rate_id ? `${p.tax_rate_name} ${fmtPercent(p.tax_percent)}` : "No tax"}
                  </span>
                </span>
              </button>
            ))}
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

// ---------------------------------------------------------------- editor

const th = "px-2 py-2 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase";

/** "Time" or "Material" tag with the ticket it bills. Plain lines show nothing. */
function TicketLink({ line, ticketHref }: { line: Pick<Line, "ticket_id" | "ticket_number" | "kind">; ticketHref?: (ticketId: number) => string }) {
  if (line.kind !== "time" && line.kind !== "material") return null;
  return (
    <span className="mt-1 flex items-center gap-1.5 text-[12px] text-ink-500">
      <Badge tone={line.kind === "time" ? "blue" : "purple"}>{line.kind === "time" ? "Time" : "Material"}</Badge>
      {line.ticket_id && ticketHref ? (
        <Link to={ticketHref(line.ticket_id)} className="font-medium text-brand-700 hover:underline">
          {line.ticket_number ? `Ticket #${line.ticket_number}` : "Open ticket"}
        </Link>
      ) : line.ticket_number ? <span>Ticket #{line.ticket_number}</span> : null}
    </span>
  );
}

/**
 * Editable invoice lines. `showErrors` marks the fields that would stop a save (set it after a failed save attempt).
 */
export function ItemsEditor({ lines, onChange, rates, taxExempt, currency, showErrors, ticketHref }: {
  lines: Line[]; onChange: (lines: Line[]) => void; rates: TaxRate[]; taxExempt: boolean; currency: string; showErrors?: boolean;
  ticketHref?: (ticketId: number) => string;
}) {
  const focusKey = useRef<string | null>(null);
  const update = (key: string, patch: Partial<Line>) => onChange(lines.map((l) => (l.key === key ? { ...l, ...patch } : l)));
  const move = (i: number, by: number) => {
    const j = i + by;
    if (j < 0 || j >= lines.length) return;
    const next = [...lines];
    [next[i], next[j]] = [next[j]!, next[i]!];
    onChange(next);
  };
  const add = (line: Line) => {
    focusKey.current = line.key;
    onChange([...lines, line]);
  };

  return (
    <div>
      {lines.length === 0 ? (
        <p className="px-4 py-8 text-center text-[13px] text-ink-500">No lines yet.</p>
      ) : (
        <div className="relative overflow-x-auto">
          <table className="w-full min-w-[640px] border-collapse text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 bg-ink-50/60">
                <th className={cx(th, "w-8 pl-3")}><span className="sr-only">Order</span></th>
                <th className={th}>Description</th>
                <th className={cx(th, "w-[80px] text-right")}>Quantity</th>
                <th className={cx(th, "w-[108px] text-right")}>Unit price</th>
                <th className={cx(th, "w-[216px]")}>Tax</th>
                <th className={cx(th, "w-[104px] text-right")}>Amount</th>
                <th className={cx(th, "w-9 pr-3")}><span className="sr-only">Remove</span></th>
              </tr>
            </thead>
            <tbody>
              {lines.map((line, i) => {
                const m = lineMath(line, rates, taxExempt);
                const err = showErrors ? lineError(line) : {};
                const credit = m.amountCents < 0;
                const archivedRate = line.tax_rate_id && !rates.some((r) => r.id === line.tax_rate_id);
                return (
                  <tr key={line.key} className="border-b border-ink-100 align-top last:border-0">
                    <td className="py-2 pl-3">
                      <div className="flex flex-col">
                        <button type="button" aria-label={`Move line ${i + 1} up`} disabled={i === 0} onClick={() => move(i, -1)} className="rounded p-0.5 text-ink-400 hover:bg-ink-100 hover:text-ink-800 disabled:pointer-events-none disabled:opacity-30">
                          <ArrowUp className="size-3.5" />
                        </button>
                        <button type="button" aria-label={`Move line ${i + 1} down`} disabled={i === lines.length - 1} onClick={() => move(i, 1)} className="rounded p-0.5 text-ink-400 hover:bg-ink-100 hover:text-ink-800 disabled:pointer-events-none disabled:opacity-30">
                          <ArrowDown className="size-3.5" />
                        </button>
                      </div>
                    </td>
                    <td className="px-2 py-2">
                      <Textarea
                        rows={1}
                        aria-label={`Line ${i + 1} description`}
                        aria-invalid={!!err.description || undefined}
                        placeholder="Description"
                        value={line.description}
                        maxLength={1000}
                        ref={(el) => {
                          if (el && focusKey.current === line.key) {
                            focusKey.current = null;
                            el.focus();
                          }
                        }}
                        onChange={(e) => update(line.key, { description: e.target.value })}
                        className={cx("field-sizing-content min-h-9 resize-none py-[7px]! leading-snug!", err.description && "border-red-400!")}
                      />
                      <TicketLink line={line} ticketHref={ticketHref} />
                    </td>
                    <td className="px-2 py-2">
                      <DecimalInput ariaLabel={`Line ${i + 1} quantity`} value={line.quantity} invalid={!!err.quantity} onChange={(v) => update(line.key, { quantity: v })} />
                      {line.unit && <div className="mt-0.5 truncate text-right text-[11.5px] text-ink-400">{line.unit}</div>}
                    </td>
                    <td className="px-2 py-2">
                      <DecimalInput ariaLabel={`Line ${i + 1} unit price`} value={line.unit_price} placeholder="0.00" invalid={!!err.unit_price} onChange={(v) => update(line.key, { unit_price: v })} />
                    </td>
                    <td className="px-2 py-2">
                      <Select
                        aria-label={`Line ${i + 1} tax`}
                        value={line.tax_rate_id ?? ""}
                        onChange={(e) => update(line.key, { tax_rate_id: e.target.value ? Number(e.target.value) : null })}
                      >
                        <option value="">No tax</option>
                        {archivedRate && <option value={line.tax_rate_id!}>Archived rate ({fmtPercent(line.saved_tax_percent)})</option>}
                        {rates.map((r) => <option key={r.id} value={r.id}>{r.name} ({fmtPercent(r.percent)})</option>)}
                      </Select>
                      {line.tax_rate_id && (
                        <div className="mt-0.5 text-right text-[11.5px] text-ink-400 tabular-nums">
                          {taxExempt ? "Client is tax exempt" : `Tax ${fmtCents(m.taxCents, currency)}`}
                        </div>
                      )}
                    </td>
                    <td className="px-2 py-2 text-right">
                      <div className={cx("flex h-9 items-center justify-end font-medium tabular-nums", credit ? "text-emerald-700" : "text-ink-900")}>{fmtCents(m.amountCents, currency)}</div>
                      {credit && <Badge tone="green">Credit</Badge>}
                    </td>
                    <td className="py-2 pr-3">
                      <button type="button" aria-label={`Remove line ${i + 1}`} onClick={() => onChange(lines.filter((l) => l.key !== line.key))} className="mt-1 rounded p-1.5 text-ink-400 hover:bg-red-50 hover:text-red-700">
                        <Trash2 className="size-4" />
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2 border-t border-ink-100 px-3 py-2.5">
        <ProductPicker currency={currency} onPick={(p) => add(lineFromProduct(p))} />
        <Button size="sm" icon={Plus} onClick={() => add(blankLine())}>Add line</Button>
        <span className="ml-auto text-[12px] text-ink-500">{lines.some((l) => l.kind !== "item") ? "Removing a time or material line puts that work back on the unbilled list. " : ""}Use a negative unit price for a discount or credit.</span>
      </div>
    </div>
  );
}

/** Read-only lines with the server's amounts. */
export function ItemsTable({ items, currency, ticketHref }: { items: InvoiceItem[]; currency: string; ticketHref?: (ticketId: number) => string }) {
  if (!items.length) return <p className="px-4 py-8 text-center text-[13px] text-ink-500">This invoice has no lines.</p>;
  return (
    <div className="relative overflow-x-auto">
      <table className="w-full border-collapse text-left text-[13.5px]">
        <thead>
          <tr className="border-b border-ink-100 bg-ink-50/60">
            <th className={cx(th, "pl-4")}>Description</th>
            <th className={cx(th, "text-right")}>Quantity</th>
            <th className={cx(th, "text-right")}>Unit price</th>
            <th className={cx(th, "text-right")}>Tax</th>
            <th className={cx(th, "pr-4 text-right")}>Amount</th>
          </tr>
        </thead>
        <tbody>
          {items.map((it) => {
            const credit = Number(it.amount) < 0;
            return (
              <tr key={it.id} className="border-b border-ink-100 align-top last:border-0">
                <td className="py-2.5 pr-2 pl-4">
                  <div className="break-words whitespace-pre-wrap text-ink-900">{it.description}</div>
                  <TicketLink line={it} ticketHref={ticketHref} />
                </td>
                <td className="px-2 py-2.5 text-right whitespace-nowrap tabular-nums">{fmtQty(it.quantity)}{it.unit ? <span className="text-ink-400"> {it.unit}</span> : null}</td>
                <td className="px-2 py-2.5 text-right whitespace-nowrap tabular-nums">{fmtMoney(it.unit_price, currency)}</td>
                <td className="px-2 py-2.5 text-right whitespace-nowrap text-ink-600 tabular-nums">
                  {Number(it.tax_percent) > 0 ? <>{fmtMoney(it.tax_amount, currency)} <span className="text-ink-400">({fmtPercent(it.tax_percent)})</span></> : <span className="text-ink-300">—</span>}
                </td>
                <td className="py-2.5 pr-4 pl-2 text-right whitespace-nowrap">
                  <span className={cx("font-medium tabular-nums", credit ? "text-emerald-700" : "text-ink-900")}>{fmtMoney(it.amount, currency)}</span>
                  {credit && <div><Badge tone="green">Credit</Badge></div>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

/** Subtotal, tax, total rows. */
export function TotalsRows({ totals, currency, taxExempt }: { totals: Totals; currency: string; taxExempt?: boolean }) {
  const row = "flex items-center justify-between gap-4 py-1 text-[13.5px]";
  return (
    <div>
      <div className={row}><span className="text-ink-600">Subtotal</span><span className="tabular-nums text-ink-900">{fmtCents(totals.subtotalCents, currency)}</span></div>
      <div className={row}>
        <span className="text-ink-600">Tax{taxExempt ? " (tax exempt)" : ""}</span>
        <span className="tabular-nums text-ink-900">{fmtCents(totals.taxCents, currency)}</span>
      </div>
      <div className={cx(row, "mt-1 border-t border-ink-200 pt-2 text-[15px] font-semibold")}>
        <span className="text-ink-900">Total</span><span className="tabular-nums text-ink-900">{fmtCents(totals.totalCents, currency)}</span>
      </div>
    </div>
  );
}
