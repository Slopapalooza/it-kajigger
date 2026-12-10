// Product and service catalog, plus the tax rates that lines can use (also under Receivables settings).
import { Package, Plus } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router";
import { RecordForm, type FieldDef } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, EmptyState, PageHeader, Tabs, Tooltip } from "@/components/ui";
import { TaxRatesTable } from "./TaxRates";
import { Segmented } from "@/pages/automation/shared";
import { useCanEdit, useInvalidate } from "@/lib/scope";
import { ArchivedBadge, ArchivedToggle, dash, RowMenu, useArchiveActions } from "@/pages/psa/common";
import { DecimalInput, Money, useBillingSettings, currencySymbol, type Product } from "./common";
import { centsText, fmtCents, fmtPercent, fmtQty, fromNumber, parseScaled, scaledText, toCents } from "./money";

const asText = (v: unknown, scale: number, minDecimals: number) => (typeof v === "number" ? scaledText(fromNumber(v, scale), scale, minDecimals) : ((v as string | null | undefined) ?? ""));

function productFields(symbol: string): FieldDef[] {
  return [
    { name: "name", label: "Name", required: true, placeholder: "Managed workstation" },
    {
      name: "kind", label: "Kind", type: "select", required: true,
      help: "A part can be ordered on purchases, kept in stock and used on tickets. A service is labor, a subscription, or anything else you sell.", options: [{ value: "service", label: "Service" }, { value: "part", label: "Part" }],
    },
    { name: "description", label: "Description", type: "textarea", rows: 2 },
    { name: "category", label: "Category", placeholder: "Managed services", help: "Free text for grouping. Accounting can map a category to its own income account." },
    { name: "unit", label: "Unit", placeholder: "hour, device, user, month" },
    {
      name: "unit_price", label: "Unit price", type: "custom", required: true,
      render: (v, set) => <DecimalInput value={asText(v, 2, 2)} onChange={set} prefix={symbol} placeholder="0.00" ariaLabel="Unit price" />,
    },
    {
      name: "cost", label: "Cost", type: "custom", hint: "Updated when a purchase of this item is received.",
      render: (v, set) => <DecimalInput value={asText(v, 2, 2)} onChange={set} prefix={symbol} placeholder="0.00" ariaLabel="Cost" />,
    },
    { name: "sku", label: "SKU", placeholder: "Optional part number", mono: true },
    { name: "is_stocked", label: "Stocked item", type: "checkbox", placeholder: "Stocked item (kept on the shelf)", help: "Its on-hand count is tracked: received purchases add to it, and parts taken from stock for tickets subtract from it.", when: (v) => v.kind === "part" },
    {
      name: "stock_qty", label: "On hand", type: "custom", when: (v) => v.kind === "part" && !!v.is_stocked,
      render: (v, set) => <DecimalInput value={asText(v, 3, 0)} onChange={set} placeholder="0" ariaLabel="Quantity on hand" />,
    },
    { name: "taxable", label: "Taxable", type: "checkbox", placeholder: "Charge tax on this product" },
    {
      name: "tax_rate_id", label: "Tax rate", type: "lookup", lookup: { path: "/billing/tax-rates/", query: { sort: "name" } }, when: (v) => !!v.taxable,
    },
  ];
}

function productPayload(v: Record<string, any>): Record<string, any> {
  if (!String(v.name ?? "").trim()) throw new Error("Enter a name.");
  const text = asText(v.unit_price, 2, 2).trim();
  const cents = text === "" ? 0 : parseScaled(text, 2);
  if (cents === null) throw new Error("Enter the unit price as an amount with at most two decimal places.");
  if (Math.abs(cents) > 1e11) throw new Error("The unit price is too large.");
  const costText = asText(v.cost, 2, 2).trim();
  const cost = costText === "" ? null : parseScaled(costText, 2);
  if (costText !== "" && (cost === null || cost < 0)) throw new Error("Enter the cost as an amount of zero or more, with at most two decimal places.");
  const part = v.kind === "part";
  const stocked = part && !!v.is_stocked;
  const out: Record<string, any> = {
    ...v,
    name: String(v.name).trim(),
    kind: part ? "part" : "service",
    sku: String(v.sku ?? "").trim() || null,
    cost: cost === null ? null : Number(centsText(cost)),
    is_stocked: stocked,
    unit_price: Number(centsText(cents)),
    taxable: !!v.taxable,
    tax_rate_id: v.taxable ? (v.tax_rate_id ?? null) : null,
  };
  delete out.stock_qty;
  if (stocked) {
    const qty = parseScaled(asText(v.stock_qty, 3, 0).trim() || "0", 3);
    if (qty === null) throw new Error("Enter the quantity on hand as a number with at most three decimal places.");
    out.stock_qty = Number(scaledText(qty, 3));
  }
  return out;
}

function ProductsTab({ canWrite }: { canWrite: boolean }) {
  const invalidate = useInvalidate();
  const [archived, setArchived] = useState(false);
  const [editing, setEditing] = useState<Product | null | undefined>(undefined); // undefined = closed, null = new
  const [kind, setKind] = useState<"all" | "service" | "part">("all");
  const list = useList<Product>("/billing/products/", { archived: archived ? "1" : undefined, kind: kind === "all" ? undefined : kind }, { sort: "name" });
  const actions = useArchiveActions("/billing/products", "product");
  const settings = useBillingSettings();
  const cur = settings.data?.currency ?? "usd";

  const columns: Column<Product>[] = [
    {
      key: "name", header: "Name", sort: true, className: "w-full max-w-0 min-w-[220px]",
      cell: (p) => (
        <div className="min-w-0">
          <div className="flex items-center gap-2"><span className="truncate font-medium text-ink-900">{p.name}</span>{p.kind === "part" && <Badge tone="purple">Part</Badge>}<ArchivedBadge row={p} /></div>
          {(p.sku || p.description) && <div className="truncate text-[12px] text-ink-500">{[p.sku ? `SKU ${p.sku}` : null, p.description].filter(Boolean).join(" · ")}</div>}
        </div>
      ),
    },
    { key: "category", header: "Category", sort: true, className: "hidden min-[1400px]:table-cell", cell: (p) => (p.category ? <span className="whitespace-nowrap text-ink-700">{p.category}</span> : dash) },
    { key: "unit", header: "Unit", className: "hidden min-[1400px]:table-cell", cell: (p) => (p.unit ? <span className="whitespace-nowrap text-ink-700">{p.unit}</span> : dash) },
    { key: "unit_price", header: "Unit price", sort: true, className: "text-right", cell: (p) => <Money value={p.unit_price} currency={cur} className="font-medium text-ink-900" /> },
    ...(kind === "service" ? [] : [
      {
        key: "margin", header: "Margin", help: "Unit price minus cost, for parts with a cost. The cost updates when a purchase of the part is received.", className: "text-right max-xl:hidden",
        cell: (p: Product) => {
          if (p.kind !== "part" || p.cost === null || p.cost === undefined) return dash;
          const margin = toCents(p.unit_price) - toCents(p.cost);
          const price = toCents(p.unit_price);
          return (
            <Tooltip content={`Costs ${fmtCents(toCents(p.cost), cur)}`}>
              <span className={margin < 0 ? "whitespace-nowrap text-red-600 tabular-nums" : "whitespace-nowrap text-ink-700 tabular-nums"}>
                {fmtCents(margin, cur)}{price > 0 ? <span className="text-ink-400"> ({Math.round((margin * 100) / price)}%)</span> : null}
              </span>
            </Tooltip>
          );
        },
      },
      {
        key: "stock_qty", header: "On hand", help: "For stocked parts: received purchases add to it, and parts taken from stock for tickets subtract from it.", className: "text-right",
        cell: (p: Product) => (p.kind === "part" && p.is_stocked
          ? <span className={Number(p.stock_qty) <= 0 ? "font-medium text-red-600 tabular-nums" : "text-ink-800 tabular-nums"}>{fmtQty(p.stock_qty)}</span>
          : p.kind === "part" ? <span className="text-ink-400">Not stocked</span> : dash),
      },
    ] as Column<Product>[]),
    {
      key: "tax", header: "Tax",
      cell: (p) => (p.taxable && p.tax_rate_id
        ? <span className="whitespace-nowrap text-ink-700">{p.tax_rate_name} <span className="text-ink-400">({fmtPercent(p.tax_percent)})</span></span>
        : p.taxable ? <Badge tone="yellow">Taxable, no rate set</Badge> : <span className="text-ink-400">Not taxed</span>),
    },
    ...(canWrite ? [{
      key: "actions", header: "", className: "w-10 text-right",
      cell: (p: Product) => <RowMenu label={p.name} items={actions.menu(p, () => setEditing(p))} />,
    } as Column<Product>] : []),
  ];
  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New product</Button>;

  return (
    <>
      <DataTable
        columns={columns}
        list={list}
        onRowClick={canWrite ? (p) => !p.archived_at && setEditing(p) : undefined}
        searchPlaceholder="Search products…"
        toolbar={
          <>
            <Segmented<"all" | "service" | "part"> label="Kind" value={kind} onChange={setKind} options={[{ value: "all", label: "All" }, { value: "service", label: "Services" }, { value: "part", label: "Parts" }]} />
            <ArchivedToggle value={archived} onChange={setArchived} />
          </>
        }
        actions={newButton}
        empty={
          <EmptyState icon={Package} title={list.q || kind !== "all" ? "No products match" : archived ? "No archived products" : "No products yet"} action={!list.q && !archived && kind === "all" ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : archived ? undefined : "Add the services and items you bill for, so invoice lines can be filled in with one click."}
          </EmptyState>
        }
      />
      <RecordForm
        open={editing !== undefined}
        onClose={() => setEditing(undefined)}
        noun="product"
        path="/billing/products"
        fields={productFields(currencySymbol(cur))}
        record={editing}
        defaults={{ taxable: true, kind: kind === "part" ? "part" : "service" }}
        size="lg"
        transform={productPayload}
        onSaved={() => invalidate("list", "lookup")}
      />
    </>
  );
}

export default function Products() {
  const canWrite = useCanEdit("billing.edit");
  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") === "tax-rates" ? "tax-rates" : "products";
  return (
    <>
      <PageHeader icon={Package} title="Products" />
      <Tabs value={tab} onChange={(v) => setParams(v === "products" ? {} : { tab: v }, { replace: true })} tabs={[{ id: "products", label: "Products and services" }, { id: "tax-rates", label: "Tax rates" }]} />
      {tab === "products" ? <ProductsTab canWrite={canWrite} /> : <TaxRatesTable canWrite={canWrite} />}
    </>
  );
}
