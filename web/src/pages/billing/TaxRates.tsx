// Tax rates that products, invoice lines, and quote lines use. Shown under Billing > Products and under
// Administration > Receivables settings.
import { Percent, Plus } from "lucide-react";
import { useState } from "react";
import { RecordForm, type FieldDef } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, EmptyState } from "@/components/ui";
import { useInvalidate } from "@/lib/scope";
import { ArchivedBadge, ArchivedToggle, RowMenu, useArchiveActions } from "@/pages/psa/common";
import { DecimalInput, type TaxRate } from "./common";
import { fmtPercent, fromNumber, parseScaled, scaledText } from "./money";

const percentText = (v: unknown) => (typeof v === "number" ? scaledText(fromNumber(v, 3), 3, 0) : ((v as string | null | undefined) ?? ""));

const taxFields: FieldDef[] = [
  { name: "name", label: "Name", required: true, placeholder: "Sales tax" },
  {
    name: "percent", label: "Rate", type: "custom", required: true, hint: "Invoices keep the rate they were saved with; sent and paid invoices never change.",
    render: (v, set) => <DecimalInput value={percentText(v)} onChange={set} suffix="%" placeholder="7.25" ariaLabel="Rate in percent" />,
  },
];

function taxPayload(v: Record<string, any>): Record<string, any> {
  if (!String(v.name ?? "").trim()) throw new Error("Enter a name.");
  const milli = parseScaled(percentText(v.percent), 3);
  if (milli === null) throw new Error("Enter the rate as a percentage with at most three decimal places.");
  if (milli < 0 || milli > 100_000) throw new Error("The rate must be between 0 and 100 percent.");
  return { ...v, name: String(v.name).trim(), percent: Number(scaledText(milli, 3)) };
}

/** The tax rate list with add, edit, and archive. `dense` drops the search box, for the settings page. */
export function TaxRatesTable({ canWrite, dense }: { canWrite: boolean; dense?: boolean }) {
  const invalidate = useInvalidate();
  const [archived, setArchived] = useState(false);
  const [editing, setEditing] = useState<TaxRate | null | undefined>(undefined);
  const list = useList<TaxRate>("/billing/tax-rates/", { archived: archived ? "1" : undefined }, { sort: "name" });
  const actions = useArchiveActions("/billing/tax-rates", "tax rate");

  const columns: Column<TaxRate>[] = [
    { key: "name", header: "Name", sort: !dense, className: "w-full", cell: (r) => <span className="inline-flex items-center gap-2"><span className="font-medium text-ink-900">{r.name}</span><ArchivedBadge row={r} /></span> },
    { key: "percent", header: "Rate", sort: !dense, className: "text-right", cell: (r) => <span className="font-medium whitespace-nowrap text-ink-900 tabular-nums">{fmtPercent(r.percent)}</span> },
    ...(canWrite ? [{
      key: "actions", header: "", className: "w-10 text-right",
      cell: (r: TaxRate) => <RowMenu label={r.name} items={actions.menu(r, () => setEditing(r))} />,
    } as Column<TaxRate>] : []),
  ];
  const newButton = canWrite && (dense
    ? <Button size="sm" icon={Plus} onClick={() => setEditing(null)}>Add tax rate</Button>
    : <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New tax rate</Button>);

  return (
    <>
      <DataTable
        columns={columns}
        list={list}
        dense={dense}
        hideSearch={dense}
        onRowClick={canWrite ? (r) => !r.archived_at && setEditing(r) : undefined}
        searchPlaceholder="Search tax rates…"
        toolbar={<ArchivedToggle value={archived} onChange={setArchived} />}
        actions={newButton}
        empty={
          <EmptyState icon={Percent} title={list.q ? "No tax rates match" : archived ? "No archived tax rates" : "No tax rates yet"} action={!dense && !list.q && !archived ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : archived ? undefined : "Add a rate for each tax you collect, then choose it on products and invoice lines."}
          </EmptyState>
        }
      />
      <RecordForm
        open={editing !== undefined}
        onClose={() => setEditing(undefined)}
        noun="tax rate"
        path="/billing/tax-rates"
        fields={taxFields}
        record={editing}
        size="sm"
        transform={taxPayload}
        onSaved={() => invalidate("list", "lookup")}
      />
    </>
  );
}
