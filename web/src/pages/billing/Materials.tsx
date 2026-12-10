// Materials panel for the ticket page: parts and other items used on a ticket, from stock, to order, or already on hand.
import { useQuery } from "@tanstack/react-query";
import { Pencil, Plus, ShoppingCart, Trash2, Wrench } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import { Badge, Button, Card, Checkbox, ErrorNote, Field, Input, Modal, Select, Spinner, Textarea, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { useInvalidate, useScope } from "@/lib/scope";
import { Segmented } from "@/pages/automation/shared";
import { currencySymbol, DecimalInput, materialLabel, materialTone, Note, useBillingSettings, useTaxRates, type Material, type Product } from "./common";
import { ProductPicker } from "./ItemsEditor";
import { centsText, fmtCents, fmtMoney, fmtPercent, fmtQty, fromNumber, lineAmountCents, lineTaxCents, parseScaled, scaledText } from "./money";

type Source = "stock" | "order" | "have";
type TicketRef = { id: number; number: number; client_id: number | null };

const iconOnly = "px-0!";
const optText = (v: number | null | undefined, scale: number, min = 0) => (v === null || v === undefined ? "" : scaledText(fromNumber(v, scale), scale, min));

function MaterialDialog({ ticket, material, open, onClose, onSaved }: { ticket: TicketRef; material: Material | null; open: boolean; onClose: () => void; onSaved: () => void }) {
  const settings = useBillingSettings();
  const rates = useTaxRates();
  const editing = !!material;
  const [source, setSource] = useState<Source>("order");
  const [product, setProduct] = useState<Pick<Product, "id" | "name" | "stock_qty" | "sku"> | null>(null);
  const [description, setDescription] = useState("");
  const [quantity, setQuantity] = useState("1");
  const [cost, setCost] = useState("");
  const [price, setPrice] = useState("");
  const [taxRateId, setTaxRateId] = useState<number | null>(null);
  const [billable, setBillable] = useState(true);
  const [status, setStatus] = useState("requested");
  const [notes, setNotes] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    if (material) {
      setSource(material.from_stock ? "stock" : "order");
      setProduct(material.product_id ? { id: material.product_id, name: material.product_name ?? "Catalog item", stock_qty: material.stock_qty ?? 0, sku: material.sku } : null);
      setDescription(material.description);
      setQuantity(optText(material.quantity, 3));
      setCost(optText(material.unit_cost, 2, 2));
      setPrice(optText(material.unit_price, 2, 2));
      setTaxRateId(material.tax_rate_id);
      setBillable(material.billable);
      setStatus(material.status);
      setNotes(material.notes ?? "");
    } else {
      setSource("order"); setProduct(null); setDescription(""); setQuantity("1"); setCost(""); setPrice(""); setTaxRateId(null); setBillable(true); setStatus("requested"); setNotes("");
    }
  }, [open, material]);

  const cur = settings.data?.currency ?? "usd";
  const symbol = currencySymbol(cur);
  const markup = Number(settings.data?.material_markup_percent) || 0;
  const qty = parseScaled(quantity, 3);
  const costCents = cost.trim() === "" ? null : parseScaled(cost, 2);
  const priceCents = price.trim() === "" ? null : parseScaled(price, 2);
  // Cost plus the default markup, as the server prices a material that has a cost but no price.
  const markedUp = costCents !== null && costCents !== undefined ? lineTaxCents(costCents, 100_000 + fromNumber(markup, 3)) : null;
  const effectivePrice = priceCents ?? markedUp;
  const linked = !!material?.purchase_item_id;

  const pick = (p: Product) => {
    setProduct(p);
    setDescription(p.description ? `${p.name}: ${p.description}` : p.name);
    setCost(optText(p.cost, 2, 2));
    setPrice(optText(p.unit_price, 2, 2));
    setTaxRateId(p.taxable ? p.tax_rate_id : null);
    setError(null);
  };
  const changeSource = (s: Source) => {
    setSource(s);
    setError(null);
    if (s === "stock" && product && !(product as Product).is_stocked) { setProduct(null); setDescription(""); }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const problem = source === "stock" && !product ? "Choose the stocked part that was used."
      : !description.trim() ? "Enter a description."
      : qty === null || qty <= 0 ? "Enter a quantity greater than zero, with at most three decimal places."
      : cost.trim() !== "" && (costCents === null || costCents < 0) ? "Enter the cost as an amount with at most two decimal places."
      : price.trim() !== "" && (priceCents === null || priceCents < 0) ? "Enter the price as an amount with at most two decimal places."
      : null;
    if (problem) return setError(new Error(problem));
    setBusy(true);
    setError(null);
    try {
      const body: Record<string, unknown> = { description: description.trim(), quantity: Number(scaledText(qty!, 3)), billable, notes: notes.trim() };
      if (costCents !== null) body.unit_cost = Number(centsText(costCents));
      if (priceCents !== null) body.unit_price = Number(centsText(priceCents));
      if (taxRateId) body.tax_rate_id = taxRateId;
      if (editing) {
        if (!taxRateId) body.clear_tax = true;
        if (!linked && !material!.from_stock && status !== material!.status) body.status = status;
        await api.patch(`/billing/materials/${material!.id}`, body);
      } else {
        body.ticket_id = ticket.id;
        if (product) body.product_id = product.id;
        if (source === "stock") body.from_stock = true;
        else body.status = source === "have" ? "used" : "requested";
        await api.post("/billing/materials", body);
      }
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={editing ? "Edit material" : `Add material to ticket #${ticket.number}`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="material-form" loading={busy}>{editing ? "Save changes" : "Add material"}</Button>
        </>
      }
    >
      <form id="material-form" onSubmit={submit} className="space-y-3.5">
        {!editing && (
          <div>
            <Segmented<Source>
              label="Where the material comes from" value={source} onChange={changeSource}
              options={[{ value: "stock", label: "From stock" }, { value: "order", label: "Order it" }, { value: "have", label: "Already have it" }]}
            />
            <p className="mt-1.5 text-[12.5px] text-ink-500">
              {source === "stock" ? "A part you keep on the shelf. The on-hand count goes down and the material is marked as used."
                : source === "order" ? "Something that has to be bought. It goes on the \"Parts to order\" list until it is on a purchase."
                : "Something already on hand that is not tracked in stock, such as a part bought on the way to the site."}
            </p>
          </div>
        )}
        {!editing && (
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-ink-200 bg-ink-50/60 px-3 py-2">
            <ProductPicker
              currency={cur} onPick={pick} kind={source === "stock" ? "part" : undefined} stockedOnly={source === "stock"} showCost={source !== "stock"}
              label={product ? "Change catalog item" : source === "stock" ? "Choose a stocked part" : "Choose from catalog"}
            />
            {product ? (
              <span className="min-w-0 flex-1 truncate text-[13px] text-ink-800">
                <span className="font-medium">{product.name}</span>
                {source === "stock" && <span className="text-ink-500"> · {fmtQty(product.stock_qty)} on hand</span>}
              </span>
            ) : <span className="text-[13px] text-ink-500">{source === "stock" ? "Required." : "Optional. Leave it for a one-off item and fill in the fields below."}</span>}
            {product && source !== "stock" && <Button size="sm" variant="ghost" onClick={() => setProduct(null)}>Clear</Button>}
          </div>
        )}
        {source === "stock" && product && qty !== null && qty > fromNumber(product.stock_qty, 3) && !editing && (
          <Note tone="yellow">Only {fmtQty(product.stock_qty)} on hand. Taking {fmtQty(Number(scaledText(qty, 3)))} leaves the count negative until stock is received or corrected.</Note>
        )}
        <Field label="Description" required>
          <Input value={description} maxLength={500} placeholder="24-port PoE switch" onChange={(e) => { setDescription(e.target.value); setError(null); }} />
        </Field>
        <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-3">
          <Field label="Quantity" required><DecimalInput value={quantity} ariaLabel="Quantity" onChange={(v) => { setQuantity(v); setError(null); }} /></Field>
          <Field label="Unit cost" hint="What you pay."><DecimalInput value={cost} ariaLabel="Unit cost" prefix={symbol} placeholder="0.00" disabled={linked} onChange={(v) => { setCost(v); setError(null); }} /></Field>
          <Field label="Unit price" hint="What the client pays.">
            <DecimalInput value={price} ariaLabel="Unit price" prefix={symbol} placeholder={markedUp !== null ? centsText(markedUp) : "0.00"} onChange={(v) => { setPrice(v); setError(null); }} />
          </Field>
        </div>
        {price.trim() === "" && markedUp !== null && costCents! > 0 && (
          <p className="-mt-1.5 text-[12.5px] text-ink-500">
            {markup > 0 ? <>With no price, the client is charged cost plus the default {fmtPercent(markup)} markup: </> : <>With no price, the client is charged what it costs (no default markup is set): </>}
            <span className="font-medium text-ink-700 tabular-nums">{fmtCents(markedUp, cur)}</span> each.
          </p>
        )}
        <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
          <Field label="Tax rate">
            <Select value={taxRateId ?? ""} onChange={(e) => setTaxRateId(e.target.value ? Number(e.target.value) : null)}>
              <option value="">No tax</option>
              {taxRateId && !(rates.data?.items ?? []).some((r) => r.id === taxRateId) && <option value={taxRateId}>Archived rate</option>}
              {(rates.data?.items ?? []).map((r) => <option key={r.id} value={r.id}>{r.name} ({fmtPercent(r.percent)})</option>)}
            </Select>
          </Field>
          {editing && !linked && !material!.from_stock ? (
            <Field label="Status">
              <Select value={status} onChange={(e) => setStatus(e.target.value)}>
                {(["requested", "ordered", "received", "used"] as const).map((s) => <option key={s} value={s}>{materialLabel[s]}</option>)}
              </Select>
            </Field>
          ) : (
            <div className="flex items-end pb-2"><Checkbox checked={billable} onChange={setBillable} label="Bill the client for this" /></div>
          )}
        </div>
        {editing && !linked && !material!.from_stock && <Checkbox checked={billable} onChange={setBillable} label="Bill the client for this" />}
        {linked && <p className="text-[12.5px] text-ink-500">This part is on purchase {material!.po_number}, so its cost and status follow the purchase.</p>}
        <Field label="Notes">
          <Textarea rows={2} value={notes} maxLength={1000} placeholder="Optional. Only your team sees this." onChange={(e) => setNotes(e.target.value)} />
        </Field>
        {billable && qty !== null && qty > 0 && effectivePrice !== null && (
          <p className="text-[13px] text-ink-600">Billed to the client: <span className="font-semibold text-ink-900 tabular-nums">{fmtCents(lineAmountCents(qty, effectivePrice), cur)}</span> before tax.</p>
        )}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

/** Materials card for one ticket. `canEdit` is false for read-only users and closed tickets. */
export function TicketMaterials({ ticket, canEdit }: { ticket: TicketRef; canEdit: boolean }) {
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const settings = useBillingSettings();
  const cur = settings.data?.currency ?? "usd";
  const { data, error, isLoading } = useQuery({
    queryKey: ["materials", "ticket", ticket.id],
    queryFn: () => api.get<List<Material>>("/billing/materials", { ticket_id: ticket.id, limit: 500 }),
  });
  const [dialog, setDialog] = useState<{ material: Material | null } | null>(null);
  const items = data?.items ?? [];
  const toOrder = items.filter((m) => m.status === "requested" && !m.purchase_item_id && !m.from_stock);
  const refresh = () => invalidate("materials", "unbilled", "billing-summary", "lookup", "list");
  const totalCents = items.filter((m) => m.billable).reduce((n, m) => n + fromNumber(m.amount, 2), 0);

  const remove = async (m: Material) => {
    if (!(await confirm({
      title: "Remove this material?",
      message: <>"{m.description}" is removed from the ticket.{m.from_stock ? " The quantity goes back into stock." : ""}</>,
      confirmLabel: "Remove material", danger: true,
    }))) return;
    try {
      await api.del(`/billing/materials/${m.id}`);
      toast("Material removed");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const th = "px-2.5 py-2 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase";
  if (!ticket.client_id && items.length === 0) return null;
  // Closed tickets and read-only users cannot add materials, so an empty card says nothing.
  if (!canEdit && !isLoading && !error && items.length === 0) return null;

  return (
    <Card
      title="Materials"
      pad={false}
      actions={canEdit && ticket.client_id ? (
        <>
          {toOrder.length > 0 && (
            <Button size="sm" icon={ShoppingCart} onClick={() => navigate(scope.to(`/purchases/new?materials=${toOrder.map((m) => m.id).join(",")}`))}>
              Order parts ({toOrder.length})
            </Button>
          )}
          <Button size="sm" icon={Plus} onClick={() => setDialog({ material: null })}>Add material</Button>
        </>
      ) : undefined}
    >
      {error ? <div className="p-4"><ErrorNote error={error} /></div> : isLoading ? <div className="flex justify-center py-6"><Spinner /></div> : items.length === 0 ? (
        <p className="flex items-center justify-center gap-2 px-4 py-5 text-[13px] text-ink-500"><Wrench className="size-4 text-ink-300" />No parts or materials on this ticket.</p>
      ) : (
        <div className="relative overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 bg-ink-50/60">
                <th className={`${th} w-full pl-4`}>Material</th>
                <th className={`${th} text-right`}>Qty</th>
                <th className={`${th} text-right`}>Price</th>
                <th className={`${th} text-right`}>Amount</th>
                <th className={th}>Status</th>
                <th className={th}>Billing</th>
                <th className={`${th} pr-3`}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {items.map((m) => {
                const locked = m.invoice_id ? `On invoice ${m.invoice_number ?? ""}. Remove its line from the invoice, or void the invoice, to change it.` : null;
                return (
                  <tr key={m.id} className="border-b border-ink-100 align-top last:border-0">
                    <td className="max-w-0 py-2.5 pr-2.5 pl-4">
                      <div className="break-words text-ink-900">{m.description}</div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[12px] text-ink-500">
                        {m.from_stock && <span>From stock</span>}
                        {m.sku && <span>SKU {m.sku}</span>}
                        {m.unit_cost !== null && <span>Cost {fmtMoney(m.unit_cost, cur)}</span>}
                        {m.purchase_id && <Link to={scope.to(`/purchases/${m.purchase_id}`)} className="font-medium text-brand-700 hover:underline">{m.po_number ?? "Purchase"}</Link>}
                        {m.notes && <span className="break-words">{m.notes}</span>}
                      </div>
                    </td>
                    <td className="px-2.5 py-2.5 text-right whitespace-nowrap tabular-nums">{fmtQty(m.quantity)}</td>
                    <td className="px-2.5 py-2.5 text-right whitespace-nowrap tabular-nums">{m.unit_price === null ? <span className="text-ink-300">—</span> : fmtMoney(m.unit_price, cur)}</td>
                    <td className="px-2.5 py-2.5 text-right font-medium whitespace-nowrap tabular-nums">{fmtMoney(m.amount, cur)}</td>
                    <td className="px-2.5 py-2.5"><Badge tone={materialTone[m.status] ?? "gray"} dot>{materialLabel[m.status] ?? m.status}</Badge></td>
                    <td className="px-2.5 py-2.5 whitespace-nowrap">
                      {m.invoice_id
                        ? <Link to={scope.to(`/invoices/${m.invoice_id}`)} className="inline-flex"><Badge tone="green">Billed · {m.invoice_number}</Badge></Link>
                        : m.billable ? <Badge tone="gray">Unbilled</Badge> : <Badge tone="gray">Not billable</Badge>}
                    </td>
                    <td className="py-2 pr-3 pl-1 text-right whitespace-nowrap">
                      {canEdit && (
                        <>
                          <Tooltip content={locked ?? "Edit"}>
                            <span className="inline-flex"><Button size="sm" variant="ghost" icon={Pencil} aria-label={`Edit ${m.description}`} className={iconOnly} disabled={!!locked} onClick={() => setDialog({ material: m })} /></span>
                          </Tooltip>
                          <Tooltip content={locked ?? "Remove"}>
                            <span className="inline-flex"><Button size="sm" variant="ghost" icon={Trash2} aria-label={`Remove ${m.description}`} className={iconOnly} disabled={!!locked} onClick={() => void remove(m)} /></span>
                          </Tooltip>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
            <tfoot>
              <tr className="border-t border-ink-200 bg-ink-50/40">
                <td colSpan={3} className="py-2 pr-2.5 pl-4 text-[12.5px] text-ink-500">Billable materials, before tax</td>
                <td className="px-2.5 py-2 text-right font-semibold whitespace-nowrap text-ink-900 tabular-nums">{fmtCents(totalCents, cur)}</td>
                <td colSpan={3} />
              </tr>
            </tfoot>
          </table>
        </div>
      )}
      <MaterialDialog ticket={ticket} material={dialog?.material ?? null} open={!!dialog} onClose={() => setDialog(null)} onSaved={() => { toast(dialog?.material ? "Material saved" : "Material added"); refresh(); }} />
    </Card>
  );
}
