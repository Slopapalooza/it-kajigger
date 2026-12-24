// One purchase: vendor, lines (optionally fulfilling ticket parts), payment, status actions, and receipts.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Ban, CircleDollarSign, Lock, PackageCheck, Paperclip, Plus, RotateCcw, Save, ShoppingCart, Trash2, Truck, Upload } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { Badge, Button, Card, Checkbox, cx, EmptyState, ErrorNote, Field, Input, Loading, MetaList, Select, Textarea, useFeedback } from "@/components/ui";
import { api, ApiError, errorMessage, noPage, type List } from "@/lib/api";
import { dateInput, fmtDateTime } from "@/lib/format";
import { useCanEdit, useInvalidate, useMode, useScope } from "@/lib/scope";
import { useUnsavedGuard } from "@/pages/automation/shared";
import { ClientSelect, useOptions } from "@/pages/psa/pickers";
import { AttachmentList } from "@/pages/psa/ticket/Attachments";
import type { FileRecord } from "@/pages/psa/ticket/types";
import { currencySymbol, DecimalInput, Note, todayInput, useBillingSettings, type Material, type Product } from "./common";
import { ProductPicker } from "./ItemsEditor";
import { centsText, fmtCents, fmtMoney, fmtQty, fromNumber, lineAmountCents, parseScaled, scaledText, toCents } from "./money";
import { purchaseLabel, purchaseTone, type PurchaseRow } from "./Purchases";

type PurchaseItem = {
  id: number; product_id: number | null; product_name: string | null; sku: string | null; description: string; quantity: number; unit_cost: number; amount: number;
  ticket_material_id: number | null; ticket_id: number | null; ticket_number: number | null; client_name: string | null;
  material_status: string | null; material_unit_price: number | null; material_billable: boolean | null; invoice_id: number | null; invoice_number: string | null;
};
type Receipt = { id: number; name: string; mime: string; size: number; description: string | null; uploaded_by_name: string | null; created_at: string };
type PurchaseDetail = PurchaseRow & { items: PurchaseItem[]; receipts: Receipt[] };

type Line = {
  key: string; product_id: number | null; description: string; quantity: string; unit_cost: string; ticket_material_id: number | null;
  /** Shown for a line that fulfills a ticket part. */
  link: { ticket_id: number | null; ticket_number: number | null; client_name: string | null; bill_price: number | null; invoice_number: string | null } | null;
};
type Form = {
  vendor_id: number | null; vendor_name: string; po_number: string; client_id: number | null; ticket_id: number | null;
  order_date: string; expected_date: string; received_date: string; payment_method_id: number | null; paid: boolean; paid_date: string;
  reference: string; tracking: string; notes: string; shipping: string; tax: string; lines: Line[];
};

let nextKey = 1;
const key = () => `p${nextKey++}`;
const linesSig = (lines: Line[]) => JSON.stringify(lines.map((l) => [l.product_id, l.description, l.quantity, l.unit_cost, l.ticket_material_id]));
const signature = (f: Form) => JSON.stringify([{ ...f, lines: undefined }, linesSig(f.lines)]);

function formFrom(p: PurchaseDetail | null): Form {
  if (!p) {
    return { vendor_id: null, vendor_name: "", po_number: "", client_id: null, ticket_id: null, order_date: todayInput(), expected_date: "", received_date: "", payment_method_id: null, paid: false, paid_date: "", reference: "", tracking: "", notes: "", shipping: "", tax: "", lines: [] };
  }
  return {
    vendor_id: p.vendor_id, vendor_name: p.vendor_id ? "" : (p.vendor_name ?? ""), po_number: p.po_number ?? "", client_id: p.client_id, ticket_id: p.ticket_id,
    order_date: dateInput(p.order_date), expected_date: dateInput(p.expected_date), received_date: dateInput(p.received_date),
    payment_method_id: p.payment_method_id, paid: !!p.paid, paid_date: dateInput(p.paid_date), reference: p.reference ?? "", tracking: p.tracking ?? "", notes: p.notes ?? "",
    shipping: Number(p.shipping) ? centsText(toCents(p.shipping)) : "", tax: Number(p.tax) ? centsText(toCents(p.tax)) : "",
    lines: p.items.map((it) => ({
      key: key(), product_id: it.product_id, description: it.description, quantity: scaledText(fromNumber(it.quantity, 3), 3), unit_cost: centsText(toCents(it.unit_cost)),
      ticket_material_id: it.ticket_material_id,
      link: it.ticket_material_id ? { ticket_id: it.ticket_id, ticket_number: it.ticket_number, client_name: it.client_name, bill_price: it.material_unit_price, invoice_number: it.invoice_number } : null,
    })),
  };
}

const lineFromMaterial = (m: Material): Line => ({
  key: key(), product_id: m.product_id, description: m.description, quantity: scaledText(fromNumber(m.quantity, 3), 3), unit_cost: m.unit_cost === null ? "" : centsText(toCents(m.unit_cost)),
  ticket_material_id: m.id, link: { ticket_id: m.ticket_id, ticket_number: m.ticket_number, client_name: m.client_name, bill_price: m.unit_price, invoice_number: null },
});

function lineCents(l: Line): number {
  const q = parseScaled(l.quantity, 3);
  const c = l.unit_cost.trim() === "" ? 0 : parseScaled(l.unit_cost, 2);
  return q !== null && c !== null && q >= 0 ? lineAmountCents(q, c) : 0;
}

function validate(f: Form): string | null {
  for (let i = 0; i < f.lines.length; i++) {
    const l = f.lines[i]!;
    if (!l.description.trim()) return `Line ${i + 1} needs a description.`;
    const q = parseScaled(l.quantity, 3);
    if (q === null || q <= 0) return `Line ${i + 1} needs a quantity greater than zero, with at most three decimal places.`;
    if (l.unit_cost.trim() !== "" && ((parseScaled(l.unit_cost, 2) ?? -1) < 0)) return `Line ${i + 1} needs a unit cost of zero or more, with at most two decimal places.`;
  }
  for (const [label, v] of [["Shipping", f.shipping], ["Tax", f.tax]] as const) {
    if (v.trim() !== "" && ((parseScaled(v, 2) ?? -1) < 0)) return `${label} must be an amount of zero or more, with at most two decimal places.`;
  }
  if (f.expected_date && f.order_date && f.expected_date < f.order_date) return "The expected date cannot be before the order date.";
  return null;
}

function Receipts({ purchase, canWrite, onChanged }: { purchase: PurchaseDetail; canWrite: boolean; onChanged: () => void }) {
  const { toast, confirm } = useFeedback();
  const input = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const upload = async (files: FileList | null) => {
    if (!files?.length) return;
    setBusy(true);
    try {
      for (const f of Array.from(files)) {
        if (f.size === 0) throw new Error(`${f.name} is empty and cannot be uploaded.`);
        const form = new FormData();
        form.append("file", f);
        form.append("entity_type", "purchase");
        form.append("entity_id", String(purchase.id));
        await api.upload("/files", form);
      }
      toast(files.length === 1 ? "Receipt attached" : `${files.length} receipts attached`);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
      if (input.current) input.current.value = "";
      onChanged();
    }
  };
  const remove = async (f: FileRecord) => {
    if (!(await confirm({ title: `Delete ${f.name}?`, message: "The receipt is removed from this purchase.", confirmLabel: "Delete receipt", danger: true }))) return;
    try {
      await api.del(`/files/${f.id}`);
      toast("Receipt deleted");
      onChanged();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <Card
      title="Receipts"
      actions={canWrite ? (
        <>
          <input ref={input} type="file" multiple className="hidden" aria-label="Attach receipts" onChange={(e) => void upload(e.target.files)} />
          <Button size="sm" icon={Upload} loading={busy} onClick={() => input.current?.click()}>Attach receipt</Button>
        </>
      ) : undefined}
    >
      {purchase.receipts.length === 0 ? (
        <p className="flex items-center gap-2 text-[13px] text-ink-500"><Paperclip className="size-4 text-ink-300" />No receipts attached.</p>
      ) : (
        <AttachmentList files={purchase.receipts as unknown as FileRecord[]} onDelete={canWrite ? (f) => void remove(f) : undefined} />
      )}
    </Card>
  );
}

function PurchaseEditor({ purchase, initialLines }: { purchase: PurchaseDetail | null; initialLines?: Line[] }) {
  const scope = useScope();
  const { single } = useMode(); // one company: no client to choose
  const vendorWord = single ? "Supplier" : "Vendor"; // the menu calls them suppliers in single company mode
  const navigate = useNavigate();
  const canWrite = useCanEdit("billing.edit");
  const invalidate = useInvalidate();
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const settings = useBillingSettings();
  const vendors = useOptions<{ id: number; name: string; client_id: number | null }>("/vendors", { sort: "name" });
  const methods = useOptions<{ id: number; name: string; kind: string; last4: string | null }>("/billing/purchase-payment-methods/", { sort: "name" });
  const isNew = !purchase;
  const start = useMemo(() => {
    const f = formFrom(purchase);
    if (isNew && scope.clientId) f.client_id = scope.clientId;
    return f;
  }, []); // eslint-disable-line react-hooks/exhaustive-deps
  const [form, setForm] = useState<Form>(() => ({ ...start, lines: initialLines?.length ? initialLines : start.lines }));
  const [base, setBase] = useState(() => signature(start));
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const tickets = useOptions<{ id: number; number: number; subject: string }>("/tickets", { client_id: form.client_id ?? undefined, sort: "-updated_at", limit: 200 }, !!form.client_id);

  const dirty = signature(form) !== base;
  const guard = useUnsavedGuard(dirty && canWrite);
  const set = (patch: Partial<Form>) => { setForm((f) => ({ ...f, ...patch })); setError(null); };
  const setLine = (k: string, patch: Partial<Line>) => set({ lines: form.lines.map((l) => (l.key === k ? { ...l, ...patch } : l)) });
  const load = (p: PurchaseDetail) => {
    const f = formFrom(p);
    setForm(f);
    setBase(signature(f));
    setError(null);
  };
  // Pick up changes made by status actions and receipt uploads when nothing is being edited.
  useEffect(() => {
    if (purchase && !dirty) load(purchase);
  }, [purchase]); // eslint-disable-line react-hooks/exhaustive-deps

  const cur = settings.data?.currency ?? "usd";
  const symbol = currencySymbol(cur);
  const status = purchase?.status ?? "draft";
  const linesLocked = status === "received" || status === "canceled";
  const editable = canWrite && status !== "canceled";
  const subtotal = form.lines.reduce((n, l) => n + lineCents(l), 0);
  const shipping = parseScaled(form.shipping || "0", 2) ?? 0;
  const tax = parseScaled(form.tax || "0", 2) ?? 0;
  const linesDirty = !purchase || linesSig(form.lines) !== linesSig(formFrom(purchase).lines);
  const refresh = () => invalidate("purchase", "list", "materials", "billing-summary", "lookup", "unbilled");

  const save = async (): Promise<PurchaseDetail | null> => {
    const problem = validate(form);
    if (problem) { setError(problem); return null; }
    setBusy("save");
    setError(null);
    try {
      const body: Record<string, unknown> = {
        po_number: form.po_number.trim() || undefined, vendor_name: form.vendor_id ? "" : form.vendor_name.trim(), paid: form.paid,
        reference: form.reference.trim(), tracking: form.tracking.trim(), notes: form.notes.trim(),
        shipping: Number(centsText(shipping)), tax: Number(centsText(tax)),
      };
      const nullable: [string, number | string | null][] = [
        ["vendor_id", form.vendor_id], ["client_id", form.client_id], ["ticket_id", form.client_id ? form.ticket_id : null], ["payment_method_id", form.payment_method_id],
        ["order_date", form.order_date || null], ["expected_date", form.expected_date || null], ["received_date", form.received_date || null], ["paid_date", form.paid ? form.paid_date || null : null],
      ];
      const clear: string[] = [];
      for (const [k, v] of nullable) {
        if (v !== null) body[k] = v;
        else if (!isNew) clear.push(k);
      }
      if (clear.length) body.clear = clear;
      if (isNew || (linesDirty && !linesLocked)) {
        body.items = form.lines.map((l) => ({
          product_id: l.product_id, description: l.description.trim(), quantity: Number(scaledText(parseScaled(l.quantity, 3) ?? 1000, 3)),
          unit_cost: Number(centsText(l.unit_cost.trim() === "" ? 0 : (parseScaled(l.unit_cost, 2) ?? 0))), ticket_material_id: l.ticket_material_id,
        }));
      }
      const saved = isNew ? await api.post<PurchaseDetail>("/billing/purchases", body) : await api.patch<PurchaseDetail>(`/billing/purchases/${purchase!.id}`, body);
      refresh();
      if (isNew) {
        toast(`Purchase ${saved.po_number} created`);
        guard.bypass(() => navigate(scope.to(`/purchases/${saved.id}`), { replace: true }));
      } else {
        qc.setQueryData(["purchase", String(saved.id)], saved);
        load(saved);
        toast("Purchase saved");
      }
      return saved;
    } catch (e) {
      setError(errorMessage(e));
      return null;
    } finally {
      setBusy(null);
    }
  };

  const act = async (action: "order" | "receive" | "cancel" | "reopen", done: string) => {
    if (dirty && !(await save())) return;
    setBusy(action);
    try {
      const next = await api.post<PurchaseDetail>(`/billing/purchases/${purchase!.id}/${action}`);
      qc.setQueryData(["purchase", String(next.id)], next);
      load(next);
      refresh();
      toast(done);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const cancel = async () => {
    if (!(await confirm({ title: `Cancel ${purchase!.po_number}?`, message: "The purchase is kept for your records but no longer counts. Ticket parts on it go back to the \"Parts to order\" list.", confirmLabel: "Cancel purchase", danger: true }))) return;
    await act("cancel", "Purchase canceled");
  };
  const receive = async () => {
    if (!(await confirm({ title: `Mark ${purchase!.po_number} as received?`, message: "Stocked catalog items on it that are not for a ticket are added to stock, and each catalog item's cost is updated to this purchase's cost. Ticket parts on it become received. Its lines can no longer be changed.", confirmLabel: "Mark received" }))) return;
    await act("receive", "Purchase received");
  };
  const remove = async () => {
    if (!(await confirm({ title: `Delete ${purchase!.po_number}?`, message: "The purchase is removed for good.", confirmLabel: "Delete purchase", danger: true }))) return;
    setBusy("delete");
    try {
      await api.del(`/billing/purchases/${purchase!.id}`);
      refresh();
      toast("Purchase deleted");
      guard.bypass(() => navigate(scope.to("/purchases"), { replace: true }));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };

  const actions: ReactNode = canWrite && (
    <>
      {dirty && !isNew && <Button disabled={busy !== null} onClick={() => load(purchase!)}>Discard</Button>}
      {isNew && <Button onClick={() => navigate(scope.to("/purchases"))}>Cancel</Button>}
      {editable && <Button variant={dirty || isNew ? "primary" : "secondary"} icon={Save} disabled={!dirty && !isNew} loading={busy === "save"} onClick={() => void save()}>{isNew ? "Save draft" : "Save"}</Button>}
      {!isNew && status === "draft" && <Button variant={dirty ? "secondary" : "primary"} icon={Truck} loading={busy === "order"} onClick={() => void act("order", "Purchase marked as ordered")}>Mark ordered</Button>}
      {!isNew && (status === "draft" || status === "ordered") && <Button variant={status === "ordered" && !dirty ? "primary" : "secondary"} icon={PackageCheck} loading={busy === "receive"} onClick={() => void receive()}>Mark received</Button>}
      {!isNew && (status === "received" || status === "canceled") && <Button icon={RotateCcw} loading={busy === "reopen"} onClick={() => void act("reopen", status === "received" ? "Purchase reopened as ordered" : "Purchase reopened as a draft")}>{status === "received" ? "Reopen as ordered" : "Reopen as draft"}</Button>}
      {!isNew && (status === "draft" || status === "ordered") && <Button icon={Ban} loading={busy === "cancel"} onClick={() => void cancel()}>Cancel purchase</Button>}
      {!isNew && (status === "draft" || status === "canceled") && <Button variant="ghost" icon={Trash2} loading={busy === "delete"} className="text-red-700! hover:bg-red-50!" onClick={() => void remove()}>Delete</Button>}
    </>
  );
  const th = "px-2 py-2 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase";
  const fieldsOff = !editable;

  return (
    <>
      <div className="mb-4">
        <Link to={scope.to("/purchases")} className="mb-2 inline-flex items-center gap-1 text-[13px] font-medium text-ink-500 hover:text-ink-800"><ArrowLeft className="size-3.5" /> Purchases</Link>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex min-w-0 items-center gap-3">
            <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-white text-brand-600 shadow-card ring-1 ring-ink-200"><ShoppingCart className="size-5" /></span>
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <h1 className="text-[22px] leading-tight font-semibold text-ink-900">{isNew ? "New purchase" : purchase!.po_number}</h1>
                <Badge tone={purchaseTone[status]} dot={status !== "canceled"}>{purchaseLabel[status]}</Badge>
                {!isNew && status !== "canceled" && (purchase!.paid ? <Badge tone="green">Paid</Badge> : <Badge tone="yellow">Unpaid</Badge>)}
              </div>
              {!isNew && <div className="mt-0.5 text-[13px] text-ink-500">
                {purchase!.vendor || `No ${vendorWord.toLowerCase()}`}{purchase!.created_by_name ? ` · created ${fmtDateTime(purchase!.created_at)} by ${purchase!.created_by_name}` : ""}
              </div>}
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-end gap-2">{actions}</div>
        </div>
      </div>
      {error && <ErrorNote error={new Error(error)} className="mb-4" />}
      <div className="grid items-start gap-4 min-[1400px]:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 space-y-4">
          <Card title="Lines" pad={false}>
            {linesLocked && !isNew && (
              <div className="flex items-start gap-2 border-b border-ink-100 bg-ink-50/70 px-4 py-2.5 text-[13px] text-ink-600">
                <Lock className="mt-0.5 size-3.5 shrink-0 text-ink-400" />
                {status === "received" ? "This purchase is received, so its lines can no longer change. Reopen it as ordered to edit them." : "This purchase is canceled. Reopen it as a draft to edit it."}
              </div>
            )}
            {form.lines.length === 0 ? (
              <p className="px-4 py-8 text-center text-[13px] text-ink-500">No lines yet.</p>
            ) : (
              <div className="relative overflow-x-auto">
                <table className="w-full min-w-[560px] border-collapse text-left text-[13.5px]">
                  <thead>
                    <tr className="border-b border-ink-100 bg-ink-50/60">
                      <th className={cx(th, "pl-4")}>Item</th>
                      <th className={cx(th, "w-[88px] text-right")}>Quantity</th>
                      <th className={cx(th, "w-[116px] text-right")}>Unit cost</th>
                      <th className={cx(th, "w-[110px] text-right")}>Amount</th>
                      <th className={cx(th, "w-9 pr-3")}><span className="sr-only">Remove</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {form.lines.map((l, i) => {
                      const ro = linesLocked || !editable;
                      return (
                        <tr key={l.key} className="border-b border-ink-100 align-top last:border-0">
                          <td className="py-2 pr-2 pl-4">
                            {ro ? <div className="py-1.5 break-words text-ink-900">{l.description}</div> : (
                              <Input aria-label={`Line ${i + 1} description`} value={l.description} maxLength={500} placeholder="Description" onChange={(e) => setLine(l.key, { description: e.target.value })} />
                            )}
                            {l.link && (
                              <div className="mt-1 flex items-start gap-1.5 text-[12px] text-ink-500">
                                <Badge tone="purple" className="shrink-0">Ticket part</Badge>
                                <MetaList className="min-w-0 flex-1 pt-px">
                                  {l.link.ticket_id ? <Link to={scope.to(`/tickets/${l.link.ticket_id}`)} className="font-medium text-brand-700 hover:underline">Ticket #{l.link.ticket_number}</Link> : null}
                                  {l.link.client_name}
                                  {Number(l.link.bill_price) ? `billed at ${fmtMoney(l.link.bill_price, cur)} each` : "billed at cost plus markup"}
                                  {l.link.invoice_number ? <span className="font-medium text-emerald-700">on {l.link.invoice_number}</span> : null}
                                </MetaList>
                              </div>
                            )}
                          </td>
                          <td className="px-2 py-2 text-right">{ro ? <div className="py-1.5 tabular-nums">{fmtQty(Number(l.quantity))}</div> : <DecimalInput ariaLabel={`Line ${i + 1} quantity`} value={l.quantity} onChange={(v) => setLine(l.key, { quantity: v })} />}</td>
                          <td className="px-2 py-2 text-right">{ro ? <div className="py-1.5 tabular-nums">{fmtCents(parseScaled(l.unit_cost || "0", 2) ?? 0, cur)}</div> : <DecimalInput ariaLabel={`Line ${i + 1} unit cost`} value={l.unit_cost} placeholder="0.00" onChange={(v) => setLine(l.key, { unit_cost: v })} />}</td>
                          <td className="px-2 py-2 text-right"><div className="flex h-9 items-center justify-end font-medium text-ink-900 tabular-nums">{fmtCents(lineCents(l), cur)}</div></td>
                          <td className="py-2 pr-3">
                            {!ro && <button type="button" aria-label={`Remove line ${i + 1}`} onClick={() => set({ lines: form.lines.filter((x) => x.key !== l.key) })} className="mt-1 rounded p-1.5 text-ink-400 hover:bg-red-50 hover:text-red-700"><Trash2 className="size-4" /></button>}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            {editable && !linesLocked && (
              <div className="flex flex-wrap items-center gap-2 border-t border-ink-100 px-3 py-2.5">
                <ProductPicker
                  currency={cur} showCost
                  onPick={(p: Product) => set({ lines: [...form.lines, { key: key(), product_id: p.id, description: p.name, quantity: "1", unit_cost: p.cost === null || p.cost === undefined ? "" : centsText(toCents(p.cost)), ticket_material_id: null, link: null }] })}
                />
                <Button size="sm" icon={Plus} onClick={() => set({ lines: [...form.lines, { key: key(), product_id: null, description: "", quantity: "1", unit_cost: "", ticket_material_id: null, link: null }] })}>Add line</Button>
                {!single && <span className="ml-auto text-[12px] text-ink-500">To buy a part for a ticket, start from <Link to={scope.to("/purchases?view=parts")} className="font-medium text-brand-700 hover:underline">Parts to order</Link>.</span>}
              </div>
            )}
            <div className="flex justify-end border-t border-ink-100 px-4 py-3">
              <div className="w-full max-w-xs space-y-1.5 text-[13.5px]">
                <div className="flex items-center justify-between"><span className="text-ink-600">Subtotal</span><span className="tabular-nums text-ink-900" data-testid="po-subtotal">{fmtCents(subtotal, cur)}</span></div>
                <div className="flex items-center justify-between gap-3"><span className="text-ink-600">Shipping</span><DecimalInput className="w-28" ariaLabel="Shipping" prefix={symbol} placeholder="0.00" disabled={fieldsOff} value={form.shipping} onChange={(v) => set({ shipping: v })} /></div>
                <div className="flex items-center justify-between gap-3"><span className="text-ink-600">Tax</span><DecimalInput className="w-28" ariaLabel="Tax" prefix={symbol} placeholder="0.00" disabled={fieldsOff} value={form.tax} onChange={(v) => set({ tax: v })} /></div>
                <div className="flex items-center justify-between border-t border-ink-200 pt-2 text-[15px] font-semibold"><span className="text-ink-900">Total</span><span className="tabular-nums text-ink-900" data-testid="po-total">{fmtCents(subtotal + shipping + tax, cur)}</span></div>
              </div>
            </div>
          </Card>
          {isNew ? (
            <Card title="Receipts"><p className="flex items-center gap-2 text-[13px] text-ink-500"><Paperclip className="size-4 text-ink-300" />Save to attach receipts.</p></Card>
          ) : <Receipts purchase={purchase!} canWrite={canWrite} onChanged={refresh} />}
          <Card title="Notes">
            <Textarea rows={3} disabled={fieldsOff} value={form.notes} maxLength={4000} aria-label="Notes" placeholder={fieldsOff ? "" : "Anything your team should know about this order."} onChange={(e) => set({ notes: e.target.value })} />
          </Card>
        </div>
        <div className="grid items-start gap-4 md:grid-cols-2 min-[1400px]:flex min-[1400px]:flex-col min-[1400px]:items-stretch">
          <Card title="Order">
            <fieldset disabled={fieldsOff} className="space-y-3.5">
              <Field label={vendorWord}>
                <Select value={form.vendor_id ?? ""} onChange={(e) => set({ vendor_id: e.target.value ? Number(e.target.value) : null })}>
                  <option value="">Not in the {vendorWord.toLowerCase()} list</option>
                  {(vendors.data?.items ?? []).map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
                </Select>
              </Field>
              {!form.vendor_id && <Field label={`${vendorWord} name`} hint={<>For a one-time seller. Add regular {single ? "suppliers" : "vendors"} under <Link to="/admin/vendors" className="font-medium text-brand-700 hover:underline">{single ? "Suppliers" : "Vendors"}</Link>.</>}><Input value={form.vendor_name} maxLength={200} placeholder="Amazon" onChange={(e) => set({ vendor_name: e.target.value })} /></Field>}
              <div className="grid grid-cols-2 gap-3">
                <Field label="PO number" help={isNew ? `Leave empty to take the next number automatically. The prefix is set in ${single ? "Purchase" : "Payables"} settings.` : undefined}><Input value={form.po_number} maxLength={40} placeholder={isNew ? `${settings.data?.purchase_prefix ?? "PO-"}…` : ""} onChange={(e) => set({ po_number: e.target.value })} /></Field>
                <Field label={`${vendorWord} reference`} help={`The ${vendorWord.toLowerCase()}'s order or invoice number.`}><Input value={form.reference} maxLength={120} onChange={(e) => set({ reference: e.target.value })} /></Field>
              </div>
              {!single && <Field label="Client" help="The client this is bought for. Leave empty for stock or internal purchases.">
                <ClientSelect value={form.client_id} placeholder="No client" onChange={(id) => set({ client_id: id, ticket_id: null })} />
              </Field>}
              {form.client_id && (
                <Field label="Ticket">
                  <Select value={form.ticket_id ?? ""} onChange={(e) => set({ ticket_id: e.target.value ? Number(e.target.value) : null })}>
                    <option value="">No ticket</option>
                    {form.ticket_id && !(tickets.data?.items ?? []).some((t) => t.id === form.ticket_id) && <option value={form.ticket_id}>Ticket #{purchase?.ticket_number ?? form.ticket_id}</option>}
                    {(tickets.data?.items ?? []).map((t) => <option key={t.id} value={t.id}>#{t.number} {t.subject}</option>)}
                  </Select>
                </Field>
              )}
              <div className="grid grid-cols-2 gap-3">
                <Field label="Ordered"><Input type="date" value={form.order_date} onChange={(e) => set({ order_date: e.target.value })} /></Field>
                <Field label="Expected"><Input type="date" value={form.expected_date} onChange={(e) => set({ expected_date: e.target.value })} /></Field>
                <Field label="Received"><Input type="date" value={form.received_date} onChange={(e) => set({ received_date: e.target.value })} /></Field>
                <Field label="Tracking"><Input value={form.tracking} maxLength={120} onChange={(e) => set({ tracking: e.target.value })} /></Field>
              </div>
            </fieldset>
          </Card>
          <Card title="Payment">
            <fieldset disabled={fieldsOff} className="space-y-3.5">
              <Field label="Paid with" hint={(methods.data?.items ?? []).length === 0 ? <>Add your cards and accounts under <Link to="/admin/billing/payables" className="font-medium text-brand-700 hover:underline">{single ? "Purchase settings" : "Payables settings"}</Link>.</> : undefined}>
                <Select value={form.payment_method_id ?? ""} onChange={(e) => set({ payment_method_id: e.target.value ? Number(e.target.value) : null })}>
                  <option value="">Not recorded</option>
                  {form.payment_method_id && !(methods.data?.items ?? []).some((m) => m.id === form.payment_method_id) && <option value={form.payment_method_id}>{purchase?.payment_method_name ?? "Archived method"}</option>}
                  {(methods.data?.items ?? []).map((m) => <option key={m.id} value={m.id}>{m.name}{m.last4 ? ` ··${m.last4}` : ""}</option>)}
                </Select>
              </Field>
              <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
                <Checkbox checked={form.paid} disabled={fieldsOff} onChange={(v) => set({ paid: v, paid_date: v ? form.paid_date || todayInput() : "" })} label="Paid" />
                {form.paid && <span className="inline-flex items-center gap-2 text-[13px] text-ink-600">on <span className="inline-block w-40"><Input type="date" aria-label="Paid date" value={form.paid_date} onChange={(e) => set({ paid_date: e.target.value })} /></span></span>}
              </div>
              {!form.paid && !isNew && status !== "canceled" && <Note tone="yellow"><span className="flex items-center gap-2"><CircleDollarSign className="size-4 shrink-0" />Still to pay: {fmtCents(subtotal + shipping + tax, cur)}</span></Note>}
            </fieldset>
          </Card>
        </div>
      </div>
    </>
  );
}

function ExistingPurchase({ id }: { id: string }) {
  const scope = useScope();
  const { data, error, isLoading } = useQuery({ queryKey: ["purchase", id], queryFn: () => api.get<PurchaseDetail>(`/billing/purchases/${id}`) });
  if (noPage(error, data)) {
    if (error instanceof ApiError && error.status === 404) {
      return <div className="rounded-xl border border-ink-200 bg-white shadow-card"><EmptyState icon={ShoppingCart} title="Purchase not found" action={<Link to={scope.to("/purchases")}><Button>Back to purchases</Button></Link>}>It may have been deleted.</EmptyState></div>;
    }
    return <ErrorNote error={error} />;
  }
  if (isLoading || !data) return <Loading />;
  return <PurchaseEditor purchase={data} />;
}

function NewPurchase() {
  const canWrite = useCanEdit("billing.edit");
  const [params] = useSearchParams();
  const ids = (params.get("materials") ?? "").split(",").map(Number).filter(Boolean);
  // Parts picked on the "Parts to order" list or a ticket become the first lines.
  const parts = useQuery({
    queryKey: ["materials", "unordered", "prefill", ids.join(",")],
    queryFn: () => api.get<List<Material>>("/billing/materials", { unordered: 1, limit: 500 }),
    enabled: ids.length > 0,
    gcTime: 0,
  });
  if (!canWrite) return <div className="rounded-xl border border-ink-200 bg-white shadow-card"><EmptyState icon={Lock} title="Your account is read-only">Ask an administrator for write access to record purchases.</EmptyState></div>;
  if (ids.length > 0 && parts.isLoading) return <Loading />;
  if (parts.error) return <ErrorNote error={parts.error} />;
  const picked = (parts.data?.items ?? []).filter((m) => ids.includes(m.id));
  return <PurchaseEditor purchase={null} initialLines={picked.map(lineFromMaterial)} />;
}

export default function PurchasePage() {
  const { id } = useParams();
  return id ? <ExistingPurchase key={id} id={id} /> : <NewPurchase />;
}
