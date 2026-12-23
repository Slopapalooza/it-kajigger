// Agreements: each client's recurring contract (flat fees, per-device and per-contact prices) and the time it covers.
import { useQuery } from "@tanstack/react-query";
import { FileSignature, Pencil, Play, Plus, Trash2 } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Card, Checkbox, Drawer, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, PageHeader, Select, Switch, Textarea, useFeedback, type MenuItem } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage } from "@/lib/api";
import { dateInput, fmtMinutes, plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { clientColumn, fmtDay, RowMenu } from "@/pages/psa/common";
import { ClientSelect } from "@/pages/psa/pickers";
import { useWorkTypes } from "@/pages/psa/time";
import { endDateFor, endNote, neverRan } from "./agreementEnd";
import { describeMethod, invoiceLabel, todayInput, useBillingSettings, useClientBilling, type InvoiceStatus } from "./common";
import { fmtMoney } from "./money";

type Item = { kind: "fixed" | "per_device" | "per_contact"; description: string; quantity: string; unit_price: string; device_role: "any" | "workstation" | "server" };
type Agreement = {
  id: number; client_id: number; client_name: string; name: string; status: "draft" | "active" | "ended"; starts_on: string; ends_on: string | null;
  frequency: "monthly" | "quarterly" | "annual"; next_bill_on: string | null; last_billed_on: string | null; auto_send: boolean; autopay: boolean;
  covers_time: boolean; covered_work_type_ids: number[]; included_minutes: number | null; notes: string | null;
  device_count: number; contact_count: number; period_amount: number; invoice_count: number;
  invoiced_through: string | null; // the last day that an invoice covers
  still_covering: boolean; // ended early with a later end date: not billed, but covers labor until then
  items?: (Omit<Item, "quantity" | "unit_price"> & { quantity: number; unit_price: number })[];
  usage?: { period_start: string; period_end: string; included_minutes: number | null; covered_minutes: number; billable_minutes: number };
  invoices?: { id: number; number: string; status: string; issue_date: string; total: number }[];
};

const statusTone = { draft: "gray", active: "green", ended: "gray" } as const;
const statusLabel = { draft: "Draft", active: "Active", ended: "Ended" } as const;
const kindLabel = { fixed: "Flat fee", per_device: "Per device", per_contact: "Per contact" } as const;
const freqLabel = { monthly: "Monthly", quarterly: "Quarterly", annual: "Yearly" } as const;

type Form = {
  client_id: number | null; name: string; status: Agreement["status"]; starts_on: string; ends_on: string; frequency: Agreement["frequency"];
  next_bill_on: string; auto_send: boolean; autopay: boolean; covers_time: boolean; covered_work_type_ids: number[]; included_hours: string;
  unlimited: boolean; notes: string; items: Item[];
};

function formFrom(a: Agreement | null, clientId: number | null): Form {
  if (!a) return {
    client_id: clientId, name: "Managed services", status: "active", starts_on: todayInput().slice(0, 8) + "01" /* the 1st of this month, local time */, ends_on: "", frequency: "monthly", next_bill_on: "",
    auto_send: false, autopay: false, covers_time: true, covered_work_type_ids: [], included_hours: "", unlimited: true, notes: "",
    items: [{ kind: "per_device", description: "Managed workstations", quantity: "1", unit_price: "", device_role: "workstation" },
            { kind: "per_device", description: "Managed servers", quantity: "1", unit_price: "", device_role: "server" }],
  };
  return {
    client_id: a.client_id, name: a.name, status: a.status, starts_on: dateInput(a.starts_on), ends_on: a.ends_on ? dateInput(a.ends_on) : "", frequency: a.frequency,
    next_bill_on: a.next_bill_on ? dateInput(a.next_bill_on) : "", auto_send: a.auto_send, autopay: a.autopay, covers_time: a.covers_time,
    covered_work_type_ids: a.covered_work_type_ids ?? [], included_hours: a.included_minutes != null ? String(a.included_minutes / 60) : "",
    unlimited: a.included_minutes == null, notes: a.notes ?? "",
    items: (a.items ?? []).map((it) => ({ kind: it.kind, description: it.description, quantity: String(it.quantity), unit_price: String(it.unit_price), device_role: it.device_role })),
  };
}

function AgreementEditor({ open, onClose, agreement, clientId, onSaved }: { open: boolean; onClose: () => void; agreement: Agreement | null; clientId: number | null; onSaved: (id: number) => void }) {
  const { toast } = useFeedback();
  const workTypes = useWorkTypes().data?.items ?? [];
  const [clientForMethod, setClientForMethod] = useState<number | null>(null);
  const client = useClientBilling(clientForMethod);
  const [form, setForm] = useState<Form>(formFrom(null, clientId));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (open) { setError(null); setForm(formFrom(agreement, clientId)); } }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => setClientForMethod(form.client_id), [form.client_id]);
  const savedMethod = client.data?.autopay_method ?? null;
  const mailReady = useBillingSettings().data?.mail_configured;
  const set = (p: Partial<Form>) => setForm({ ...form, ...p });
  const saved = agreement && { status: agreement.status, ends_on: agreement.ends_on ? dateInput(agreement.ends_on) : "", invoiced_through: agreement.invoiced_through ? dateInput(agreement.invoiced_through) : "" };
  const setStatus = (status: Form["status"]) => set({ status, ends_on: endDateFor(status, saved, form, todayInput()) });
  const ending = endNote(saved, form, todayInput(), fmtDay);
  const setItem = (i: number, p: Partial<Item>) => set({ items: form.items.map((it, j) => (j === i ? { ...it, ...p } : it)) });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.client_id) return setError(new Error("Choose a client."));
    if (!form.name.trim()) return setError(new Error("Enter a name."));
    const includedHours = form.included_hours.trim() === "" ? 0 : Number(form.included_hours.trim());
    if (!form.unlimited && (!isFinite(includedHours) || includedHours < 0)) return setError(new Error("Included hours must be a number of 0 or more, for example 10 or 7.5."));
    setBusy(true);
    const body = {
      client_id: form.client_id, name: form.name, status: form.status, starts_on: form.starts_on, frequency: form.frequency,
      ...(form.ends_on ? { ends_on: form.ends_on } : { clear_ends_on: true }), ...(form.next_bill_on ? { next_bill_on: form.next_bill_on } : {}),
      auto_send: form.auto_send, autopay: form.autopay, covers_time: form.covers_time, covered_work_type_ids: form.covered_work_type_ids,
      ...(form.unlimited ? { unlimited: true } : { included_minutes: Math.round(includedHours * 60) }), notes: form.notes,
      items: form.items.map((it) => ({ ...it, quantity: it.kind === "fixed" ? it.quantity || "1" : "1", unit_price: it.unit_price || "0" })),
    };
    try {
      const res = agreement ? await api.patch<Agreement>(`/billing/agreements/${agreement.id}`, body) : await api.post<Agreement>("/billing/agreements", body);
      toast(agreement ? "Agreement saved" : "Agreement created");
      onSaved(res.id);
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Drawer open={open} onClose={onClose} title={agreement ? `Edit ${agreement.name}` : "New agreement"} width="max-w-3xl"
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" type="submit" form="agreement-form" loading={busy}>{agreement ? "Save" : "Create agreement"}</Button></>}>
      <form id="agreement-form" onSubmit={submit} className="space-y-5">
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Client" required><ClientSelect value={form.client_id} onChange={(v) => set({ client_id: v })} disabled={!!agreement} /></Field>
          <Field label="Name" required><Input value={form.name} onChange={(e) => set({ name: e.target.value })} /></Field>
          <Field label="Status" help="Only active agreements are billed. Draft is for one still being set up. Ended stops billing for good.">
            <Select value={form.status} onChange={(e) => setStatus(e.target.value as Form["status"])}>
              <option value="active">Active</option><option value="draft">Draft (not billed)</option><option value="ended">Ended</option>
            </Select>
          </Field>
          <Field label="Billed" help="In advance: each period's invoice is created on the first day of that period, for the period ahead.">
            <Select value={form.frequency} onChange={(e) => set({ frequency: e.target.value as Form["frequency"] })}>
              {Object.entries(freqLabel).map(([k, v]) => <option key={k} value={k}>{v}, in advance</option>)}
            </Select>
          </Field>
          <Field label="Starts"><Input type="date" value={form.starts_on} onChange={(e) => set({ starts_on: e.target.value })} /></Field>
          <Field label="Ends" help="Leave empty to keep billing until you end the agreement." hint={ending && <span className={ending.warn ? "text-amber-700" : undefined}>{ending.text}</span>}>
            <Input type="date" value={form.ends_on} disabled={neverRan(saved, form, todayInput())} onChange={(e) => set({ ends_on: e.target.value })} />
          </Field>
          {agreement && <Field label="Next invoice" help="The date the next period's invoice is created. Change it to skip or repeat a period."><Input type="date" value={form.next_bill_on} onChange={(e) => set({ next_bill_on: e.target.value })} /></Field>}
        </div>

        <div>
          <span className="mb-1.5 flex items-center gap-1 text-[13px] font-semibold text-ink-800">
            Lines
            <HelpTip>
              A flat fee bills its quantity times the price. Per device bills the client's approved devices of that kind, and per contact its contacts that are not archived. Counts are taken when each period is billed.
            </HelpTip>
          </span>
          {form.items.length > 0 && (
            <div className="mb-1 hidden gap-2 px-2 text-[11px] font-semibold tracking-wider text-ink-500 uppercase sm:grid sm:grid-cols-[9rem_minmax(0,1fr)_9.5rem_7rem_2rem]">
              <span>Kind</span><span>Description</span><span>Quantity</span><span className="text-right">Price</span><span />
            </div>
          )}
          <div className="space-y-2">
            {form.items.map((it, i) => (
              <div key={i} className="grid items-center gap-2 rounded-lg border border-ink-200 p-2 sm:grid-cols-[9rem_minmax(0,1fr)_9.5rem_7rem_2rem]">
                <Select value={it.kind} onChange={(e) => setItem(i, { kind: e.target.value as Item["kind"] })} aria-label="Line kind">
                  {Object.entries(kindLabel).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                </Select>
                <Input value={it.description} onChange={(e) => setItem(i, { description: e.target.value })} placeholder="Description" aria-label="Description" />
                {it.kind === "per_device" ? (
                  <Select value={it.device_role} onChange={(e) => setItem(i, { device_role: e.target.value as Item["device_role"] })} aria-label="Devices">
                    <option value="any">All devices</option><option value="workstation">Workstations</option><option value="server">Servers</option>
                  </Select>
                ) : it.kind === "fixed" ? (
                  <Input inputMode="decimal" value={it.quantity} onChange={(e) => setItem(i, { quantity: e.target.value })} aria-label="Quantity" placeholder="Qty" />
                ) : <span className="px-1 text-[13px] text-ink-500">Active contacts</span>}
                <Input inputMode="decimal" value={it.unit_price} onChange={(e) => setItem(i, { unit_price: e.target.value })} placeholder="Price" aria-label="Unit price" className="text-right tabular-nums" />
                <Button variant="ghost" size="sm" icon={Trash2} aria-label="Remove line" onClick={() => set({ items: form.items.filter((_, j) => j !== i) })} />
              </div>
            ))}
          </div>
          <Button size="sm" icon={Plus} className="mt-2" onClick={() => set({ items: [...form.items, { kind: "fixed", description: "", quantity: "1", unit_price: "", device_role: "any" }] })}>Add line</Button>
        </div>

        <div className="space-y-3 rounded-lg border border-ink-200 p-3.5">
          <Switch checked={form.covers_time} onChange={(v) => set({ covers_time: v })} label="Covers labor"
            help="Ticket time of the covered work types is included in the agreement price instead of being billed by the hour. With included hours, time beyond them each period is billed as usual." />
          {form.covers_time && (
            <>
              <div>
                <span className="mb-1 flex items-center gap-1 text-[13px] font-medium text-ink-700">Covered work types<HelpTip>Leave all unchecked to cover every billable work type.</HelpTip></span>
                <div className="flex flex-wrap gap-x-4 gap-y-1">
                  {workTypes.filter((w) => w.billable).map((w) => (
                    <Checkbox key={w.id} label={w.name} checked={form.covered_work_type_ids.includes(w.id)}
                      onChange={(on) => set({ covered_work_type_ids: on ? [...form.covered_work_type_ids, w.id] : form.covered_work_type_ids.filter((x) => x !== w.id) })} />
                  ))}
                </div>
              </div>
              <div>
                <span className="mb-1 block text-[13px] font-medium text-ink-700">Included hours</span>
                <div className="flex min-h-9 flex-wrap items-center gap-x-4 gap-y-2">
                <Checkbox checked={form.unlimited} onChange={(v) => set({ unlimited: v })} label="Unlimited" />
                {!form.unlimited && (
                  <label className="inline-flex items-center gap-2 text-[13px] text-ink-700">
                    <Input inputMode="decimal" value={form.included_hours} onChange={(e) => set({ included_hours: e.target.value })} className="w-20!" aria-label="Included hours" /> hours each period; time beyond them is billed by the hour
                  </label>
                )}
                </div>
              </div>
            </>
          )}
        </div>
        <div className="space-y-2">
          <Switch checked={form.auto_send} onChange={(v) => set({ auto_send: v, autopay: v ? form.autopay : false })} label="Send automatically"
            help="Each period's invoice is created as sent and emailed to the client. When off, it waits as a draft for you to review and send." />
          {form.auto_send && mailReady === false && <p className="pl-[46px] text-[12.5px] text-amber-700">Outgoing email is not set up yet, so invoices are marked as sent without an email.</p>}
          {form.auto_send && (
            <Switch checked={form.autopay} disabled={!savedMethod && !form.autopay} onChange={(v) => set({ autopay: v })} label="Charge the saved payment method automatically"
              help={savedMethod ? `Each invoice is charged to ${describeMethod(savedMethod)} as soon as it is created.` : "Each invoice is charged to the client's saved card or bank account as soon as it is created."} />
          )}
          {form.auto_send && form.client_id && client.data && !savedMethod && (
            <p className="pl-[46px] text-[12.5px] text-amber-700">{client.data.name} has no saved payment method. A client saves one by choosing to keep their card or bank account on file when paying an invoice online.</p>
          )}
        </div>
        <Field label="Notes"><Textarea rows={2} value={form.notes} onChange={(e) => set({ notes: e.target.value })} /></Field>
        <ErrorNote error={error} />
      </form>
    </Drawer>
  );
}

function AgreementDetail({ id, onEdit, onClose }: { id: number; onEdit: (a: Agreement) => void; onClose: () => void }) {
  const scope = useScope();
  const currency = useBillingSettings().data?.currency ?? "usd";
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const canEdit = useCanEdit("billing.edit");
  const { data: a, error, isLoading } = useQuery({ queryKey: ["agreement", id], queryFn: () => api.get<Agreement>(`/billing/agreements/${id}`) });
  const preview = useQuery({ queryKey: ["agreement", id, "preview"], queryFn: () => api.get<{ period: string; items: { description: string; quantity: string; unit_price: string }[] }>(`/billing/agreements/${id}/preview`) });
  const [busy, setBusy] = useState(false);
  if (error) return <ErrorNote error={error} />;
  if (isLoading || !a) return <Loading />;
  const billNow = async () => {
    if (!(await confirm({ title: `Bill ${preview.data?.period ?? "the next period"} now?`, message: a.auto_send ? "The invoice is created and emailed now." : "A draft invoice is created now.", confirmLabel: "Bill now" }))) return;
    setBusy(true);
    try {
      const res = await api.post<{ invoice_id: number }>(`/billing/agreements/${id}/bill`);
      invalidate("agreement", "list", "billing-summary");
      toast("Invoice created");
      navigate(scope.to(`/invoices/${res.invoice_id}`));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  const previewItems = preview.data?.items ?? [];
  // Whole cents per line, as on the invoice.
  const previewTotal = previewItems.reduce((n, it) => n + Math.round(Number(it.quantity) * Number(it.unit_price) * 100), 0) / 100;
  const u = a.usage;
  const pct = u && u.included_minutes ? Math.min(100, Math.round((u.covered_minutes / u.included_minutes) * 100)) : null;
  return (
    <Drawer open onClose={onClose} title={a.name} subtitle={a.client_name} width="max-w-2xl"
      footer={canEdit ? <><Button icon={Pencil} onClick={() => onEdit(a)}>Edit</Button>{a.status === "active" && <Button variant="primary" icon={Play} loading={busy} onClick={() => void billNow()}>Bill next period now</Button>}</> : undefined}>
      <div className="space-y-4">
        <div className="flex flex-wrap gap-2 text-[13px] text-ink-600">
          <Badge tone={statusTone[a.status]}>{statusLabel[a.status]}</Badge>
          <span>{freqLabel[a.frequency]} from {fmtDay(a.starts_on)}{a.ends_on ? ` to ${fmtDay(a.ends_on)}` : ""}</span>
          {a.next_bill_on && a.status === "active" && <span>· next invoice {fmtDay(a.next_bill_on)}</span>}
          {a.still_covering && a.ends_on && <span className="text-amber-700">· no longer billed, but covers labor through {fmtDay(a.ends_on)}</span>}
        </div>
        <Card title={`Next invoice${preview.data ? `: ${preview.data.period}` : ""}`} help="Before tax, at today's device and contact counts. Time beyond the included hours is not on it: it stays in Unbilled work and is billed by the hour." pad={false}>
          {preview.error ? <div className="p-4"><ErrorNote error={preview.error} /></div> : preview.isLoading ? <Loading /> : previewItems.length === 0 ? (
            <p className="px-4 py-5 text-center text-[13px] text-ink-500">No lines. Edit the agreement to add them.</p>
          ) : (
            <table className="w-full text-[13px]">
              <tbody>
                {previewItems.map((it, i) => (
                  <tr key={i} className="border-b border-ink-100">
                    <td className="px-4 py-2">{it.description}</td>
                    <td className="px-3 py-2 text-right whitespace-nowrap tabular-nums">{Number(it.quantity)} × {fmtMoney(Number(it.unit_price), currency)}</td>
                    <td className="px-4 py-2 text-right font-medium whitespace-nowrap tabular-nums">{fmtMoney(Number(it.quantity) * Number(it.unit_price), currency)}</td>
                  </tr>
                ))}
                <tr>
                  <td className="px-4 py-2 font-semibold text-ink-900" colSpan={2}>Subtotal</td>
                  <td className="px-4 py-2 text-right font-semibold whitespace-nowrap text-ink-900 tabular-nums">{fmtMoney(previewTotal, currency)}</td>
                </tr>
              </tbody>
            </table>
          )}
        </Card>
        {a.covers_time && u && (
          <Card title={`Labor this period (${fmtDay(u.period_start)} to ${fmtDay(u.period_end)})`}>
            <div className="space-y-2 text-[13px]">
              <div className="flex justify-between"><span>Covered</span><span className="font-medium tabular-nums">{fmtMinutes(u.covered_minutes)}{u.included_minutes != null ? ` of ${fmtMinutes(u.included_minutes)}` : " (unlimited)"}</span></div>
              {pct != null && <div className="h-2 overflow-hidden rounded-full bg-ink-100"><div className={pct >= 100 ? "h-full bg-red-500" : pct >= 80 ? "h-full bg-amber-500" : "h-full bg-emerald-500"} style={{ width: `${pct}%` }} /></div>}
              <div className="flex justify-between text-ink-600"><span>Billed by the hour (beyond the included hours)</span><span className="tabular-nums">{fmtMinutes(u.billable_minutes)}</span></div>
            </div>
          </Card>
        )}
        {(a.invoices ?? []).length > 0 && (
          <Card title="Invoices" pad={false}>
            <ul className="divide-y divide-ink-100 text-[13px]">
              {a.invoices!.map((inv) => (
                <li key={inv.id} className="flex items-center justify-between px-4 py-2">
                  <Link to={scope.to(`/invoices/${inv.id}`)} className="font-medium text-brand-700 hover:underline">{inv.number}</Link>
                  <span className="text-ink-500">{fmtDay(inv.issue_date)} · {invoiceLabel[inv.status as InvoiceStatus] ?? inv.status}</span>
                  <span className="tabular-nums">{fmtMoney(inv.total, currency)}</span>
                </li>
              ))}
            </ul>
          </Card>
        )}
        {a.notes && <Card title="Notes"><p className="text-[13px] whitespace-pre-wrap text-ink-700">{a.notes}</p></Card>}
      </div>
    </Drawer>
  );
}

type AgreementSummary = { total: number; active_count: number; still_covering_count: number; monthly_amount: number };

export default function Agreements() {
  const scope = useScope();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const canEdit = useCanEdit("billing.edit");
  const currency = useBillingSettings().data?.currency ?? "usd";
  const [onlyCovering, setOnlyCovering] = useState(false);
  const list = useList<Agreement>("/billing/agreements", { ...scope.query, ...(onlyCovering ? { still_covering: 1 } : {}) });
  // Headline numbers for every agreement in view, not only this page.
  const summary = useQuery({ queryKey: ["list", "/billing/agreements", "summary", scope.clientId ?? 0], queryFn: () => api.get<AgreementSummary>("/billing/agreements", { ...scope.query, limit: 1 }) });
  const [viewing, setViewing] = useState<number | null>(null);
  const [editing, setEditing] = useState<Agreement | null | undefined>(undefined);
  const remove = async (a: Agreement) => {
    if (!(await confirm({ title: `Delete ${a.name}?`, message: "The agreement is removed permanently.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await api.del(`/billing/agreements/${a.id}`);
      toast("Agreement deleted");
      invalidate("list");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const newButton = canEdit && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New agreement</Button>;
  const s = summary.data;
  const columns: Column<Agreement>[] = [
    {
      key: "name", header: "Agreement", sort: true, className: "w-full max-w-0 min-w-[200px]",
      cell: (a) => (
        <div className="min-w-0">
          <span className="flex min-w-0 items-center gap-2"><span className="truncate font-medium text-ink-900">{a.name}</span>{a.status !== "active" && <Badge tone={statusTone[a.status]}>{statusLabel[a.status]}</Badge>}</span>
          <span className="block text-[12px] text-ink-500 xl:hidden">{freqLabel[a.frequency]}</span>
          {a.still_covering && a.ends_on && <span className="block text-[12px] text-amber-700">No longer billed, but covers labor through {fmtDay(a.ends_on)}</span>}
        </div>
      ),
    },
    ...clientColumn<Agreement>(scope).map((c) => ({ ...c, sort: "client" })),
    { key: "frequency", header: "Billed", help: "Each period's invoice is created at the start of the period, for the period ahead.", sort: true, className: "max-xl:hidden", cell: (a) => <span className="whitespace-nowrap text-ink-700">{freqLabel[a.frequency]}</span> },
    { key: "covers_time", header: "Covers labor", help: "Whether the agreement includes ticket time, and how many hours each period. Time beyond the included hours is billed by the hour.", className: "max-xl:hidden", cell: (a) => <span className="whitespace-nowrap text-ink-700">{a.covers_time ? (a.included_minutes != null ? `${a.included_minutes / 60} h per period` : "Unlimited") : "No"}</span> },
    { key: "period_amount", header: "Each period", help: "The next invoice before tax, at today's device and contact counts.", className: "text-right", cell: (a) => <span className="font-medium whitespace-nowrap text-ink-900 tabular-nums">{fmtMoney(a.period_amount, currency)}</span> },
    { key: "next_bill_on", header: "Next invoice", sort: true, cell: (a) => <span className="whitespace-nowrap text-ink-700">{a.status === "active" && a.next_bill_on ? fmtDay(a.next_bill_on) : "—"}</span> },
    {
      key: "actions", header: "", className: "w-10 text-right",
      cell: (a) => {
        const menu: MenuItem[] = [{ label: "Open", icon: FileSignature, onSelect: () => setViewing(a.id) }, ...(canEdit ? [{ label: "Edit", icon: Pencil, onSelect: async () => setEditing(await api.get<Agreement>(`/billing/agreements/${a.id}`)) }, "separator" as const, { label: a.invoice_count > 0 ? <span>Delete<span className="block text-[12px] text-ink-500">It has invoices; end it instead</span></span> : "Delete", icon: Trash2, danger: true, disabled: a.invoice_count > 0, onSelect: () => void remove(a) }] : [])];
        return <RowMenu label={a.name} items={menu} />;
      },
    },
  ];
  return (
    <>
      <PageHeader icon={FileSignature}
        title={<span className="inline-flex items-center gap-1.5">Agreements<HelpTip label="About agreements">A client's contract, billed each period: flat fees, a price per managed device or per contact, and the ticket time it covers. For the same fixed lines on a schedule, use a recurring invoice.</HelpTip></span>}
        subtitle={s && s.total > 0 ? `${plural(s.active_count, "active agreement")} · about ${fmtMoney(s.monthly_amount, currency)} a month` : <ScopeNote />}
        actions={newButton} />
      {s && (s.still_covering_count > 0 || onlyCovering) && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-[13px] text-amber-900">
          <span>{s.still_covering_count === 0 ? "No ended agreement covers labor anymore."
            : `${plural(s.still_covering_count, "ended agreement")} ${s.still_covering_count === 1 ? "is no longer billed, but covers labor until its end date" : "are no longer billed, but cover labor until their end dates"}. If that is not what you want, edit the end date.`}</span>
          <Button size="sm" onClick={() => setOnlyCovering(!onlyCovering)}>{onlyCovering ? "Show all agreements" : s.still_covering_count === 1 ? "Show it" : "Show them"}</Button>
        </div>
      )}
      <DataTable
        columns={columns}
        list={list}
        onRowClick={(a) => setViewing(a.id)}
        searchPlaceholder={scope.clientId ? "Search agreements…" : "Search agreements or clients…"}
        empty={
          <EmptyState icon={FileSignature} title={list.q || onlyCovering ? "No agreements match" : "No agreements yet"} action={!list.q && !onlyCovering ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : onlyCovering ? "Show all agreements to see the others." : "Agreements bill a client every period: a flat fee, a price per managed device or per contact, and the labor they cover."}
          </EmptyState>
        }
      />
      {viewing !== null && <AgreementDetail id={viewing} onClose={() => setViewing(null)} onEdit={(a) => { setViewing(null); setEditing(a); }} />}
      <AgreementEditor open={editing !== undefined} onClose={() => setEditing(undefined)} agreement={editing ?? null} clientId={scope.clientId ?? null}
        onSaved={(id) => { invalidate("list", "agreement"); setViewing(id); }} />
    </>
  );
}
