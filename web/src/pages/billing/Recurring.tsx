// Recurring invoices: templates that generate an invoice on a schedule, optionally sent and charged automatically.
import { useQuery } from "@tanstack/react-query";
import { Check, FileText, Pencil, Play, Plus, Repeat, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Checkbox, Drawer, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, Modal, PageHeader, Select, Switch, Textarea, Tooltip, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage } from "@/lib/api";
import { dateInput, plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { NumberInput } from "@/pages/automation/shared";
import { clientColumn, dash, fmtDay, RowMenu, useParamState } from "@/pages/psa/common";
import { ClientSelect } from "@/pages/psa/pickers";
import {
  describeMethod, frequencyLabel, invoiceLabel, Money, Note, todayInput, useBillingSettings, useClientBilling, useTaxRates,
  type InvoiceDetail, type InvoiceItem, type MethodDetail, type TaxRate,
} from "./common";
import { computeTotals, ItemsEditor, ItemsTable, lineMath, linesFromItems, linesPayload, linesSignature, TotalsRows, validateLines, type Line } from "./ItemsEditor";
import { centsText, fmtMoney, scaledText } from "./money";

type TemplateItem = { product_id: number | null; description: string; quantity: number; unit_price: number; tax_rate_id: number | null };

type Recurring = {
  id: number; client_id: number; client_name: string; name: string; frequency: string; next_run: string; last_run: string | null; net_days: number | null;
  items: TemplateItem[]; notes: string | null; auto_send: boolean; autopay: boolean; enabled: boolean;
  client_has_autopay: boolean; autopay_method: MethodDetail | null; invoice_count: number; amount: number;
};

type Form = {
  client_id: number | null; name: string; frequency: string; next_run: string; default_terms: boolean; net_days: number | undefined;
  lines: Line[]; notes: string; auto_send: boolean; autopay: boolean; enabled: boolean;
};

const FREQUENCIES = ["weekly", "monthly", "quarterly", "semiannual", "annual"];

const signature = (f: Form) => JSON.stringify([f.client_id, f.name, f.frequency, f.next_run, f.default_terms, f.default_terms ? null : f.net_days, linesSignature(f.lines), f.notes, f.auto_send, f.autopay, f.enabled]);

function formFrom(r: Recurring | null, clientId: number | null): Form {
  if (!r) {
    return { client_id: clientId, name: "", frequency: "monthly", next_run: todayInput(), default_terms: true, net_days: 30, lines: [], notes: "", auto_send: false, autopay: false, enabled: true };
  }
  return {
    client_id: r.client_id, name: r.name, frequency: r.frequency, next_run: dateInput(r.next_run), default_terms: r.net_days === null, net_days: r.net_days ?? 30,
    lines: linesFromItems(r.items), notes: r.notes ?? "", auto_send: r.auto_send, autopay: r.autopay, enabled: r.enabled,
  };
}

/** Template lines shaped like saved invoice lines, with amounts worked out locally, for the read-only view. */
function previewItems(lines: Line[], rates: TaxRate[], taxExempt: boolean): InvoiceItem[] {
  return lines.map((l, i) => {
    const m = lineMath(l, rates, taxExempt);
    return {
      id: i, position: i, kind: "item", product_id: l.product_id, ticket_id: null, ticket_number: null, description: l.description, unit: l.unit,
      quantity: Number(scaledText(m.qtyMilli ?? 0, 3)), unit_price: Number(centsText(m.priceCents ?? 0)), tax_rate_id: l.tax_rate_id,
      tax_percent: Number(scaledText(m.percentMilli, 3)), amount: Number(centsText(m.amountCents)), tax_amount: Number(centsText(m.taxCents)),
    };
  });
}

function Editor({ record, isNew, onClose, onSaved }: { record: Recurring | null; isNew: boolean; onClose: () => void; onSaved: () => void }) {
  const scope = useScope();
  const canWrite = useCanEdit("billing.edit");
  const { toast, confirm } = useFeedback();
  const settings = useBillingSettings();
  const rates = useTaxRates();
  const [form, setForm] = useState<Form>(() => formFrom(record, scope.clientId ?? null));
  const [base, setBase] = useState(() => signature(formFrom(record, scope.clientId ?? null)));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showErrors, setShowErrors] = useState(false);
  const client = useClientBilling(form.client_id);
  const set = (patch: Partial<Form>) => { setForm((f) => ({ ...f, ...patch })); setError(null); };

  const currency = settings.data?.currency ?? "usd";
  const taxExempt = !!client.data?.tax_exempt;
  const rateList = rates.data?.items ?? [];
  const totals = useMemo(() => computeTotals(form.lines, rateList, taxExempt), [form.lines, rateList, taxExempt]);
  const dirty = signature(form) !== base;
  const savedMethod = client.data ? client.data.autopay_method : record?.client_id === form.client_id ? record?.autopay_method : null;
  const hasMethod = client.data ? !!client.data.autopay_method : !!record?.client_has_autopay;
  const defaultDays = client.data?.net_days ?? settings.data?.net_days;
  const pastDue = !!form.next_run && form.next_run <= todayInput();

  const close = async () => {
    if (dirty && canWrite && !(await confirm({ title: "Discard unsaved changes?", message: "Your changes to this recurring invoice have not been saved.", confirmLabel: "Discard changes", danger: true }))) return;
    onClose();
  };

  const save = async () => {
    const problem = !form.client_id ? "Choose the client to invoice."
      : !form.name.trim() ? "Enter a name for this recurring invoice."
      : !form.next_run ? "Choose the date of the next invoice."
      : !form.default_terms && (form.net_days === undefined || !Number.isInteger(form.net_days) || form.net_days < 0 || form.net_days > 365) ? "Payment terms must be a whole number of days between 0 and 365."
      : validateLines(form.lines, { requireOne: true });
    if (problem) {
      setShowErrors(true);
      return setError(problem);
    }
    setBusy(true);
    setError(null);
    try {
      const wantDays = form.default_terms ? null : form.net_days!;
      const body = {
        name: form.name.trim(), frequency: form.frequency, next_run: form.next_run, net_days: wantDays, items: linesPayload(form.lines, { template: true }),
        notes: form.notes.trim(), auto_send: form.auto_send, autopay: form.auto_send && hasMethod && form.autopay, enabled: form.enabled,
      };
      const row = isNew
        ? await api.post<Recurring>("/billing/recurring", { ...body, client_id: form.client_id })
        : await api.patch<Recurring>(`/billing/recurring/${record!.id}`, body);
      if ((row.net_days ?? null) !== wantDays) {
        toast(`Saved, but the server kept the payment terms at ${row.net_days} days instead of switching back to the default.`, "error");
      } else {
        toast(isNew ? "Recurring invoice created" : "Recurring invoice saved");
      }
      setBase(signature(form));
      onSaved();
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const autopayBlocked = !form.client_id ? "Choose a client first."
    : !hasMethod ? `${client.data?.name ?? record?.client_name ?? "This client"} has no saved payment method. A client saves one by choosing to keep their card or bank account on file when paying an invoice online.`
    : !form.auto_send ? "Turn on \"Send automatically\" first. Only invoices that are sent can be charged."
    : null;

  return (
    <Drawer
      open
      onClose={() => void close()}
      width="max-w-4xl"
      title={isNew ? "New recurring invoice" : record?.name ?? "Recurring invoice"}
      subtitle={isNew ? undefined : `${record?.client_name} · ${plural(Number(record?.invoice_count) || 0, "invoice")} generated${record?.last_run ? ` · last on ${fmtDay(record.last_run)}` : ""}`}
      footer={canWrite ? (
        <>
          {error && <span role="alert" className="mr-auto text-[13px] font-medium text-red-700">{error}</span>}
          <Button onClick={() => void close()}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={!isNew && !dirty} onClick={() => void save()}>{isNew ? "Create recurring invoice" : "Save changes"}</Button>
        </>
      ) : <Button onClick={onClose}>Close</Button>}
    >
      <fieldset disabled={!canWrite} className="space-y-5">
        <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
          <Field label="Client" required error={showErrors && !form.client_id ? "Choose a client." : undefined}>
            {isNew && !scope.clientId
              ? <ClientSelect value={form.client_id} onChange={(id) => set({ client_id: id, autopay: false })} required />
              : <div className="flex h-9 items-center text-sm font-medium text-ink-900">{record?.client_name ?? scope.client?.name ?? client.data?.name ?? ""}</div>}
          </Field>
          <Field label="Name" required help="For your team; it is not printed on the invoice." error={showErrors && !form.name.trim() ? "Enter a name." : undefined}>
            <Input value={form.name} maxLength={120} placeholder="Monthly managed services" onChange={(e) => set({ name: e.target.value })} />
          </Field>
          <Field label="Frequency" required>
            <Select value={form.frequency} onChange={(e) => set({ frequency: e.target.value })}>
              {FREQUENCIES.map((f) => <option key={f} value={f}>{frequencyLabel[f]}</option>)}
            </Select>
          </Field>
          <Field
            label="Next invoice date" required
            hint={pastDue && form.enabled ? "This date is today or earlier, so the invoice is generated within about 15 minutes of saving." : "The invoice is created on this date, then the date moves forward by the frequency."}
          >
            <Input type="date" required value={form.next_run} onChange={(e) => set({ next_run: e.target.value })} />
          </Field>
          <div className="sm:col-span-2">
            <span className="mb-1 block text-[13px] font-medium text-ink-700">Payment terms</span>
            <div className="flex min-h-9 flex-wrap items-center gap-x-5 gap-y-2">
              <Checkbox checked={form.default_terms} disabled={!canWrite} onChange={(v) => set({ default_terms: v })} label={`Use the ${client.data?.net_days != null ? "client's" : "default"} terms${defaultDays !== undefined && defaultDays !== null ? ` (${defaultDays} days)` : ""}`} />
              {!form.default_terms && <NumberInput value={form.net_days} min={0} max={365} step={1} suffix="days after the invoice date" ariaLabel="Payment terms in days" onChange={(v) => set({ net_days: v })} />}
            </div>
          </div>
        </div>

        <section>
          <h3 className="mb-2 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Lines on each invoice</h3>
          <div className="overflow-hidden rounded-lg border border-ink-200">
            {rates.error ? <div className="p-4"><ErrorNote error={rates.error} /></div> : canWrite ? (
              <ItemsEditor lines={form.lines} onChange={(lines) => set({ lines })} rates={rateList} taxExempt={taxExempt} currency={currency} showErrors={showErrors} />
            ) : (
              <ItemsTable items={previewItems(form.lines, rateList, taxExempt)} currency={currency} />
            )}
          </div>
          <div className="mt-3 ml-auto w-full max-w-xs">
            <TotalsRows totals={totals} currency={currency} taxExempt={taxExempt} />
            <p className="mt-1.5 text-right text-[12px] text-ink-500">Per invoice, at today's tax rates.</p>
          </div>
        </section>

        <Field label="Notes on the invoice" hint="Printed on every invoice this generates.">
          <Textarea rows={2} value={form.notes} maxLength={4000} onChange={(e) => set({ notes: e.target.value })} />
        </Field>

        <section className="divide-y divide-ink-100 rounded-lg border border-ink-200">
          <div className="flex items-start justify-between gap-6 px-4 py-3">
            <div>
              <div className="text-sm font-medium text-ink-900">Send automatically</div>
              <p className="mt-0.5 text-[12.5px] leading-snug text-ink-500">
                The invoice is created as sent and its link is emailed to the client. When this is off, the invoice is created as a draft for you to review and send.
              </p>
              {form.auto_send && settings.data && !settings.data.mail_configured && (
                <p className="mt-1 text-[12.5px] text-amber-700">Outgoing email is not set up yet, so invoices will be marked as sent without an email.</p>
              )}
            </div>
            <Switch checked={form.auto_send} disabled={!canWrite} onChange={(v) => set({ auto_send: v, autopay: v ? form.autopay : false })} />
          </div>
          <div className="flex items-start justify-between gap-6 px-4 py-3">
            <div>
              <div className="text-sm font-medium text-ink-900">Charge the saved payment method automatically</div>
              <p className="mt-0.5 text-[12.5px] leading-snug text-ink-500">
                {hasMethod && savedMethod
                  ? <>Each invoice is charged to <span className="font-medium text-ink-700">{describeMethod(savedMethod)}</span> as soon as it is generated. A failed charge is reported in the activity feed and the invoice stays open.</>
                  : "Each invoice is charged to the client's saved card or bank account as soon as it is generated."}
              </p>
              {autopayBlocked && <p className="mt-1 text-[12.5px] text-amber-700">{autopayBlocked}</p>}
            </div>
            <Switch checked={form.autopay && !autopayBlocked} disabled={!canWrite || !!autopayBlocked} onChange={(v) => set({ autopay: v })} />
          </div>
          <div className="flex items-start justify-between gap-6 px-4 py-3">
            <div>
              <div className="text-sm font-medium text-ink-900">Enabled</div>
              <p className="mt-0.5 text-[12.5px] leading-snug text-ink-500">Off pauses the schedule; the template is kept.</p>
            </div>
            <Switch checked={form.enabled} disabled={!canWrite} onChange={(v) => set({ enabled: v })} />
          </div>
        </section>
        {!canWrite && <Note>Your account is read-only, so this recurring invoice cannot be changed.</Note>}
      </fieldset>
    </Drawer>
  );
}

/** Loads the record for `?open=<id>` and shows the editor once it is here. */
function EditDrawer({ id, onClose, onSaved }: { id: string; onClose: () => void; onSaved: () => void }) {
  const { data, error, isLoading } = useQuery({ queryKey: ["recurring", id], queryFn: () => api.get<Recurring>(`/billing/recurring/${id}`), gcTime: 0 });
  if (error || isLoading || !data) {
    return (
      <Drawer open onClose={onClose} width="max-w-4xl" title="Recurring invoice">
        {error ? <ErrorNote error={error} /> : <Loading />}
      </Drawer>
    );
  }
  return <Editor key={data.id} record={data} isNew={false} onClose={onClose} onSaved={onSaved} />;
}

export default function RecurringInvoices() {
  const scope = useScope();
  const canWrite = useCanEdit("billing.edit");
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const list = useList<Recurring>("/billing/recurring", scope.query);
  const settings = useBillingSettings();
  const cur = settings.data?.currency ?? "usd";
  const [openId, setOpenId] = useParamState("open");
  const [creating, setCreating] = useState(false);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [generated, setGenerated] = useState<{ invoice: InvoiceDetail; from: string } | null>(null);

  useEffect(() => setCreating(false), [scope.clientId]);
  const refresh = () => invalidate("list", "recurring", "billing-summary");

  const toggle = async (r: Recurring, enabled: boolean) => {
    setBusyId(r.id);
    try {
      await api.patch(`/billing/recurring/${r.id}`, { enabled });
      toast(enabled ? `${r.name} resumed` : `${r.name} paused`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusyId(null);
    }
  };
  const run = async (r: Recurring) => {
    const upcoming = dateInput(r.next_run) > todayInput();
    if (!(await confirm({
      title: `Generate an invoice from ${r.name} now?`,
      message: (
        <div className="space-y-2">
          <p>
            This creates an invoice for {r.client_name} dated today.{" "}
            {r.auto_send
              ? <>It is created as <strong className="font-semibold">sent</strong> and emailed to the client{r.autopay ? ", and their saved payment method is charged" : ""}.</>
              : <>It is created as a <strong className="font-semibold">draft</strong> for you to review.</>}
          </p>
          <p>{upcoming ? `The scheduled invoice on ${fmtDay(r.next_run)} is still generated as planned.` : "The schedule then moves on to the next period."}</p>
        </div>
      ),
      confirmLabel: "Generate invoice",
    }))) return;
    setBusyId(r.id);
    try {
      const res = await api.post<{ invoice_id: number }>(`/billing/recurring/${r.id}/run`);
      refresh();
      const invoice = await api.get<InvoiceDetail>(`/billing/invoices/${res.invoice_id}`);
      setGenerated({ invoice, from: r.name });
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusyId(null);
    }
  };
  const remove = async (r: Recurring) => {
    if (!(await confirm({
      title: `Delete ${r.name}?`,
      message: `No more invoices are generated from it. ${Number(r.invoice_count) ? `The ${plural(Number(r.invoice_count), "invoice")} it already generated are kept.` : ""} To stop it for a while instead, turn it off.`,
      confirmLabel: "Delete", danger: true,
    }))) return;
    try {
      await api.del(`/billing/recurring/${r.id}`);
      toast("Recurring invoice deleted");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const yes = (label: string) => <Tooltip content={label}><span className="inline-flex text-emerald-600"><Check className="size-4" aria-label={label} /></span></Tooltip>;
  const columns: Column<Recurring>[] = [
    {
      key: "name", header: "Name", className: "w-full max-w-0 min-w-[180px]",
      cell: (r) => (
        <div className="min-w-0">
          <div title={r.name} className={`truncate font-medium ${r.enabled ? "text-ink-900" : "text-ink-500"}`}>{r.name}</div>
          <div className="truncate text-[12px] text-ink-500"><span className="xl:hidden">{frequencyLabel[r.frequency] ?? r.frequency} · </span>{plural(r.items?.length ?? 0, "line")}{r.net_days !== null ? ` · due in ${r.net_days} days` : ""}</div>
        </div>
      ),
    },
    ...clientColumn<Recurring>(scope),
    { key: "frequency", header: "Frequency", className: "max-xl:hidden", cell: (r) => <span className="whitespace-nowrap text-ink-700">{frequencyLabel[r.frequency] ?? r.frequency}</span> },
    { key: "amount", header: "Amount", help: "Each invoice's total before tax.", className: "text-right", cell: (r) => <Money value={r.amount} currency={cur} className="font-medium text-ink-900" /> },
    {
      key: "next_run", header: "Next invoice",
      cell: (r) => (r.enabled
        ? <span className="whitespace-nowrap text-ink-800">{fmtDay(r.next_run)}</span>
        : <Badge tone="gray">Paused</Badge>),
    },
    { key: "last_run", header: "Last run", className: "hidden min-[1400px]:table-cell", cell: (r) => (r.last_run ? <span className="whitespace-nowrap text-ink-600">{fmtDay(r.last_run)}</span> : <span className="text-ink-400">Never</span>) },
    {
      key: "invoice_count", header: "Invoices", className: "text-right max-xl:hidden",
      cell: (r) => (Number(r.invoice_count) > 0
        ? <Link to={scope.to(`/invoices?recurring_id=${r.id}`)} className="font-medium text-brand-700 tabular-nums hover:underline">{Number(r.invoice_count).toLocaleString()}</Link>
        : <span className="text-ink-300">0</span>),
    },
    { key: "auto_send", header: "Auto-send", className: "text-center hidden min-[1400px]:table-cell", cell: (r) => (r.auto_send ? yes("Sent automatically") : dash) },
    { key: "autopay", header: "Autopay", help: "Each invoice is charged to the client's saved card or bank account as soon as it is created.", className: "text-center max-xl:hidden", cell: (r) => (r.autopay ? yes(`Charges ${describeMethod(r.autopay_method, "the saved payment method")}`) : dash) },
    {
      key: "enabled", header: "Enabled",
      cell: (r) => (canWrite
        ? <span data-noclick><Switch checked={r.enabled} disabled={busyId === r.id} onChange={(v) => void toggle(r, v)} /></span>
        : <Badge tone={r.enabled ? "green" : "gray"}>{r.enabled ? "On" : "Off"}</Badge>),
    },
    ...(canWrite ? [{
      key: "actions", header: "", className: "w-10 text-right",
      cell: (r: Recurring) => (
        <RowMenu
          label={r.name}
          items={[
            { label: "Edit", icon: Pencil, onSelect: () => setOpenId(r.id) },
            { label: "Generate now", icon: Play, onSelect: () => void run(r) },
            ...(Number(r.invoice_count) > 0 ? [{ label: "View its invoices", icon: FileText, onSelect: () => navigate(scope.to(`/invoices?recurring_id=${r.id}`)) }] : []),
            "separator",
            { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(r) },
          ]}
        />
      ),
    } as Column<Recurring>] : []),
  ];
  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setCreating(true)}>New recurring invoice</Button>;
  const active = list.rows.filter((r) => r.enabled).length;

  return (
    <>
      <PageHeader
        icon={Repeat}
        title={<span className="inline-flex items-center gap-1.5">Recurring invoices<HelpTip label="About recurring invoices">The same lines invoiced on a schedule. For prices per managed device or contact, or covered ticket time, use an agreement.</HelpTip></span>}
        subtitle={<><ScopeNote />{!list.loading && list.total > 0 && <span>{active} active{list.total > active ? `, ${list.total - active} paused` : ""}</span>}</>}
        actions={newButton}
      />
      <DataTable
        columns={columns}
        list={list}
        onRowClick={(r) => setOpenId(r.id)}
        searchPlaceholder="Search name or client…"
        empty={
          <EmptyState icon={Repeat} title={list.q ? "No recurring invoices match" : "No recurring invoices yet"} action={!list.q ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : "Set up a recurring invoice for work you bill on a schedule, such as a monthly managed services agreement."}
          </EmptyState>
        }
      />
      {creating && <Editor record={null} isNew onClose={() => setCreating(false)} onSaved={refresh} />}
      {openId && !creating && <EditDrawer key={openId} id={openId} onClose={() => setOpenId(null)} onSaved={refresh} />}
      <Modal
        open={!!generated}
        onClose={() => setGenerated(null)}
        size="sm"
        title="Invoice generated"
        footer={
          <>
            <Button onClick={() => setGenerated(null)}>Close</Button>
            {generated && <Link to={scope.to(`/invoices/${generated.invoice.id}`)}><Button variant="primary">Open {generated.invoice.display_number}</Button></Link>}
          </>
        }
      >
        {generated && (
          <p className="text-sm text-ink-700">
            <Link to={scope.to(`/invoices/${generated.invoice.id}`)} className="font-semibold text-brand-700 hover:underline">{generated.invoice.display_number}</Link>{" "}
            for {fmtMoney(generated.invoice.total, generated.invoice.currency)} was created from {generated.from} for {generated.invoice.client_name}.
            Its status is <strong className="font-semibold">{invoiceLabel[generated.invoice.status]?.toLowerCase() ?? generated.invoice.status}</strong>
            {generated.invoice.status === "draft" ? ", so review it and send it when you are ready." : "."}
          </p>
        )}
      </Modal>
    </>
  );
}
