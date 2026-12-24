// Invoice editor and viewer: lines, totals, payments, and the actions that fit the invoice's state.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ArrowLeft, Ban, Copy as CopyIcon, CreditCard, ExternalLink, HandCoins, Lock, MoreHorizontal, Receipt, Repeat, RotateCcw, Save, Send, Trash2, Undo2,
} from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { Badge, Button, Card, cx, EmptyState, ErrorNote, Field, Input, Loading, Menu, Textarea, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { api, ApiError, errorMessage, noPage } from "@/lib/api";
import { dateInput, fmtDateTime } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { CopyButton, useUnsavedGuard } from "@/pages/automation/shared";
import { fmtDay } from "@/pages/psa/common";
import { ClientSelect } from "@/pages/psa/pickers";
import {
  addDays, InvoiceStatusBadge, isOpenInvoice, Money, PaymentMethod, paymentStatusLabel, paymentTone, sourceLabel, todayInput,
  useBillingSettings, useClientBilling, useTaxRates, describeMethod,
  type BillingSettings, type ClientProfile, type InvoiceDetail, type Payment,
} from "./common";
import { computeTotals, ItemsEditor, ItemsTable, linesFromItems, linesPayload, linesSignature, validateLines, type Line, type Totals } from "./ItemsEditor";
import { fmtCents, fmtPercent, toCents } from "./money";
import { ChargeDialog, RecordPaymentDialog, RefundDialog, SendDialog } from "./PaymentDialogs";
import { voidNote } from "./voidNote";

// The shared Button keeps its horizontal padding on icon-only buttons, which squeezes the icon; this removes it.
const iconOnly = "px-0!";

type Form = { issue_date: string; due_date: string; notes: string; internal_note: string; lines: Line[] };

const formSignature = (f: Form) => JSON.stringify([f.issue_date, f.due_date, f.notes, f.internal_note, linesSignature(f.lines)]);

function formFromInvoice(inv: InvoiceDetail): Form {
  return { issue_date: dateInput(inv.issue_date), due_date: dateInput(inv.due_date), notes: inv.notes ?? "", internal_note: inv.internal_note ?? "", lines: linesFromItems(inv.items) };
}

// ---------------------------------------------------------------- shared cards

function BackLink() {
  const scope = useScope();
  return (
    <Link to={scope.to("/invoices")} className="mb-2 inline-flex items-center gap-1 text-[13px] font-medium text-ink-500 hover:text-ink-800">
      <ArrowLeft className="size-3.5" /> Invoices
    </Link>
  );
}

function Header({ title, badges, subtitle, actions }: { title: ReactNode; badges?: ReactNode; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-4">
      <BackLink />
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 items-center gap-3">
          <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-white text-brand-600 shadow-card ring-1 ring-ink-200">
            <Receipt className="size-5" />
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-[22px] leading-tight font-semibold text-ink-900">{title}</h1>
              {badges}
            </div>
            {subtitle && <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-ink-500">{subtitle}</div>}
          </div>
        </div>
        {actions && <div className="flex flex-wrap items-center justify-end gap-2">{actions}</div>}
      </div>
    </div>
  );
}

function feeLine(settings: BillingSettings | undefined, exempt: boolean, currency: string): string | null {
  if (!settings || !settings.card_fee_enabled || !settings.card_enabled || exempt) return null;
  const percent = Number(settings.card_fee_percent) || 0;
  const fixedCents = toCents(settings.card_fee_fixed);
  if (percent <= 0 && fixedCents <= 0) return null;
  const parts = [percent > 0 ? fmtPercent(percent) : null, fixedCents > 0 ? fmtCents(fixedCents, currency) : null].filter(Boolean).join(" + ");
  return `Card payments add a ${parts} processing fee${settings.card_fee_credit_only ? " (credit cards only)" : ""}${settings.ach_enabled ? "; bank payments have no fee" : ""}.`;
}

function SummaryCard({ totals, paidCents, currency, live, taxExempt, fee, status }: {
  totals: Totals; paidCents: number; currency: string; live: boolean; taxExempt: boolean; fee: string | null; status?: InvoiceDetail["status"];
}) {
  const row = "flex items-center justify-between gap-4 py-1 text-[13.5px]";
  const balance = totals.totalCents - paidCents;
  return (
    <Card title="Summary" actions={live ? <Badge tone="yellow">Not saved yet</Badge> : undefined}>
      <div className={row}><span className="text-ink-600">Subtotal</span><span className="tabular-nums text-ink-900" data-testid="sum-subtotal">{fmtCents(totals.subtotalCents, currency)}</span></div>
      <div className={row}>
        <span className="text-ink-600">Tax{taxExempt ? " (client is tax exempt)" : ""}</span>
        <span className="tabular-nums text-ink-900" data-testid="sum-tax">{fmtCents(totals.taxCents, currency)}</span>
      </div>
      <div className={cx(row, "mt-1 border-t border-ink-100 pt-2 font-semibold")}>
        <span className="text-ink-900">Total</span><span className="tabular-nums text-ink-900" data-testid="sum-total">{fmtCents(totals.totalCents, currency)}</span>
      </div>
      <div className={row}><span className="text-ink-600">Paid</span><span className="tabular-nums text-ink-900" data-testid="sum-paid">{fmtCents(paidCents, currency)}</span></div>
      <div className={cx(row, "mt-1 border-t border-ink-200 pt-2.5")}>
        <span className="text-sm font-semibold text-ink-900">Balance due</span>
        <span className={cx("text-[20px] leading-none font-semibold tabular-nums", status === "void" ? "text-ink-400 line-through" : balance <= 0 && paidCents > 0 ? "text-emerald-600" : "text-ink-900")} data-testid="sum-balance">
          {fmtCents(balance, currency)}
        </span>
      </div>
      {fee && <p className="mt-3 border-t border-ink-100 pt-2.5 text-[12.5px] leading-snug text-ink-500">{fee}</p>}
    </Card>
  );
}

function NotesCard({ form, set, disabled }: { form: Form; set: (patch: Partial<Form>) => void; disabled: boolean }) {
  return (
    <Card title="Notes">
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Notes on the invoice" hint="Printed on the invoice the client sees.">
          <Textarea rows={3} disabled={disabled} value={form.notes} maxLength={4000} placeholder={disabled ? "" : "Thank you for your business."} onChange={(e) => set({ notes: e.target.value })} />
        </Field>
        <Field label="Internal note" hint="Only your team sees this.">
          <Textarea rows={3} disabled={disabled} value={form.internal_note} maxLength={4000} onChange={(e) => set({ internal_note: e.target.value })} />
        </Field>
      </div>
    </Card>
  );
}

function validateForm(form: Form): string | null {
  if (!form.issue_date) return "Choose an issue date.";
  if (form.due_date && form.due_date < form.issue_date) return "The due date cannot be before the issue date.";
  return validateLines(form.lines);
}

// ---------------------------------------------------------------- new invoice

function NewInvoice() {
  const scope = useScope();
  const navigate = useNavigate();
  const canWrite = useCanEdit("billing.edit");
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [params] = useSearchParams();
  const [clientId, setClientId] = useState<number | null>(scope.clientId ?? (Number(params.get("client_id")) || null));
  const [form, setForm] = useState<Form>({ issue_date: todayInput(), due_date: "", notes: "", internal_note: "", lines: [] });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showErrors, setShowErrors] = useState(false);
  const settings = useBillingSettings();
  const rates = useTaxRates();
  const client = useClientBilling(clientId);
  const set = (patch: Partial<Form>) => { setForm((f) => ({ ...f, ...patch })); setError(null); };

  const currency = settings.data?.currency ?? "usd";
  const taxExempt = !!client.data?.tax_exempt;
  const totals = useMemo(() => computeTotals(form.lines, rates.data?.items ?? [], taxExempt), [form.lines, rates.data, taxExempt]);
  const dirty = form.lines.length > 0 || !!form.notes || !!form.internal_note || !!form.due_date;
  const guard = useUnsavedGuard(dirty && canWrite);

  if (!canWrite) {
    return (
      <>
        <Header title="New invoice" />
        <div className="rounded-xl border border-ink-200 bg-white shadow-card">
          <EmptyState icon={Lock} title="Your account is read-only">Ask an administrator for write access to create invoices.</EmptyState>
        </div>
      </>
    );
  }

  const netDays = client.data?.net_days ?? settings.data?.net_days;
  const defaultDue = form.issue_date && netDays !== undefined && netDays !== null ? addDays(form.issue_date, netDays) : null;

  const save = async () => {
    const problem = !clientId ? "Choose the client this invoice is for." : validateForm(form);
    if (problem) {
      setShowErrors(true);
      return setError(problem);
    }
    setBusy(true);
    setError(null);
    try {
      const inv = await api.post<InvoiceDetail>("/billing/invoices", {
        client_id: clientId, issue_date: form.issue_date, due_date: form.due_date || undefined,
        notes: form.notes.trim() || undefined, internal_note: form.internal_note.trim() || undefined, items: linesPayload(form.lines),
      });
      warnIfTotalsDiffer(totals, inv);
      invalidate("list", "billing-summary");
      toast(`Draft ${inv.display_number} created`);
      guard.bypass(() => navigate(scope.to(`/invoices/${inv.id}`), { replace: true }));
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Header
        title="New invoice"
        badges={<Badge tone="gray" dot>Draft</Badge>}
        subtitle={scope.client || client.data ? <span>{scope.client ? scope.client.name : client.data!.name}</span> : undefined}
        actions={
          <>
            <Button onClick={() => navigate(scope.to("/invoices"))}>Cancel</Button>
            <Button variant="primary" icon={Save} loading={busy} onClick={() => void save()}>Save draft</Button>
          </>
        }
      />
      {error && <ErrorNote error={new Error(error)} className="mb-4" />}
      <div className="grid items-start gap-4 min-[1400px]:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-4">
          <Card title="Lines" pad={false}>
            {rates.error ? <div className="p-4"><ErrorNote error={rates.error} /></div> : (
              <ItemsEditor lines={form.lines} onChange={(lines) => set({ lines })} rates={rates.data?.items ?? []} taxExempt={taxExempt} currency={currency} showErrors={showErrors} />
            )}
          </Card>
          <NotesCard form={form} set={set} disabled={false} />
        </div>
        <div className="grid items-start gap-4 md:grid-cols-2 min-[1400px]:flex min-[1400px]:flex-col min-[1400px]:items-stretch">
          <Card title="Details">
            <div className="space-y-3.5">
              <Field label="Client" required error={showErrors && !clientId ? "Choose a client." : undefined}>
                {scope.clientId
                  ? <div className="flex h-9 items-center text-sm font-medium text-ink-900">{scope.client?.name ?? "This client"}</div>
                  : <ClientSelect value={clientId} onChange={(v) => { setClientId(v); setError(null); }} required />}
              </Field>
              <Field label="Issue date" required>
                <Input type="date" required value={form.issue_date} onChange={(e) => set({ issue_date: e.target.value })} />
              </Field>
              <Field label="Due date" hint={form.due_date ? undefined : defaultDue ? `Leave empty for the ${client.data?.net_days != null ? "client's" : "default"} terms: ${netDays} days, due ${fmtDay(defaultDue)}.` : "Leave empty to use the default payment terms."}>
                <Input type="date" min={form.issue_date || undefined} value={form.due_date} onChange={(e) => set({ due_date: e.target.value })} />
              </Field>
            </div>
          </Card>
          <SummaryCard totals={totals} paidCents={0} currency={currency} live={form.lines.length > 0} taxExempt={taxExempt} fee={feeLine(settings.data, !!client.data?.card_fee_exempt, currency)} />
        </div>
      </div>
    </>
  );
}

/** Development aid: the live totals should always match what the server computed from the same lines. */
function warnIfTotalsDiffer(predicted: Totals, inv: InvoiceDetail) {
  const server = { subtotalCents: toCents(inv.subtotal), taxCents: toCents(inv.tax_total), totalCents: toCents(inv.total) };
  if (server.subtotalCents !== predicted.subtotalCents || server.taxCents !== predicted.taxCents || server.totalCents !== predicted.totalCents) {
    console.warn("[billing] live totals differed from the server", { predicted, server, invoice: inv.display_number });
  }
}

// ---------------------------------------------------------------- payments card

function PaymentsCard({ invoice, canWrite, onChanged }: { invoice: InvoiceDetail; canWrite: boolean; onChanged: () => void }) {
  const { toast, confirm } = useFeedback();
  const [refunding, setRefunding] = useState<Payment | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const cur = invoice.currency;
  const remove = async (p: Payment) => {
    if (!(await confirm({
      title: "Delete this payment?",
      message: <>The {fmtCents(toCents(p.amount), cur)} payment is removed from {invoice.display_number} and the balance due goes back up. Use this to correct a payment recorded by mistake.</>,
      confirmLabel: "Delete payment", danger: true,
    }))) return;
    setBusyId(p.id);
    try {
      await api.del(`/billing/payments/${p.id}`);
      toast("Payment deleted");
      onChanged();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusyId(null);
    }
  };
  const th = "px-2.5 py-2 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase";
  return (
    <Card title="Payments" pad={false}>
      {invoice.payments.length === 0 ? (
        <p className="px-4 py-6 text-center text-[13px] text-ink-500">
          {invoice.status === "draft" ? "Payments can be recorded once the invoice is sent." : invoice.status === "void" ? "No payments were made on this invoice." : "No payments yet."}
        </p>
      ) : (
        <div className="relative overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 bg-ink-50/60">
                <th className={cx(th, "pl-4")}>Date</th>
                <th className={th}>Method</th>
                <th className={cx(th, "text-right")}>Amount</th>
                <th className={cx(th, "text-right")}>Card fee</th>
                <th className={cx(th, "text-right")}>Refunded</th>
                <th className={th}>Status</th>
                <th className={th}>Source</th>
                <th className={cx(th, "pr-4")}><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {invoice.payments.map((p) => {
                const remaining = toCents(p.amount) - toCents(p.refunded_amount);
                return (
                  <tr key={p.id} className="border-b border-ink-100 align-top last:border-0">
                    <td className="py-2.5 pr-3 pl-4 whitespace-nowrap text-ink-800"><Tooltip content={fmtDateTime(p.paid_at)}><span>{new Date(p.paid_at).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })}</span></Tooltip></td>
                    <td className="max-w-56 px-2.5 py-2.5"><PaymentMethod payment={p} />{p.note && <div className="mt-0.5 text-[12px] break-words text-ink-500">{p.note}</div>}</td>
                    <td className="px-2.5 py-2.5 text-right"><Money value={p.amount} currency={cur} className="font-medium text-ink-900" /></td>
                    <td className="px-2.5 py-2.5 text-right"><Money value={p.fee_amount} currency={cur} dashZero /></td>
                    <td className="px-2.5 py-2.5 text-right"><Money value={p.refunded_amount} currency={cur} dashZero negative /></td>
                    <td className="px-2.5 py-2.5">
                      <Badge tone={paymentTone[p.status] ?? "gray"} dot>{paymentStatusLabel[p.status] ?? p.status}</Badge>
                      {p.failure_message && <div className="mt-1 max-w-56 text-[12px] text-red-700">{p.failure_message}</div>}
                    </td>
                    <td className="px-2.5 py-2.5 whitespace-nowrap text-ink-600">
                      {sourceLabel[p.source] ?? p.source}
                      {p.created_by_name && p.source === "manual" && <div className="text-[12px] text-ink-400">{p.created_by_name}</div>}
                    </td>
                    <td className="py-2 pr-3 pl-1 text-right whitespace-nowrap">
                      {canWrite && p.status === "succeeded" && remaining > 0 && (
                        <Tooltip content="Refund">
                          <Button size="sm" variant="ghost" icon={Undo2} aria-label="Refund payment" className={iconOnly} onClick={() => setRefunding(p)} />
                        </Tooltip>
                      )}
                      {canWrite && !p.online && (
                        <Tooltip content="Delete payment">
                          <Button size="sm" variant="ghost" icon={Trash2} aria-label="Delete payment" className={iconOnly} loading={busyId === p.id} onClick={() => void remove(p)} />
                        </Tooltip>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <RefundDialog payment={refunding} currency={cur} open={!!refunding} onClose={() => setRefunding(null)} onDone={() => { toast("Refund recorded"); onChanged(); }} />
    </Card>
  );
}

// ---------------------------------------------------------------- existing invoice

function ExistingInvoice({ id }: { id: string }) {
  const scope = useScope();
  const navigate = useNavigate();
  const canWrite = useCanEdit("billing.edit");
  const invalidate = useInvalidate();
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const key = ["invoice", id];
  const { data: inv, error, isLoading } = useQuery({ queryKey: key, queryFn: () => api.get<InvoiceDetail>(`/billing/invoices/${id}`) });
  const settings = useBillingSettings();
  const rates = useTaxRates();

  const [form, setForm] = useState<Form | null>(null);
  const [base, setBase] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [showErrors, setShowErrors] = useState(false);
  const [dialog, setDialog] = useState<"send" | "pay" | "charge" | null>(null);

  const dirty = !!form && formSignature(form) !== base;
  const load = (next: InvoiceDetail) => {
    const f = formFromInvoice(next);
    setForm(f);
    setBase(formSignature(f));
    setSaveError(null);
    setShowErrors(false);
  };
  // Take the server's copy whenever it changes, unless there are edits in progress.
  useEffect(() => {
    if (inv && (!form || !dirty)) load(inv);
  }, [inv]); // eslint-disable-line react-hooks/exhaustive-deps
  const guard = useUnsavedGuard(dirty && canWrite);

  const linesDirty = !!form && !!inv && linesSignature(form.lines) !== linesSignature(linesFromItems(inv.items));
  const liveTotals = useMemo(
    () => (form && inv ? computeTotals(form.lines, rates.data?.items ?? [], inv.tax_exempt) : null),
    [form, inv, rates.data],
  );

  if (noPage(error, inv)) {
    if (error instanceof ApiError && error.status === 404) {
      return (
        <>
          <BackLink />
          <div className="rounded-xl border border-ink-200 bg-white shadow-card">
            <EmptyState icon={Receipt} title="Invoice not found" action={<Link to={scope.to("/invoices")}><Button>Back to invoices</Button></Link>}>It may have been deleted.</EmptyState>
          </div>
        </>
      );
    }
    return <><BackLink /><ErrorNote error={error} /></>;
  }
  if (isLoading || !inv || !form) return <Loading />;

  const cur = inv.currency;
  const isVoid = inv.status === "void";
  const isDraft = inv.status === "draft";
  const open = isOpenInvoice(inv.status);
  const canEditLines = canWrite && inv.editable;
  const canEditMeta = canWrite && !isVoid;
  const set = (patch: Partial<Form>) => { setForm((f) => (f ? { ...f, ...patch } : f)); setSaveError(null); };
  const refresh = () => invalidate("invoice", "list", "billing-summary");
  const serverTotals: Totals = { subtotalCents: toCents(inv.subtotal), taxCents: toCents(inv.tax_total), totalCents: toCents(inv.total) };
  const totals = linesDirty && liveTotals ? liveTotals : serverTotals;
  const hasPending = inv.payments.some((p) => p.status === "pending");

  /** Saves edits. Returns true when the invoice on the server matches the form. */
  const save = async (): Promise<boolean> => {
    if (!dirty) return true;
    const problem = validateForm(form);
    if (problem) {
      setShowErrors(true);
      setSaveError(problem);
      return false;
    }
    setBusy("save");
    setSaveError(null);
    try {
      const body: Record<string, unknown> = { issue_date: form.issue_date, due_date: form.due_date || undefined, notes: form.notes.trim(), internal_note: form.internal_note.trim() };
      if (linesDirty && canEditLines) body.items = linesPayload(form.lines);
      const next = await api.patch<InvoiceDetail>(`/billing/invoices/${inv.id}`, body);
      if (body.items && liveTotals) warnIfTotalsDiffer(liveTotals, next);
      qc.setQueryData(key, next);
      load(next);
      invalidate("list", "billing-summary");
      toast("Invoice saved");
      return true;
    } catch (e) {
      setSaveError(errorMessage(e));
      return false;
    } finally {
      setBusy(null);
    }
  };

  const act = async (name: string, fn: () => Promise<void>) => {
    setBusy(name);
    try {
      await fn();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };

  const duplicate = () => act("duplicate", async () => {
    const res = await api.post<{ id: number }>(`/billing/invoices/${inv.id}/duplicate`);
    invalidate("list", "billing-summary");
    toast("Draft copy created");
    navigate(scope.to(`/invoices/${res.id}`));
  });
  const voidInvoice = async () => {
    // Without an answer, the question leaves out what automatic billing does.
    const client = await api.get<ClientProfile>(`/billing/clients/${inv.client_id}`).catch(() => undefined);
    const aboutTime = voidNote(inv.items, client);
    if (!(await confirm({
      title: `Void ${inv.display_number}?`,
      message: (
        <div className="space-y-2">
          <p>The invoice and its number stay on record, but it no longer counts as owed and the client can no longer pay it.</p>
          {aboutTime && <p>{aboutTime}</p>}
          <p>You can reopen a void invoice as a draft later.</p>
        </div>
      ),
      confirmLabel: "Void invoice", danger: true,
    }))) return;
    await act("void", async () => {
      await api.post(`/billing/invoices/${inv.id}/void`);
      toast(`${inv.display_number} is void`);
      refresh();
    });
  };
  const reopen = () => act("reopen", async () => {
    await api.post(`/billing/invoices/${inv.id}/reopen`);
    toast(`${inv.display_number} reopened as a draft`);
    refresh();
  });
  const remove = async () => {
    if (!(await confirm({
      title: `Delete draft ${inv.display_number}?`,
      message: "The draft is removed for good. Ticket time on it becomes unbilled again. Its number is not reused.",
      confirmLabel: "Delete draft", danger: true,
    }))) return;
    await act("delete", async () => {
      await api.del(`/billing/invoices/${inv.id}`);
      toast("Draft deleted");
      invalidate("list", "billing-summary");
      guard.bypass(() => navigate(scope.to("/invoices"), { replace: true }));
    });
  };
  const openSend = () => {
    if (form.lines.length === 0) return toast("Add at least one line before sending the invoice.", "error");
    setDialog("send");
  };

  const mailReady = !!settings.data?.mail_configured;
  const menu: MenuItem[] = [];
  if (canWrite) {
    if (open && mailReady) menu.push({ label: "Send again", icon: Send, onSelect: () => setDialog("send") });
    menu.push({ label: "Duplicate", icon: CopyIcon, onSelect: () => void duplicate() });
    if (!isVoid && !isDraft) {
      const blocked = toCents(inv.amount_paid) > 0 ? "Refund the payments first" : hasPending ? "A payment is still processing" : null;
      menu.push("separator", {
        label: blocked ? <span>Void invoice<span className="block text-[12px] text-ink-500">{blocked}</span></span> : "Void invoice",
        icon: Ban, danger: true, disabled: !!blocked, onSelect: () => void voidInvoice(),
      });
    }
    if (isDraft) menu.push("separator", { label: "Delete draft", icon: Trash2, danger: true, onSelect: () => void remove() });
  }

  const actions = (
    <>
      {canWrite && dirty && <Button onClick={() => load(inv)} disabled={busy !== null}>Discard</Button>}
      {canEditMeta && <Button variant={dirty ? "primary" : "secondary"} icon={Save} disabled={!dirty} loading={busy === "save"} onClick={() => void save()}>Save</Button>}
      {canWrite && isDraft && <Button variant={dirty ? "secondary" : "primary"} icon={Send} onClick={openSend}>Send</Button>}
      {canWrite && isVoid && <Button icon={RotateCcw} loading={busy === "reopen"} onClick={() => void reopen()}>Reopen as draft</Button>}
      {canWrite && open && <Button variant={dirty ? "secondary" : "primary"} icon={HandCoins} onClick={() => setDialog("pay")}>Record payment</Button>}
      {canWrite && open && inv.has_autopay && !hasPending && <Button icon={CreditCard} onClick={() => setDialog("charge")}>Charge saved method</Button>}
      {!isDraft && !isVoid && (
        <>
          <CopyButton text={inv.public_url} label={open ? "Copy payment link" : "Copy link"} size="md" />
          <Tooltip content="Open client view">
            <a href={inv.public_url} target="_blank" rel="noreferrer" aria-label="Open client view" className="inline-flex size-9 shrink-0 items-center justify-center rounded-md border border-ink-200 bg-white text-ink-700 shadow-sm hover:bg-ink-50">
              <ExternalLink className="size-4" />
            </a>
          </Tooltip>
        </>
      )}
      {menu.length > 0 && <Menu trigger={<Button icon={MoreHorizontal} aria-label="More actions" className={iconOnly} loading={busy !== null && busy !== "save"} />} items={menu} />}
    </>
  );

  const lockReason = isVoid
    ? "This invoice is void, so it cannot be changed. Reopen it as a draft to edit it."
    : !inv.editable
      ? `This invoice has ${hasPending && toCents(inv.amount_paid) === 0 ? "a payment in progress" : "payments"}, so its lines can no longer change. Dates and notes can still be edited.`
      : null;
  const ticketHref = (ticketId: number) => scope.forClient(inv.client_id, `/tickets/${ticketId}`);

  return (
    <>
      <Header
        title={inv.display_number}
        badges={<InvoiceStatusBadge invoice={inv} />}
        subtitle={
          <>
            <Link to={`/c/${inv.client_id}/invoices`} className="font-medium text-ink-700 hover:text-brand-700 hover:underline">{inv.client_name}</Link>
            <span>·</span>
            <span>Due {fmtDay(inv.due_date)}</span>
            {!isVoid && (
              <>
                <span>·</span>
                <span>Balance <span className="font-semibold text-ink-800 tabular-nums">{fmtCents(totals.totalCents - toCents(inv.amount_paid), cur)}</span></span>
              </>
            )}
            {inv.recurring_id && (
              <>
                <span>·</span>
                <Link to={scope.to(`/recurring-invoices?open=${inv.recurring_id}`)} className="inline-flex items-center gap-1 hover:text-brand-700 hover:underline">
                  <Repeat className="size-3.5" />{inv.recurring_name ?? "Recurring invoice"}
                </Link>
              </>
            )}
          </>
        }
        actions={actions}
      />
      {saveError && <ErrorNote error={new Error(saveError)} className="mb-4" />}
      <div className="grid items-start gap-4 min-[1400px]:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-4">
          <Card title="Lines" pad={false}>
            {lockReason && canWrite && (
              <div className="flex items-start gap-2 border-b border-ink-100 bg-ink-50/70 px-4 py-2.5 text-[13px] text-ink-600">
                <Lock className="mt-0.5 size-3.5 shrink-0 text-ink-400" />{lockReason}
              </div>
            )}
            {canEditLines ? (
              rates.error ? <div className="p-4"><ErrorNote error={rates.error} /></div> : (
                <ItemsEditor lines={form.lines} onChange={(lines) => set({ lines })} rates={rates.data?.items ?? []} taxExempt={inv.tax_exempt} currency={cur} showErrors={showErrors} ticketHref={ticketHref} />
              )
            ) : (
              <ItemsTable items={inv.items} currency={cur} ticketHref={ticketHref} />
            )}
          </Card>
          {(!isDraft || inv.payments.length > 0) && <PaymentsCard invoice={inv} canWrite={canWrite} onChanged={refresh} />}
          <NotesCard form={form} set={set} disabled={!canEditMeta} />
        </div>
        <div className="grid items-start gap-4 md:grid-cols-2 min-[1400px]:flex min-[1400px]:flex-col min-[1400px]:items-stretch">
          <SummaryCard
            totals={totals} paidCents={toCents(inv.amount_paid)} currency={cur} live={linesDirty} taxExempt={inv.tax_exempt} status={inv.status}
            fee={isVoid || inv.status === "paid" ? null : feeLine(settings.data, inv.card_fee_exempt, cur)}
          />
          <Card title="Details">
            <div className="space-y-3.5">
              <div className="grid grid-cols-2 gap-3">
                <Field label="Issue date">
                  <Input type="date" required disabled={!canEditMeta} value={form.issue_date} onChange={(e) => set({ issue_date: e.target.value })} />
                </Field>
                <Field label="Due date">
                  <Input type="date" required disabled={!canEditMeta} min={form.issue_date || undefined} value={form.due_date} onChange={(e) => set({ due_date: e.target.value })} />
                </Field>
              </div>
              <dl className="space-y-1.5 border-t border-ink-100 pt-3 text-[13px]">
                {([
                  ["Client", <Link key="c" to={`/c/${inv.client_id}`} className="text-brand-700 hover:underline">{inv.client_name}</Link>],
                  ["Billing email", inv.billing_email ? <span className="block truncate" title={inv.billing_email}>{inv.billing_email}</span> : <span className="text-ink-400">Not set</span>],
                  inv.has_autopay ? ["Saved method", describeMethod(inv.autopay_method)] : null,
                  ["Created", <>{fmtDateTime(inv.created_at)}{inv.created_by_name ? ` by ${inv.created_by_name}` : ""}</>],
                  inv.sent_at ? ["Sent", fmtDateTime(inv.sent_at)] : null,
                  inv.viewed_at ? ["Viewed by client", fmtDateTime(inv.viewed_at)] : null,
                  inv.paid_at ? ["Paid", fmtDateTime(inv.paid_at)] : null,
                  inv.voided_at ? ["Voided", fmtDateTime(inv.voided_at)] : null,
                ] as ([string, ReactNode] | null)[]).filter((r): r is [string, ReactNode] => !!r).map(([k, v]) => (
                  <div key={k} className="flex gap-3">
                    <dt className="w-28 shrink-0 text-ink-500">{k}</dt>
                    <dd className="min-w-0 flex-1 break-words text-ink-900">{v}</dd>
                  </div>
                ))}
              </dl>
            </div>
          </Card>
        </div>
      </div>
      <SendDialog invoice={inv} settings={settings.data} open={dialog === "send"} onClose={() => setDialog(null)} dirty={dirty} prepare={save} onSent={refresh} />
      <RecordPaymentDialog
        invoice={inv} open={dialog === "pay"} onClose={() => setDialog(null)}
        onSaved={(next) => {
          qc.setQueryData(key, next);
          if (!dirty) load(next);
          invalidate("list", "billing-summary");
          toast(next.status === "paid" ? `${next.display_number} is paid in full` : "Payment recorded");
        }}
      />
      <ChargeDialog invoice={inv} settings={settings.data} open={dialog === "charge"} onClose={() => setDialog(null)} onDone={refresh} />
    </>
  );
}

export default function InvoicePage() {
  const { id } = useParams();
  return id ? <ExistingInvoice key={id} id={id} /> : <NewInvoice />;
}
