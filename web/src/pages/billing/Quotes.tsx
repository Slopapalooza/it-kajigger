// Quotes: estimates clients accept or decline online, that become invoices and can start a project.
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, CheckCircle2, Copy, ExternalLink, FileText, FolderKanban, Plus, Receipt, RotateCcw, Save, Send, Trash2, XCircle } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { ScopeNote } from "@/layout/AppShell";
import { Badge, Button, Card, Checkbox, EmptyState, ErrorNote, Field, Input, Loading, Modal, PageHeader, Tabs, Textarea, Tooltip, useFeedback, type Tone } from "@/components/ui";
import { api, ApiError, errorMessage, noPage } from "@/lib/api";
import { dateInput } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { CopyButton, useUnsavedGuard } from "@/pages/automation/shared";
import { clientColumn, fmtDay } from "@/pages/psa/common";
import { ClientSelect, ContactSelect } from "@/pages/psa/pickers";
import { useBillingSettings, useTaxRates, type InvoiceItem } from "./common";
import { computeTotals, ItemsEditor, ItemsTable, linesFromItems, linesPayload, linesSignature, TotalsRows, validateLines, type Line } from "./ItemsEditor";
import { fmtMoney } from "./money";

type QuoteRow = {
  id: number; display_number: string; client_id: number; client_name: string; contact_id: number | null; contact_name: string | null; title: string;
  status: "draft" | "sent" | "accepted" | "declined" | "invoiced"; issue_date: string; expires_on: string | null; currency: string; subtotal: number; tax_total: number; total: number;
  sent_at: string | null; viewed_at: string | null; accepted_at: string | null; accepted_by: string | null; declined_at: string | null; decline_reason: string | null;
  invoice_id: number | null; invoice_number: string | null; project_id: number | null; project_name: string | null; expired: boolean; updated_at: string;
};
type QuoteDetail = QuoteRow & { intro: string | null; terms: string | null; internal_note: string | null; public_url: string; tax_exempt: boolean; items: InvoiceItem[] };

export const quoteTone: Record<string, Tone> = { draft: "gray", sent: "blue", accepted: "green", declined: "red", invoiced: "purple" };
const quoteLabel: Record<string, string> = { draft: "Draft", sent: "Sent", accepted: "Accepted", declined: "Declined", invoiced: "Invoiced" };

const QUOTE_TABS: { id: string; label: string; status?: string; empty: string }[] = [
  { id: "all", label: "All", empty: "No quotes yet" },
  { id: "open", label: "Open", status: "open", empty: "No open quotes" },
  { id: "accepted", label: "Accepted", status: "accepted", empty: "No accepted quotes waiting for an invoice" },
  { id: "expired", label: "Expired", status: "expired", empty: "No expired quotes" },
  { id: "declined", label: "Declined", status: "declined", empty: "No declined quotes" },
  { id: "invoiced", label: "Invoiced", status: "invoiced", empty: "No invoiced quotes" },
];

export function Quotes() {
  const scope = useScope();
  const navigate = useNavigate();
  const canEdit = useCanEdit("billing.edit");
  const currency = useBillingSettings().data?.currency ?? "usd";
  const [params, setParams] = useSearchParams();
  const tab = QUOTE_TABS.find((t) => t.id === params.get("status")) ?? QUOTE_TABS[0]!;
  const [creating, setCreating] = useState(false);
  const list = useList<QuoteRow>("/billing/quotes", { ...scope.query, status: tab.status });
  const newButton = canEdit && <Button variant="primary" icon={Plus} onClick={() => setCreating(true)}>New quote</Button>;
  const columns: Column<QuoteRow>[] = [
    {
      key: "number", header: "Quote", sort: true, className: "w-24",
      cell: (q) => <Link to={scope.to(`/quotes/${q.id}`)} className="font-medium whitespace-nowrap text-ink-900 tabular-nums hover:text-brand-700">{q.display_number}</Link>,
    },
    {
      key: "title", header: "Title", sort: true, className: "w-full max-w-0 min-w-[180px]",
      cell: (q) => (
        <div className="min-w-0">
          <span className="block truncate text-ink-900">{q.title}</span>
          {q.expires_on && <span className={`block truncate text-[12px] xl:hidden ${q.expired ? "text-amber-700" : "text-ink-500"}`}>Valid until {fmtDay(q.expires_on)}</span>}
        </div>
      ),
    },
    ...clientColumn<QuoteRow>(scope).map((c) => ({ ...c, sort: "client", className: `${c.className} max-xl:max-w-40 max-xl:truncate` })),
    { key: "expires_on", header: "Valid until", sort: true, className: "max-xl:hidden", cell: (q) => <span className={q.expired ? "whitespace-nowrap text-amber-700" : "whitespace-nowrap text-ink-700"}>{q.expires_on ? fmtDay(q.expires_on) : "—"}</span> },
    { key: "total", header: "Total", sort: true, className: "text-right", cell: (q) => <span className="font-medium whitespace-nowrap text-ink-900 tabular-nums">{fmtMoney(q.total, q.currency || currency)}</span> },
    { key: "status", header: "Status", sort: true, cell: (q) => <Badge tone={q.expired ? "yellow" : quoteTone[q.status]} dot>{q.expired ? "Expired" : quoteLabel[q.status]}</Badge> },
  ];
  return (
    <>
      <PageHeader icon={FileText} title="Quotes" subtitle={<ScopeNote />} actions={newButton} />
      <Tabs value={tab.id} onChange={(v) => setParams(v === "all" ? {} : { status: v }, { replace: true })} tabs={QUOTE_TABS.map((t) => ({ id: t.id, label: t.label }))} />
      <DataTable
        columns={columns}
        list={list}
        rowHref={(q) => scope.to(`/quotes/${q.id}`)}
        searchPlaceholder="Search quotes…"
        empty={
          <EmptyState icon={FileText} title={list.q ? "No quotes match" : tab.empty} action={!list.q && tab.id === "all" ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : tab.id === "all" ? "The client accepts a quote online, and you turn it into an invoice." : undefined}
          </EmptyState>
        }
      />
      <NewQuoteDialog open={creating} onClose={() => setCreating(false)} clientId={scope.clientId ?? null} onCreated={(id) => navigate(scope.to(`/quotes/${id}`))} />
    </>
  );
}

function NewQuoteDialog({ open, onClose, clientId, onCreated }: { open: boolean; onClose: () => void; clientId: number | null; onCreated: (id: number) => void }) {
  const [client, setClient] = useState<number | null>(clientId);
  const [title, setTitle] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (open) { setClient(clientId); setTitle(""); setError(null); } }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const create = async () => {
    if (!client || !title.trim()) return setError(new Error("Choose a client and enter a title."));
    setBusy(true);
    try {
      const q = await api.post<QuoteDetail>("/billing/quotes", { client_id: client, title });
      onClose();
      onCreated(q.id);
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title="New quote" footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={() => void create()}>Create</Button></>}>
      <div className="space-y-3.5">
        <Field label="Client" required><ClientSelect value={client} onChange={setClient} /></Field>
        <Field label="Title" required><Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Firewall replacement" autoFocus /></Field>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

export function QuotePage() {
  const { id } = useParams();
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const canEdit = useCanEdit("billing.edit");
  const rates = useTaxRates();
  const settings = useBillingSettings();
  const { data: q, error, isLoading, refetch } = useQuery({ queryKey: ["quote", id], queryFn: () => api.get<QuoteDetail>(`/billing/quotes/${id}`) });
  const [form, setForm] = useState<{ title: string; contact_id: number | null; expires_on: string; intro: string; terms: string; internal_note: string; lines: Line[] } | null>(null);
  const [showErrors, setShowErrors] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [accepting, setAccepting] = useState(false);
  const [declining, setDeclining] = useState(false);
  const reset = (d: QuoteDetail) => setForm({ title: d.title, contact_id: d.contact_id, expires_on: d.expires_on ? dateInput(d.expires_on) : "", intro: d.intro ?? "", terms: d.terms ?? "", internal_note: d.internal_note ?? "", lines: linesFromItems(d.items) });
  useEffect(() => {
    if (q) reset(q);
  }, [q?.updated_at]); // eslint-disable-line react-hooks/exhaustive-deps
  const back = <Link to={scope.to("/quotes")} className="mb-2 inline-flex items-center gap-1 text-[13px] font-medium text-ink-500 hover:text-ink-800"><ArrowLeft className="size-3.5" /> Quotes</Link>;
  if (noPage(error, q)) {
    if (error instanceof ApiError && error.status === 404) {
      return (
        <>
          {back}
          <div className="rounded-xl border border-ink-200 bg-white shadow-card">
            <EmptyState icon={FileText} title="Quote not found" action={<Link to={scope.to("/quotes")}><Button>Back to quotes</Button></Link>}>It may have been deleted.</EmptyState>
          </div>
        </>
      );
    }
    return <>{back}<ErrorNote error={error} /></>;
  }
  if (isLoading || !q || !form) return <Loading />;
  const editable = canEdit && (q.status === "draft" || q.status === "sent");
  const currency = q.currency || settings.data?.currency || "usd";
  const totals = computeTotals(form.lines, rates.data?.items ?? [], q.tax_exempt);
  const dirty = form.title !== q.title || form.contact_id !== q.contact_id || form.expires_on !== (q.expires_on ? dateInput(q.expires_on) : "") || form.intro !== (q.intro ?? "")
    || form.terms !== (q.terms ?? "") || form.internal_note !== (q.internal_note ?? "") || linesSignature(form.lines) !== linesSignature(linesFromItems(q.items));
  const refresh = () => { void refetch(); invalidate("list"); };

  const save = async () => {
    const problem = validateLines(form.lines);
    if (problem) { setShowErrors(true); toast(problem, "error"); return false; }
    setBusy("save");
    try {
      await api.patch(`/billing/quotes/${q.id}`, { title: form.title, contact_id: form.contact_id ?? 0, ...(form.expires_on ? { expires_on: form.expires_on } : { clear_expires_on: true }),
        intro: form.intro, terms: form.terms, internal_note: form.internal_note, items: linesPayload(form.lines) });
      toast("Quote saved");
      invalidate("list");
      await refetch(); // before any navigation that follows, so the unsaved-changes guard sees the saved quote
      return true;
    } catch (e) {
      toast(errorMessage(e), "error");
      return false;
    } finally {
      setBusy(null);
    }
  };
  const act = async (action: string, body: Record<string, unknown> = {}, done?: string) => {
    if (action === "send" && form.lines.length === 0) return toast("Add at least one line before sending the quote.", "error");
    if (dirty && editable && !(await save())) return;
    setBusy(action);
    try {
      const res = await api.post<{ invoice_id?: number; quote_id?: number; emailed?: boolean; to?: string[]; email_error?: string }>(`/billing/quotes/${q.id}/${action}`, body);
      if (action === "send") toast(res.emailed ? `Sent to ${res.to?.join(", ")}` : res.email_error ? `Marked sent; not emailed: ${res.email_error}` : "Marked sent", res.email_error ? "error" : undefined);
      else if (done) toast(done);
      refresh();
      if (res.invoice_id) navigate(scope.to(`/invoices/${res.invoice_id}`));
      if (res.quote_id) navigate(scope.to(`/quotes/${res.quote_id}`));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const remove = async () => {
    if (!(await confirm({ title: `Delete ${q.display_number}?`, message: "The quote is removed permanently.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await api.del(`/billing/quotes/${q.id}`);
    } catch (e) {
      toast(errorMessage(e), "error");
      return;
    }
    invalidate("list");
    navigate(scope.to("/quotes"));
  };

  return (
    <>
      <QuoteGuard dirty={editable && dirty} />
      {back}
      <PageHeader icon={FileText} title={<span className="flex items-center gap-2">{q.display_number}<Badge tone={q.expired ? "yellow" : quoteTone[q.status]} dot>{q.expired ? "Expired" : quoteLabel[q.status]}</Badge></span>}
        subtitle={<Link to={`/c/${q.client_id}`} className="hover:text-brand-700">{q.client_name}</Link>}
        actions={canEdit && <div className="flex flex-wrap gap-2">
          {editable && dirty && <Button disabled={busy !== null} onClick={() => { reset(q); setShowErrors(false); }}>Discard</Button>}
          {editable && dirty && <Button variant="primary" icon={Save} loading={busy === "save"} onClick={() => void save()}>Save</Button>}
          {editable && <Button icon={Send} loading={busy === "send"} onClick={() => void act("send")}>{q.status === "sent" ? "Send again" : "Send"}</Button>}
          {editable && <Button icon={CheckCircle2} onClick={() => (form.lines.length ? setAccepting(true) : toast("Add at least one line before marking the quote accepted.", "error"))}>Mark accepted</Button>}
          {editable && <Button icon={XCircle} onClick={() => setDeclining(true)}>Mark declined</Button>}
          {q.status === "accepted" && <Button variant="primary" icon={Receipt} loading={busy === "invoice"} onClick={() => void act("invoice", {}, "Invoice created")}>Create invoice</Button>}
          {(q.status === "accepted" || q.status === "declined") && <Button icon={RotateCcw} onClick={() => void act("reopen", {}, "Quote reopened")}>Reopen</Button>}
          <Button icon={Copy} loading={busy === "duplicate"} onClick={() => void act("duplicate", {}, "Quote duplicated")}>Duplicate</Button>
          {(q.status === "draft" || q.status === "declined") && <Tooltip content="Delete quote"><Button variant="ghost" icon={Trash2} aria-label="Delete quote" className="px-0! w-9 text-ink-500 hover:text-red-700!" onClick={() => void remove()} /></Tooltip>}
        </div>} />
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0 space-y-4">
          <Card>
            <div className="grid gap-3.5 sm:grid-cols-2">
              <Field label="Title" className="sm:col-span-2"><Input value={form.title} disabled={!editable} onChange={(e) => setForm({ ...form, title: e.target.value })} /></Field>
              <Field label="Contact" help="The quote is emailed to this contact. With no contact, it goes where the client's invoices go: the billing email, or else the billing contacts."><ContactSelect clientId={q.client_id} value={form.contact_id} onChange={(v) => setForm({ ...form, contact_id: v })} disabled={!editable} /></Field>
              <Field label="Valid until"><Input type="date" value={form.expires_on} disabled={!editable} onChange={(e) => setForm({ ...form, expires_on: e.target.value })} /></Field>
              <Field label="Introduction" className="sm:col-span-2"><Textarea rows={2} value={form.intro} disabled={!editable} onChange={(e) => setForm({ ...form, intro: e.target.value })} placeholder={editable ? "Shown above the lines" : ""} /></Field>
            </div>
          </Card>
          <Card title="Lines" pad={false}>
            {editable
              ? <ItemsEditor lines={form.lines} onChange={(lines) => setForm({ ...form, lines })} rates={rates.data?.items ?? []} taxExempt={q.tax_exempt} currency={currency} showErrors={showErrors} />
              : <div className="relative overflow-x-auto"><ItemsTable items={q.items} currency={currency} /></div>}
            <div className="border-t border-ink-100 px-4 py-3"><TotalsRows totals={totals} currency={currency} taxExempt={q.tax_exempt} /></div>
          </Card>
          <Card title="Notes">
            <div className="grid gap-3.5 sm:grid-cols-2">
              <Field label="Terms" hint="Shown below the lines."><Textarea rows={3} value={form.terms} disabled={!editable} onChange={(e) => setForm({ ...form, terms: e.target.value })} /></Field>
              <Field label="Internal note" hint="Only your team sees this."><Textarea rows={3} value={form.internal_note} disabled={!editable} onChange={(e) => setForm({ ...form, internal_note: e.target.value })} /></Field>
            </div>
          </Card>
        </div>
        <div className="space-y-4">
          <Card title="Client link">
            {q.status === "draft" ? (
              <p className="text-[13px] text-ink-500">The client gets a link to view, accept, or decline the quote once it is sent.</p>
            ) : (
              <>
                <p className="mb-2 text-[13px] text-ink-600">The client views, accepts, or declines the quote here.</p>
                <div className="flex gap-2"><CopyButton text={q.public_url} label="Copy link" size="md" /><a href={q.public_url} target="_blank" rel="noreferrer"><Button icon={ExternalLink}>Open</Button></a></div>
              </>
            )}
          </Card>
          <Card title="History">
            <ul className="space-y-1.5 text-[13px] text-ink-600">
              <li>Created {fmtDay(q.issue_date)}</li>
              {q.sent_at && <li>Sent {fmtDay(q.sent_at)}</li>}
              {q.viewed_at && <li>Viewed by the client {fmtDay(q.viewed_at)}</li>}
              {q.accepted_at && <li className="text-emerald-700">Accepted {fmtDay(q.accepted_at)} by {q.accepted_by}</li>}
              {q.declined_at && <li className="text-red-700">Declined {fmtDay(q.declined_at)}{q.decline_reason ? `: ${q.decline_reason}` : ""}</li>}
              {q.invoice_id && <li>Invoiced: <Link to={scope.to(`/invoices/${q.invoice_id}`)} className="font-medium text-brand-700 hover:underline">{q.invoice_number}</Link></li>}
              {q.project_id && <li className="flex items-center gap-1.5"><FolderKanban className="size-3.5" />Project: <Link to={scope.to(`/projects/${q.project_id}`)} className="font-medium text-brand-700 hover:underline">{q.project_name}</Link></li>}
            </ul>
          </Card>
        </div>
      </div>
      <AnswerDialog open={accepting} accept onClose={() => setAccepting(false)} onAnswer={(body) => act("accept", body, "Marked accepted")} />
      <AnswerDialog open={declining} accept={false} onClose={() => setDeclining(false)} onAnswer={(body) => act("decline", body, "Marked declined")} />
    </>
  );
}

/** Warns before leaving with unsaved changes. A component, so the hook runs while the page still shows loading states. */
function QuoteGuard({ dirty }: { dirty: boolean }) {
  useUnsavedGuard(dirty);
  return null;
}

function AnswerDialog({ open, accept, onClose, onAnswer }: { open: boolean; accept: boolean; onClose: () => void; onAnswer: (body: Record<string, unknown>) => Promise<void> }) {
  const [name, setName] = useState("");
  const [reason, setReason] = useState("");
  const [project, setProject] = useState(true);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (open) { setName(""); setReason(""); setProject(true); } }, [open]);
  const go = async () => {
    setBusy(true);
    await onAnswer(accept ? { name, create_project: project } : { reason });
    setBusy(false);
    onClose();
  };
  return (
    <Modal open={open} onClose={onClose} title={accept ? "Record acceptance" : "Record a decline"}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={() => void go()}>{accept ? "Mark accepted" : "Mark declined"}</Button></>}>
      <div className="space-y-3.5">
        {accept ? (
          <>
            <Field label="Accepted by" hint="The person who accepted, for example on the phone. Empty records your name."><Input value={name} onChange={(e) => setName(e.target.value)} /></Field>
            <Checkbox checked={project} onChange={setProject} label="Start a project for this work" help="A project for the client is created with the quote's title, and its budget is the quote's subtotal." />
          </>
        ) : (
          <Field label="Reason"><Textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
        )}
      </div>
    </Modal>
  );
}
