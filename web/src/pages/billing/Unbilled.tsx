// Unbilled work: ticket time and materials that are not on an invoice yet, grouped by client.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CalendarClock, FilePlus2, Timer, Zap } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router";
import { StatusBadge, ticketStatusTone } from "@/components/bits";
import { Badge, Button, Checkbox, cx, EmptyState, ErrorNote, HelpTip, Loading, Modal, PageHeader, Switch, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage } from "@/lib/api";
import { fmtMinutes, plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { fmtDay } from "@/pages/psa/common";
import { autoBillLabel, materialLabel, materialTone, useBillingSettings, type Material } from "./common";
import { fmtCents, fmtMoney, fmtQty, toCents } from "./money";

type UnbilledTicket = {
  ticket_id: number | null; number: number | null; subject: string; client_id: number; client_name: string; status: string | null; resolved: boolean;
  entry_ids: number[]; work_types: { work_type_id: number | null; name: string | null; minutes: number; hours: string; rate: string; amount: string }[];
  minutes: number; hours: number; hourly_rate: number | null; rate: number; amount: number;
  bill_by_hand: boolean; // automatic billing leaves (some of) it out
};
type ClientRollup = {
  client_id: number; client_name: string; tickets: number; minutes: number; hours: number; rate: number; time_amount: number;
  materials: number; materials_ready: number; materials_amount: number; amount: number; auto_bill: string; auto_bill_next: string | null; auto_bill_last: string | null;
};
type Unbilled = { items: UnbilledTicket[]; materials: Material[]; clients: ClientRollup[]; total: number };
export type SweepResult = { invoice_id: number | null; tickets: number; materials: number; emailed?: boolean; to?: string[] | null; email_error?: string; charged?: boolean; autopay_error?: string };

const th = "px-3 py-2 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase";

/** Confirms and runs "bill everything" for one client. Resolves to the new invoice id, or null when nothing was billed. */
export function SweepDialog({ clientId, clientName, defaultResolvedOnly, open, onClose, onDone }: {
  clientId: number; clientName: string; defaultResolvedOnly: boolean; open: boolean; onClose: () => void; onDone: (result: SweepResult) => void;
}) {
  const [resolvedOnly, setResolvedOnly] = useState(defaultResolvedOnly);
  const [send, setSend] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [nothing, setNothing] = useState(false);
  const settings = useBillingSettings();
  const run = async () => {
    setBusy(true);
    setError(null);
    setNothing(false);
    try {
      const res = await api.post<SweepResult>(`/billing/clients/${clientId}/sweep`, { resolved_only: resolvedOnly, send });
      if (res.invoice_id) onDone(res);
      else setNothing(true);
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title={`Bill everything for ${clientName}`}
      footer={
        <>
          <Button onClick={onClose}>{nothing ? "Close" : "Cancel"}</Button>
          <Button variant="primary" icon={Zap} loading={busy} onClick={() => void run()}>{send ? "Create and send invoice" : "Create draft invoice"}</Button>
        </>
      }
    >
      <div className="space-y-3 text-sm text-ink-700">
        <p>Puts all of this client's unbilled ticket time, and the materials that are ready to bill, on one invoice.</p>
        <div className="space-y-2">
          <Checkbox checked={resolvedOnly} onChange={(v) => { setResolvedOnly(v); setNothing(false); }} label="Resolved tickets only" help="Only time and materials on tickets that are resolved or closed. Time logged without a ticket is always included." />
          <div>
            <Checkbox checked={send} onChange={setSend} label="Send now instead of leaving a draft to review" />
            {send && settings.data && !settings.data.mail_configured && <p className="mt-1 ml-6 text-[12.5px] text-amber-700">Outgoing email is not set up, so the invoice is marked as sent without an email.</p>}
          </div>
        </div>
        {nothing && (
          <div role="status" className="rounded-md border border-ink-200 bg-ink-50 px-3 py-2 text-[13px] text-ink-700">
            Nothing was billed: with these options {clientName} has no unbilled time and no materials that are ready. No invoice was created.
          </div>
        )}
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

/** Toast text for a sweep that created an invoice. */
export function sweepMessage(res: SweepResult): string {
  const parts = [res.tickets ? plural(res.tickets, "ticket") : null, res.materials ? plural(res.materials, "material") : null].filter(Boolean).join(" and ");
  let msg = `Invoice created from ${parts || "the unbilled work"}`;
  if (res.emailed) msg += `, emailed to ${(res.to ?? []).join(", ")}`;
  else if (res.emailed === false) msg += `. It was not emailed: ${res.email_error ?? "unknown error"}`;
  if (res.autopay_error) msg += `. The saved payment method was not charged: ${res.autopay_error}`;
  return msg;
}

function ClientSection({ rollup, tickets, materials, currency, canWrite, resolvedOnly, increment }: {
  rollup: ClientRollup; tickets: UnbilledTicket[]; materials: Material[]; currency: string; canWrite: boolean; resolvedOnly: boolean; increment: number;
}) {
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  // Only the user's changes are stored: tickets start checked, materials start checked when they are ready to bill.
  const [picked, setPicked] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [sweeping, setSweeping] = useState(false);
  const rowKey = (t: UnbilledTicket) => (t.ticket_id ? `t${t.ticket_id}` : `n${t.client_id}`);
  const ticketOn = (t: UnbilledTicket) => picked[rowKey(t)] ?? true;
  const materialOn = (m: Material) => picked[`m${m.id}`] ?? !!m.ready;
  const set = (key: string, v: boolean) => setPicked((p) => ({ ...p, [key]: v }));
  const chosenTickets = tickets.filter(ticketOn);
  const chosenMaterials = materials.filter(materialOn);
  const selectedCents = chosenTickets.reduce((n, t) => n + toCents(t.amount), 0) + chosenMaterials.reduce((n, m) => n + toCents(m.amount), 0);
  const count = chosenTickets.length + chosenMaterials.length;
  const refresh = () => invalidate("unbilled", "list", "billing-summary", "billing-profile", "materials");
  const clientHref = `/c/${rollup.client_id}`;

  const invoiceSelected = async () => {
    setBusy(true);
    try {
      const res = await api.post<{ invoice_id?: number; id: number }>("/billing/unbilled/invoice", {
        client_id: rollup.client_id, time_entry_ids: chosenTickets.flatMap((t) => t.entry_ids), material_ids: chosenMaterials.map((m) => m.id),
      });
      refresh();
      toast(`Draft invoice created for ${rollup.client_name}`);
      navigate(scope.to(`/invoices/${res.invoice_id ?? res.id}`));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  const stat = (label: string, value: string, strong?: boolean) => (
    <div className="text-right">
      <div className="text-[11px] font-semibold tracking-wide text-ink-500 uppercase">{label}</div>
      <div className={cx("tabular-nums", strong ? "text-[15px] font-semibold text-ink-900" : "text-[14px] text-ink-800")}>{value}</div>
    </div>
  );
  const allTickets = tickets.length > 0 && tickets.every(ticketOn);
  const allMaterials = materials.length > 0 && materials.every(materialOn);

  return (
    <section className="overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card">
      <header className="flex flex-wrap items-center gap-x-5 gap-y-3 border-b border-ink-100 px-4 py-3">
        <div className="min-w-0 basis-full lg:basis-0 lg:flex-1">
          <h2 className="truncate text-[15px] font-semibold text-ink-900"><Link to={clientHref} className="hover:text-brand-700 hover:underline">{rollup.client_name}</Link></h2>
          <p className="mt-0.5 flex flex-wrap items-center gap-x-2 text-[12.5px] text-ink-500">
            <span>{[rollup.tickets ? plural(rollup.tickets, "ticket") : null, rollup.materials ? plural(rollup.materials, "material") : null].filter(Boolean).join(", ")}</span>
            {rollup.auto_bill && rollup.auto_bill !== "off" && (
              <Link to={`${clientHref}/settings`} className="inline-flex items-center gap-1 rounded-full bg-sky-50 px-2 py-0.5 font-medium text-sky-700 hover:bg-sky-100">
                <CalendarClock className="size-3.5" />Billed automatically: {autoBillLabel[rollup.auto_bill] ?? rollup.auto_bill}{rollup.auto_bill_next ? `, next ${fmtDay(rollup.auto_bill_next)}` : ""}
              </Link>
            )}
          </p>
        </div>
        <div className="flex items-center gap-5">
          {stat("Time", Number(rollup.hours) ? `${fmtQty(rollup.hours)} h · ${fmtMoney(rollup.time_amount, currency)}` : "—")}
          {stat("Materials", fmtMoney(rollup.materials_amount, currency))}
          {stat("Total", fmtMoney(rollup.amount, currency), true)}
        </div>
        {canWrite && (
          <div className="flex flex-wrap items-center gap-2 max-sm:w-full">
            <Button icon={Zap} onClick={() => setSweeping(true)}>Bill everything</Button>
            <Button variant="primary" icon={FilePlus2} loading={busy} disabled={count === 0} onClick={() => void invoiceSelected()}>
              Invoice selected{count > 0 ? ` (${fmtCents(selectedCents, currency)})` : ""}
            </Button>
          </div>
        )}
      </header>
      {tickets.length > 0 && Number(rollup.rate) === 0 && (
        <div className="flex items-start gap-2 border-b border-amber-200 bg-amber-50 px-4 py-2.5 text-[13px] text-amber-900">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span>
            No hourly rate applies to {rollup.client_name}, so this time would be invoiced at {fmtCents(0, currency)}.{" "}
            <Link to={`${clientHref}/settings`} className="font-semibold underline">Set the client's rate in client settings</Link>, set a <Link to="/admin/billing/receivables" className="font-semibold underline">default hourly rate</Link>, or enter prices on the draft invoice.
          </span>
        </div>
      )}
      {tickets.length > 0 && (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 bg-ink-50/60">
                {canWrite && <th className="w-9 py-2 pl-4"><Checkbox checked={allTickets} ariaLabel="Bill all tickets" onChange={(v) => setPicked((p) => ({ ...p, ...Object.fromEntries(tickets.map((t) => [rowKey(t), v])) }))} /></th>}
                <th className={cx(th, !canWrite && "pl-4")}>Ticket</th>
                <th className={cx(th, "w-full")}>Subject</th>
                <th className={th}>Status</th>
                <th className={cx(th, "text-right")}>Time</th>
                <th className={cx(th, "text-right")}><span className="inline-flex items-center gap-1">Hours billed<HelpTip>{increment > 0 ? `Logged time rounded up to the next ${increment === 1 ? "whole minute" : `${increment} minutes`}, per ticket and work type. Set in Receivables settings.` : "Logged time in hours, rounded to two decimal places. A rounding increment can be set in Receivables settings."}</HelpTip></span></th>
                <th className={cx(th, "text-right")}><span className="inline-flex items-center gap-1">Rate<HelpTip>A work type's own rate, or else the client's hourly rate (or the default rate) times the work type's multiplier.</HelpTip></span></th>
                <th className={cx(th, "pr-4 text-right")}>Amount</th>
              </tr>
            </thead>
            <tbody>
              {tickets.map((t) => {
                const on = ticketOn(t) || !canWrite;
                const href = t.ticket_id ? scope.forClient(t.client_id, `/tickets/${t.ticket_id}`) : scope.forClient(t.client_id, "/time");
                const types = t.work_types.filter((w) => w.name).map((w) => `${w.name}: ${fmtQty(Number(w.hours))} h at ${fmtMoney(Number(w.rate), currency)}`).join(" · ");
                return (
                  <tr key={rowKey(t)} className={cx("border-b border-ink-100 last:border-0", !on && "text-ink-400")}>
                    {canWrite && <td className="py-2.5 pl-4"><Checkbox checked={ticketOn(t)} ariaLabel={t.number ? `Bill ticket #${t.number}, ${t.subject}` : `Bill ${t.subject}`} onChange={(v) => set(rowKey(t), v)} /></td>}
                    <td className={cx("px-3 py-2.5", !canWrite && "pl-4")}>{t.number ? <Link to={href} className="font-medium whitespace-nowrap text-ink-600 tabular-nums hover:text-brand-700 hover:underline">#{t.number}</Link> : <span className="text-ink-400">—</span>}</td>
                    <td className="max-w-0 px-3 py-2.5">
                      <Link to={href} className={cx("block truncate hover:text-brand-700", on ? "text-ink-900" : "text-ink-400")}>{t.subject}</Link>
                      {t.work_types.length > 1 || (t.work_types[0] && Number(t.work_types[0].rate) !== Number(t.rate)) ? <span className="block truncate text-[12px] text-ink-500">{types}</span> : null}
                      {t.bill_by_hand && <span className="block text-[12px] text-amber-700">An ended agreement covered this labor by mistake. Automatic billing leaves it out; bill it here if the client owes it.</span>}
                    </td>
                    <td className="px-3 py-2.5">{t.status ? <StatusBadge value={t.status} tones={ticketStatusTone} /> : null}</td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap tabular-nums">{fmtMinutes(t.minutes)}</td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap tabular-nums">{fmtQty(t.hours)}</td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap tabular-nums">{fmtMoney(t.rate, currency)}</td>
                    <td className="py-2.5 pr-4 pl-3 text-right font-medium whitespace-nowrap tabular-nums">{fmtMoney(t.amount, currency)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {materials.length > 0 && (
        <div className={cx("overflow-x-auto", tickets.length > 0 && "border-t border-ink-200")}>
          <table className="w-full border-collapse text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 bg-ink-50/60">
                {canWrite && <th className="w-9 py-2 pl-4"><Checkbox checked={allMaterials} ariaLabel="Bill all materials" onChange={(v) => setPicked((p) => ({ ...p, ...Object.fromEntries(materials.map((m) => [`m${m.id}`, v])) }))} /></th>}
                <th className={cx(th, "w-full", !canWrite && "pl-4")}>Material</th>
                <th className={th}>Ticket</th>
                <th className={th}>Status</th>
                <th className={cx(th, "text-right")}>Quantity</th>
                <th className={cx(th, "text-right")}><span className="inline-flex items-center gap-1">Price<HelpTip>The price set on the part, or else its cost plus the default markup.</HelpTip></span></th>
                <th className={cx(th, "pr-4 text-right")}>Amount</th>
              </tr>
            </thead>
            <tbody>
              {materials.map((m) => {
                const on = materialOn(m) || !canWrite;
                return (
                  <tr key={m.id} className={cx("border-b border-ink-100 last:border-0", (!on || !m.ready) && "text-ink-400")}>
                    {canWrite && <td className="py-2.5 pl-4"><Checkbox checked={materialOn(m)} ariaLabel={`Bill ${m.description}`} onChange={(v) => set(`m${m.id}`, v)} /></td>}
                    <td className={cx("max-w-0 px-3 py-2.5", !canWrite && "pl-4")}>
                      <span className={cx("block truncate", on && m.ready ? "text-ink-900" : "text-ink-500")}>{m.description}</span>
                      {!m.ready && <span className="block text-[12px] text-ink-400">Not ready to bill yet ({(materialLabel[m.status] ?? m.status).toLowerCase()}); check it to bill it anyway.</span>}
                    </td>
                    <td className="px-3 py-2.5">
                      <Link to={scope.forClient(m.client_id, `/tickets/${m.ticket_id}`)} className="font-medium whitespace-nowrap text-ink-600 tabular-nums hover:text-brand-700 hover:underline">#{m.ticket_number}</Link>
                    </td>
                    <td className="px-3 py-2.5"><Badge tone={materialTone[m.status] ?? "gray"} dot>{materialLabel[m.status] ?? m.status}</Badge></td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap tabular-nums">{fmtQty(m.quantity)}</td>
                    <td className="px-3 py-2.5 text-right whitespace-nowrap tabular-nums">{fmtMoney(m.unit_price, currency)}</td>
                    <td className="py-2.5 pr-4 pl-3 text-right font-medium whitespace-nowrap tabular-nums">{fmtMoney(m.amount, currency)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {sweeping && (
        <SweepDialog
          open clientId={rollup.client_id} clientName={rollup.client_name} defaultResolvedOnly={resolvedOnly} onClose={() => setSweeping(false)}
          onDone={(res) => {
            refresh();
            toast(sweepMessage(res), res.emailed === false || res.autopay_error ? "info" : "success");
            navigate(scope.to(`/invoices/${res.invoice_id}`));
          }}
        />
      )}
    </section>
  );
}

export default function Unbilled() {
  const scope = useScope();
  const canWrite = useCanEdit("billing.edit");
  const settings = useBillingSettings();
  const [resolvedOnly, setResolvedOnly] = useState(false);
  const { data, error, isLoading } = useQuery({
    queryKey: ["unbilled", scope.clientId ?? 0, resolvedOnly],
    queryFn: () => api.get<Unbilled>("/billing/unbilled", { ...scope.query, resolved_only: resolvedOnly ? 1 : undefined }),
    refetchInterval: 60_000,
  });
  const currency = settings.data?.currency ?? "usd";
  const clients = data?.clients ?? [];
  const totalCents = clients.reduce((n, c) => n + toCents(c.amount), 0);
  const totalMinutes = clients.reduce((n, c) => n + (Number(c.minutes) || 0), 0);
  const increment = settings.data?.time_increment_minutes ?? 0;

  return (
    <>
      <PageHeader
        icon={Timer}
        title="Unbilled work"
        subtitle={<><ScopeNote />{clients.length > 0 && <span>{fmtCents(totalCents, currency)} unbilled{totalMinutes > 0 ? ` · ${fmtMinutes(totalMinutes)} of time` : ""}</span>}</>}
        actions={<Switch checked={resolvedOnly} onChange={setResolvedOnly} label="Resolved tickets only" help="Shows only time and materials on tickets that are resolved or closed. Time logged without a ticket always shows." />}
      />
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : clients.length === 0 ? (
        <div className="rounded-xl border border-ink-200 bg-white shadow-card">
          <EmptyState icon={Timer} title={resolvedOnly ? "No unbilled work on resolved tickets" : "No unbilled work"}>
            {resolvedOnly
              ? "Turn off \"Resolved tickets only\" to see time and materials on tickets that are still open."
              : "Time logged on billable tickets and billable materials appear here until they are on an invoice."}
          </EmptyState>
        </div>
      ) : (
        <div className="space-y-4">
          {clients.map((c) => (
            <ClientSection
              key={c.client_id} rollup={c} currency={currency} canWrite={canWrite} resolvedOnly={resolvedOnly} increment={increment}
              tickets={(data?.items ?? []).filter((t) => t.client_id === c.client_id)} materials={(data?.materials ?? []).filter((m) => m.client_id === c.client_id)}
            />
          ))}
        </div>
      )}
    </>
  );
}
