// Dialogs for money moving on an invoice: send, record a payment, charge the saved method, refund.
import { CheckCircle2, CreditCard, Mail, MailX, Send } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { Button, Checkbox, ErrorNote, Field, Input, Modal, Select, Textarea } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useIsAdmin } from "@/lib/scope";
import { CopyField } from "@/pages/automation/shared";
import { currencySymbol, DecimalInput, describeMethod, methodLabel, Note, todayInput, type BillingSettings, type InvoiceDetail, type Payment } from "./common";
import { cardFeeCents, centsText, fmtCents, fmtPercent, fromNumber, parseScaled, toCents } from "./money";

// ---------------------------------------------------------------- send

type SendResult = { emailed?: boolean; to?: string[] | null; email_error?: string };

/**
 * Marks the invoice sent and emails the client. `prepare` runs first (saving unsaved edits) and returns false to stop.
 * The result (who it went to, or why it did not go) stays on screen until the dialog is closed.
 */
export function SendDialog({ invoice, settings, open, onClose, dirty, prepare, onSent }: {
  invoice: InvoiceDetail; settings: BillingSettings | undefined; open: boolean; onClose: () => void; dirty: boolean;
  prepare: () => Promise<boolean>; onSent: () => void;
}) {
  const isAdmin = useIsAdmin();
  const [skip, setSkip] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<SendResult | null>(null);
  const [wasDraft, setWasDraft] = useState(false);
  useEffect(() => {
    if (open) {
      setSkip(false);
      setError(null);
      setResult(null);
      setWasDraft(invoice.status === "draft");
    }
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const mailReady = !!settings?.mail_configured;
  const again = invoice.status !== "draft";
  const willEmail = mailReady && (again || !skip);
  const action = again ? "Send again" : willEmail ? "Send invoice" : "Mark as sent";
  const recipient = invoice.billing_email
    ? <span className="font-medium text-ink-900">{invoice.billing_email}</span>
    : <>the client's billing contacts (or the primary contact, since no billing email is set for {invoice.client_name})</>;

  const send = async () => {
    setBusy(true);
    setError(null);
    try {
      if (!(await prepare())) return;
      const res = await api.post<SendResult>(`/billing/invoices/${invoice.id}/send`, { email: willEmail });
      setResult(res);
      onSent();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  const title = result ? (wasDraft ? "Invoice sent" : "Invoice sent again") : again ? `Send ${invoice.display_number} again` : `Send ${invoice.display_number}`;
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      footer={result ? <Button variant="primary" onClick={onClose}>Done</Button> : (
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={Send} loading={busy} onClick={() => void send()}>
            {dirty ? `Save and ${action[0]!.toLowerCase()}${action.slice(1)}` : action}
          </Button>
        </>
      )}
    >
      {result ? (
        <div className="space-y-3.5">
          {result.emailed ? (
            <Note tone="green">
              <span className="flex items-start gap-2"><Mail className="mt-0.5 size-4 shrink-0" /><span>The invoice link was emailed to <strong className="font-semibold">{(result.to ?? []).join(", ")}</strong>.</span></span>
            </Note>
          ) : result.emailed === false ? (
            <Note tone="yellow">
              <span className="flex items-start gap-2">
                <MailX className="mt-0.5 size-4 shrink-0" />
                <span>The invoice is marked as sent, but the email did not go out: {result.email_error || "unknown error"}. Share the link below with the client yourself.</span>
              </span>
            </Note>
          ) : (
            <Note>
              <span className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 size-4 shrink-0 text-emerald-600" /><span>The invoice is marked as sent. No email was sent; share the link below with the client.</span></span>
            </Note>
          )}
          <CopyField label="Payment link" value={invoice.public_url} hint="Anyone with this link can view the invoice and pay it online when online payments are set up." />
        </div>
      ) : (
        <div className="space-y-3.5 text-sm text-ink-700">
          {again ? (
            <p>This sends the client the link to view and pay <strong className="font-semibold text-ink-900">{invoice.display_number}</strong> again. The invoice's status does not change.</p>
          ) : (
            <p>
              Sending marks <strong className="font-semibold text-ink-900">{invoice.display_number}</strong> as sent, so it counts as outstanding and the client can open it with its payment link.
              Its lines can still be changed until a payment arrives.
            </p>
          )}
          {mailReady ? (
            <>
              <p>{willEmail ? <>The link is emailed to {recipient}.</> : "No email will be sent."}</p>
              {!again && <Checkbox checked={skip} onChange={setSkip} label="Do not email the client; I will share the link myself" />}
            </>
          ) : (
            <Note tone="yellow">
              Outgoing email is not set up, so no email will be sent. Copy the payment link afterward and share it with the client yourself.
              {isAdmin && <> You can set up email under <Link to="/admin/settings?tab=email" className="font-medium underline">Settings › Outgoing email</Link>.</>}
            </Note>
          )}
          {dirty && <p className="text-[13px] text-ink-500">Your unsaved changes are saved first.</p>}
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------- record a payment

const MANUAL_METHODS = ["check", "bank_transfer", "cash", "card", "ach", "other"] as const;

export function RecordPaymentDialog({ invoice, open, onClose, onSaved }: { invoice: InvoiceDetail; open: boolean; onClose: () => void; onSaved: (next: InvoiceDetail) => void }) {
  const balanceCents = toCents(invoice.balance);
  const [amount, setAmount] = useState("");
  const [method, setMethod] = useState<string>("check");
  const [reference, setReference] = useState("");
  const [date, setDate] = useState(todayInput());
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (open) {
      setAmount(centsText(balanceCents));
      setMethod("check");
      setReference("");
      setDate(todayInput());
      setNote("");
      setError(null);
    }
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const cents = parseScaled(amount, 2);
  const problem = cents === null ? "Enter the amount received, with at most two decimal places."
    : cents <= 0 ? "Enter an amount greater than zero."
    : cents > balanceCents ? `The amount is more than the balance due (${fmtCents(balanceCents, invoice.currency)}).`
    : !date ? "Choose the date the payment was received."
    : date > todayInput() ? "The payment date cannot be in the future."
    : null;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (problem) return setError(new Error(problem));
    setBusy(true);
    setError(null);
    try {
      const body: Record<string, unknown> = { amount: Number(centsText(cents!)), method, reference: reference.trim(), note: note.trim() };
      // Today's payments take the server's clock; earlier dates are recorded at midday local time.
      if (date !== todayInput()) body.paid_at = new Date(`${date}T12:00:00`).toISOString();
      const next = await api.post<InvoiceDetail>(`/billing/invoices/${invoice.id}/payments`, body);
      onSaved(next);
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const remaining = cents !== null && cents > 0 && cents <= balanceCents ? balanceCents - cents : null;
  const referenceLabel = method === "check" ? "Check number" : "Reference";

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={`Record a payment for ${invoice.display_number}`}
      description="For money received outside online payments: a check, cash, or a bank transfer."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="record-payment" loading={busy}>Record payment</Button>
        </>
      }
    >
      <form id="record-payment" onSubmit={submit} className="space-y-3.5">
        <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
          <Field label="Amount" required hint={remaining === null ? `Balance due ${fmtCents(balanceCents, invoice.currency)}` : remaining === 0 ? "Pays the invoice in full" : `Leaves ${fmtCents(remaining, invoice.currency)} due`}>
            <DecimalInput autoFocus value={amount} onChange={(v) => { setAmount(v); setError(null); }} prefix={currencySymbol(invoice.currency)} invalid={!!error && !!problem && (cents === null || cents <= 0 || cents > balanceCents)} />
          </Field>
          <Field label="Date received" required>
            <Input type="date" required max={todayInput()} value={date} onChange={(e) => { setDate(e.target.value); setError(null); }} />
          </Field>
          <Field label="Method" required>
            <Select value={method} onChange={(e) => setMethod(e.target.value)}>
              {MANUAL_METHODS.map((m) => <option key={m} value={m}>{methodLabel[m]}</option>)}
            </Select>
          </Field>
          <Field label={referenceLabel}>
            <Input value={reference} maxLength={120} placeholder={method === "check" ? "1042" : "Optional"} onChange={(e) => setReference(e.target.value)} />
          </Field>
          <Field label="Note" className="sm:col-span-2">
            <Textarea rows={2} value={note} maxLength={500} placeholder="Optional. Only your team sees this." onChange={(e) => setNote(e.target.value)} />
          </Field>
        </div>
        {(method === "card" || method === "ach") && (
          <Note>This only records a {method === "card" ? "card" : "bank"} payment you took elsewhere. It does not charge anything.</Note>
        )}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

// ---------------------------------------------------------------- charge the saved method

type ChargeResult = { payment: { status: string; total_cents: number; fee_cents: number; method: string } };

export function ChargeDialog({ invoice, settings, open, onClose, onDone }: {
  invoice: InvoiceDetail; settings: BillingSettings | undefined; open: boolean; onClose: () => void; onDone: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<ChargeResult["payment"] | null>(null);
  useEffect(() => {
    if (open) {
      setError(null);
      setResult(null);
    }
  }, [open]);

  const m = invoice.autopay_method;
  const isCard = !!m && (m.type === "card" || (!m.type && !m.bank_name));
  const balanceCents = toCents(invoice.balance);
  const feeApplies = !!settings?.card_fee_enabled && !invoice.card_fee_exempt && isCard && (!settings.card_fee_credit_only || m?.funding === "credit");
  const feeCents = feeApplies && settings ? cardFeeCents(balanceCents, fromNumber(settings.card_fee_percent, 2), toCents(settings.card_fee_fixed)) : 0;

  const charge = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<ChargeResult>(`/billing/invoices/${invoice.id}/charge`);
      setResult(res.payment);
      onDone();
    } catch (e) {
      setError(new Error(errorMessage(e)));
      // A declined charge is recorded as a failed payment, so refresh the invoice either way.
      onDone();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title={result ? "Charge submitted" : "Charge the saved payment method"}
      footer={result ? <Button variant="primary" onClick={onClose}>Done</Button> : (
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={CreditCard} loading={busy} onClick={() => void charge()}>Charge {fmtCents(balanceCents + feeCents, invoice.currency)}</Button>
        </>
      )}
    >
      {result ? (
        <Note tone={result.status === "succeeded" ? "green" : "blue"}>
          {result.status === "succeeded"
            ? <>Charged {fmtCents(result.total_cents, invoice.currency)}{result.fee_cents > 0 ? <>, including a {fmtCents(result.fee_cents, invoice.currency)} card fee</> : null}. The invoice is updated.</>
            : result.status === "processing"
              ? <>The payment of {fmtCents(result.total_cents, invoice.currency)} is processing. Bank payments take a few business days; the invoice updates when the bank confirms.</>
              : <>The payment was submitted with status "{result.status}". Check the Payments card for the outcome.</>}
        </Note>
      ) : (
        <div className="space-y-3 text-sm text-ink-700">
          <p>
            This charges <strong className="font-semibold text-ink-900">{describeMethod(m)}</strong> on file for {invoice.client_name} for the balance
            of {invoice.display_number} now.
          </p>
          <dl className="rounded-md border border-ink-200 bg-ink-50 px-3 py-2 text-[13px]">
            <div className="flex justify-between py-0.5"><dt className="text-ink-600">Balance due</dt><dd className="tabular-nums text-ink-900">{fmtCents(balanceCents, invoice.currency)}</dd></div>
            {feeCents > 0 && settings && (
              <div className="flex justify-between py-0.5">
                <dt className="text-ink-600">Card processing fee ({fmtPercent(settings.card_fee_percent)} + {fmtCents(toCents(settings.card_fee_fixed), invoice.currency)})</dt>
                <dd className="tabular-nums text-ink-900">{fmtCents(feeCents, invoice.currency)}</dd>
              </div>
            )}
            <div className="mt-1 flex justify-between border-t border-ink-200 pt-1.5 font-semibold"><dt className="text-ink-900">Charged now</dt><dd className="tabular-nums text-ink-900">{fmtCents(balanceCents + feeCents, invoice.currency)}</dd></div>
          </dl>
          {feeCents > 0 && <p className="text-[12.5px] text-ink-500">The fee shown is an estimate from the saved card details; the payment processor has the final say on the card type.</p>}
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}

// ---------------------------------------------------------------- refund

export function RefundDialog({ payment, currency, open, onClose, onDone }: { payment: Payment | null; currency: string; open: boolean; onClose: () => void; onDone: () => void }) {
  const [amount, setAmount] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const remainingCents = payment ? toCents(payment.amount) - toCents(payment.refunded_amount) : 0;
  useEffect(() => {
    if (open) {
      setAmount(centsText(remainingCents));
      setError(null);
    }
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!payment) return null;

  const cents = parseScaled(amount, 2);
  const problem = cents === null ? "Enter the amount to refund, with at most two decimal places."
    : cents <= 0 ? "Enter an amount greater than zero."
    : cents > remainingCents ? `At most ${fmtCents(remainingCents, currency)} of this payment can still be refunded.`
    : null;
  const feeCents = toCents(payment.fee_amount);
  const amountCents = toCents(payment.amount);
  // Same share of the card fee as of the invoice amount, rounded as the server does.
  const feeBack = payment.online && feeCents > 0 && cents && cents > 0 && amountCents > 0 ? Math.floor((feeCents * cents + Math.floor(amountCents / 2)) / amountCents) : 0;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (problem) return setError(new Error(problem));
    setBusy(true);
    setError(null);
    try {
      await api.post(`/billing/payments/${payment.id}/refund`, { amount: Number(centsText(cents!)) });
      onDone();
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
      size="sm"
      title="Refund payment"
      description={`${methodLabel[payment.method] ?? payment.method} payment of ${fmtCents(amountCents, currency)}${payment.invoice_number ? ` on ${payment.invoice_number}` : ""}`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="danger" type="submit" form="refund-payment" loading={busy}>Refund{cents && cents > 0 && !problem ? ` ${fmtCents(cents + feeBack, currency)}` : ""}</Button>
        </>
      }
    >
      <form id="refund-payment" onSubmit={submit} className="space-y-3.5">
        <Field label="Amount to refund" required hint={`Up to ${fmtCents(remainingCents, currency)}${toCents(payment.refunded_amount) > 0 ? ` (${fmtCents(toCents(payment.refunded_amount), currency)} already refunded)` : ""}`}>
          <DecimalInput autoFocus value={amount} onChange={(v) => { setAmount(v); setError(null); }} prefix={currencySymbol(currency)} invalid={!!error && !!problem} />
        </Field>
        {payment.online ? (
          <Note>
            The refund goes back to the client's {payment.method === "ach" ? "bank account" : "card"} through Stripe.
            {feeCents > 0
              ? <> The matching share of the {fmtCents(feeCents, currency)} card fee is returned with it{feeBack > 0 ? <> ({fmtCents(feeBack, currency)} for this amount)</> : null}.</>
              : null}{" "}
            Refunds usually reach the client in 5 to 10 business days.
          </Note>
        ) : (
          <Note>This payment was recorded by hand, so nothing is sent automatically. Return the money to the client yourself; this records the refund and reopens that part of the invoice balance.</Note>
        )}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}
