// Public "view and pay" invoice page. No sign-in: the key in the URL is the credential, as with any emailed
// invoice link. Card and bank details go straight to Stripe (Payment Element); this page never sees them.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Clock, Landmark, Lock, Printer } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useParams } from "react-router";
import { BrandLogo } from "@/components/BrandLogo";
import { Button, cx, Checkbox, Loading } from "@/components/ui";
import { api, ApiError, errorMessage } from "@/lib/api";
import { loadStripe } from "@/lib/stripe";

type Line = { description: string; quantity: number; unit_price: number; amount: number; tax_percent: number; tax_amount: number; unit: string | null };
type Payment = { amount: number; fee_amount: number; refunded_amount: number; method: string; status: string; paid_at: string; method_detail: Record<string, string> | null };
type PayConfig =
  | { enabled: false }
  | { enabled: true; publishable_key: string; methods: string[]; test_mode: boolean; fee: { enabled: boolean; percent: number; fixed: number; credit_only: boolean } };
type PublicInvoice = {
  invoice: {
    number: string; status: string; issue_date: string; due_date: string; currency: string; notes: string | null; subtotal: number; tax_total: number;
    total: number; amount_paid: number; balance: number; balance_cents: number; overdue: boolean; client_name: string;
    client_address: string | null; client_city: string | null; client_state: string | null; client_postal_code: string | null;
  };
  items: Line[];
  payments: Payment[];
  company: { name?: string; phone?: string; email?: string; website?: string; address?: string; logo_url?: string };
  footer: string;
  terms: string;
  pay: PayConfig;
};
type Quote = { method: "card" | "ach"; detail: Record<string, string>; base_cents: number; fee_cents: number; total_cents: number; fee_note: string };

const day = (v: string) => new Date(v).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });

function useMoney(currency: string) {
  const fmt = new Intl.NumberFormat(undefined, { style: "currency", currency: (currency || "usd").toUpperCase() });
  return { money: (n: number) => fmt.format(n), cents: (c: number) => fmt.format(c / 100) };
}

function methodLabel(method: string, d: Record<string, string> | null | undefined) {
  if (method === "card") {
    const brand = d?.brand ? d.brand.charAt(0).toUpperCase() + d.brand.slice(1) : "Card";
    return `${brand}${d?.funding ? ` ${d.funding}` : ""} card${d?.last4 ? ` ending ${d.last4}` : ""}`;
  }
  if (method === "ach") return `${d?.bank_name || "Bank account"}${d?.last4 ? ` ending ${d.last4}` : ""}`;
  return { check: "Check", cash: "Cash", bank_transfer: "Bank transfer", other: "Payment" }[method] ?? "Payment";
}

type Step = "form" | "review" | "done";

function PayPanel({ data, invoiceKey, onChanged }: { data: PublicInvoice; invoiceKey: string; onChanged: () => void }) {
  const pay = data.pay as Extract<PayConfig, { enabled: true }>;
  const inv = data.invoice;
  const { cents } = useMoney(inv.currency);
  const mountRef = useRef<HTMLDivElement>(null);
  const stripeRef = useRef<any>(null);
  const elementsRef = useRef<any>(null);
  const [ready, setReady] = useState(false);
  const [step, setStep] = useState<Step>("form");
  const [quote, setQuote] = useState<Quote | null>(null);
  const [save, setSave] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<"succeeded" | "processing" | null>(null);
  const returnUrl = window.location.origin + window.location.pathname;

  useEffect(() => {
    let cancelled = false;
    loadStripe(pay.publishable_key)
      .then((stripe) => {
        if (cancelled || !mountRef.current) return;
        stripeRef.current = stripe;
        const elements = stripe.elements({
          mode: "payment", amount: inv.balance_cents, currency: inv.currency, paymentMethodCreation: "manual",
          allowedPaymentMethodTypes: pay.methods,
          appearance: { theme: "stripe", variables: { colorPrimary: "#6b4eff", borderRadius: "6px", fontFamily: "Inter, system-ui, sans-serif" } },
        });
        elementsRef.current = elements;
        const el = elements.create("payment", { layout: "tabs" });
        el.on("ready", () => !cancelled && setReady(true));
        el.mount(mountRef.current);
      })
      .catch((e) => !cancelled && setError(errorMessage(e)));
    return () => { cancelled = true; };
  }, [pay.publishable_key, inv.balance_cents, inv.currency]); // eslint-disable-line react-hooks/exhaustive-deps

  /** Validates the form and turns it into a single-use Stripe confirmation token. */
  const createToken = async (amount: number): Promise<string> => {
    const elements = elementsRef.current;
    elements.update({ amount, setupFutureUsage: save ? "off_session" : null });
    const submitted = await elements.submit();
    if (submitted.error) throw new Error(submitted.error.message);
    const res = await stripeRef.current.createConfirmationToken({ elements, params: { return_url: returnUrl } });
    if (res.error) throw new Error(res.error.message);
    return res.confirmationToken.id;
  };

  const review = async () => {
    setBusy(true);
    setError(null);
    try {
      const token = await createToken(inv.balance_cents);
      setQuote(await api.post<Quote>(`/public/invoices/${invoiceKey}/quote`, { confirmation_token: token }));
      setStep("review");
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const confirm = async () => {
    if (!quote) return;
    setBusy(true);
    setError(null);
    try {
      // The token carries the amount, so make a fresh one for the total the payer just agreed to.
      const token = await createToken(quote.total_cents);
      const res = await api.post<{ status: string; client_secret?: string; message?: string }>(`/public/invoices/${invoiceKey}/pay`, {
        confirmation_token: token, expected_total_cents: quote.total_cents, save,
      });
      let status = res.status;
      if (status === "requires_action" && res.client_secret) {
        const next = await stripeRef.current.handleNextAction({ clientSecret: res.client_secret });
        await api.post(`/public/invoices/${invoiceKey}/sync`).catch(() => undefined);
        if (next.error) throw new Error(next.error.message);
        status = next.paymentIntent?.status ?? "processing";
      }
      if (status === "succeeded" || status === "processing") {
        setOutcome(status);
        setStep("done");
        onChanged();
      } else {
        throw new Error(res.message || "The payment did not go through. Try again or use a different payment method.");
      }
    } catch (e) {
      if (e instanceof ApiError && e.code === "amount_changed") {
        setError("The amount changed while you were reviewing it. Check the new total and confirm again.");
        setStep("form");
        setQuote(null);
      } else {
        setError(errorMessage(e));
      }
      onChanged();
    } finally {
      setBusy(false);
    }
  };

  if (step === "done") {
    return (
      <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-5 text-center print:hidden">
        {outcome === "succeeded" ? <CheckCircle2 className="mx-auto size-9 text-emerald-600" /> : <Clock className="mx-auto size-9 text-emerald-600" />}
        <p className="mt-2 text-base font-semibold text-emerald-900">{outcome === "succeeded" ? "Payment received. Thank you." : "Your payment is on its way."}</p>
        <p className="mt-1 text-[13px] text-emerald-800">
          {outcome === "succeeded" ? "This invoice has been updated." : "Bank payments take a few business days to complete. The invoice will show as paid once the bank confirms it."}
        </p>
      </div>
    );
  }

  const fee = pay.fee;
  return (
    <div className="rounded-xl border border-ink-200 bg-white p-5 shadow-card print:hidden">
      <div className="flex items-center justify-between">
        <h2 className="text-base font-semibold text-ink-900">Pay online</h2>
        <span className="inline-flex items-center gap-1 text-[12px] text-ink-500"><Lock className="size-3.5" />Secured by Stripe</span>
      </div>
      {pay.test_mode && <p className="mt-2 rounded-md bg-amber-50 px-2.5 py-1.5 text-[12.5px] text-amber-900">Test mode: no real money moves. Use Stripe's test cards.</p>}
      {fee.enabled && (
        <p className="mt-3 rounded-md border border-ink-200 bg-ink-50 px-3 py-2 text-[13px] text-ink-700">
          Paying by {fee.credit_only ? "credit card" : "card"} adds a processing fee of {fee.percent}%{fee.fixed > 0 ? ` plus ${cents(Math.round(fee.fixed * 100))}` : ""}.
          {fee.credit_only && " Debit cards are not charged the fee."}
          {pay.methods.includes("us_bank_account") && <> <strong className="font-semibold">Bank payments have no fee.</strong></>}
          {" "}You will see the exact total before you pay.
        </p>
      )}

      <div className={cx("mt-4", step === "review" && "hidden")}>
        <div ref={mountRef} />
        {!ready && !error && <Loading label="Loading the secure payment form" />}
        {ready && (
          <>
            <div className="mt-3"><Checkbox checked={save} onChange={setSave} label="Save this payment method for future invoices from this company" /></div>
            <Button variant="primary" className="mt-4 w-full" loading={busy} onClick={review}>Review payment</Button>
          </>
        )}
      </div>

      {step === "review" && quote && (
        <div className="mt-4">
          <dl className="space-y-1.5 text-sm">
            <div className="flex justify-between"><dt className="text-ink-600">Paying with</dt><dd className="flex items-center gap-1.5 font-medium text-ink-900">{quote.method === "ach" && <Landmark className="size-4 text-ink-400" />}{methodLabel(quote.method, quote.detail)}</dd></div>
            <div className="flex justify-between"><dt className="text-ink-600">Invoice balance</dt><dd className="tabular-nums">{cents(quote.base_cents)}</dd></div>
            {quote.fee_cents > 0 && <div className="flex justify-between"><dt className="text-ink-600">Card processing fee</dt><dd className="tabular-nums">{cents(quote.fee_cents)}</dd></div>}
            <div className="flex justify-between border-t border-ink-200 pt-2 text-base font-semibold text-ink-900"><dt>Total to pay</dt><dd className="tabular-nums">{cents(quote.total_cents)}</dd></div>
          </dl>
          {quote.fee_note && <p className="mt-2 text-[12.5px] text-ink-500">{quote.fee_note}</p>}
          {quote.method === "ach" && (
            <p className="mt-2 text-[12.5px] text-ink-500">
              By paying, you authorize {data.company.name || "this company"} to debit the bank account above for the total shown{save ? ", and for future invoices you ask to pay with this saved account" : ""}. Bank payments take a few business days.
            </p>
          )}
          <Button variant="primary" className="mt-4 w-full" loading={busy} onClick={confirm}>Pay {cents(quote.total_cents)}</Button>
          <Button variant="ghost" className="mt-1.5 w-full" disabled={busy} onClick={() => { setStep("form"); setQuote(null); setError(null); }}>Change payment method</Button>
        </div>
      )}

      {error && (
        <p className="mt-3 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-[13px] text-red-800" role="alert">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />{error}
        </p>
      )}
    </div>
  );
}

export default function PayPage() {
  const { key = "" } = useParams();
  const qc = useQueryClient();
  const { data, error, isLoading } = useQuery({
    queryKey: ["public-invoice", key],
    queryFn: () => api.get<PublicInvoice>(`/public/invoices/${key}`),
    retry: false,
    refetchInterval: (q) => (q.state.data?.payments.some((p) => p.status === "pending") ? 20_000 : false),
  });
  const refresh = () => void qc.invalidateQueries({ queryKey: ["public-invoice", key] });

  // Coming back from bank or 3-D Secure verification: ask the server to pick up the result.
  useEffect(() => {
    if (new URLSearchParams(window.location.search).has("payment_intent")) {
      void api.post(`/public/invoices/${key}/sync`).catch(() => undefined).then(() => {
        window.history.replaceState(null, "", window.location.pathname);
        refresh();
      });
    }
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (data) document.title = `Invoice ${data.invoice.number}${data.company.name ? ` from ${data.company.name}` : ""}`;
  }, [data]);

  if (isLoading) return <div className="pt-24"><Loading label="Loading the invoice" /></div>;
  if (error || !data) {
    return (
      <div className="mx-auto mt-24 max-w-md px-6 text-center">
        <p className="text-lg font-semibold text-ink-900">This invoice link is not available</p>
        <p className="mt-1 text-sm text-ink-600">The link may be incomplete, or the invoice may have been withdrawn. Ask the sender for a new link.</p>
      </div>
    );
  }
  return <InvoiceView data={data} invoiceKey={key} onChanged={refresh} />;
}

function InvoiceView({ data, invoiceKey, onChanged }: { data: PublicInvoice; invoiceKey: string; onChanged: () => void }) {
  const { invoice: inv, company } = data;
  const { money } = useMoney(inv.currency);
  const pending = data.payments.filter((p) => p.status === "pending");
  const paid = inv.status === "paid" || inv.balance <= 0;
  const canPay = data.pay.enabled && !paid && inv.status !== "void" && pending.length === 0 && inv.balance_cents > 0;
  const cityLine = [inv.client_city, inv.client_state, inv.client_postal_code].filter(Boolean).join(", ");
  const status = inv.status === "void" ? ["Void", "bg-ink-200 text-ink-700"] : paid ? ["Paid", "bg-emerald-100 text-emerald-800"]
    : inv.overdue ? ["Overdue", "bg-red-100 text-red-800"] : inv.status === "partial" ? ["Partially paid", "bg-amber-100 text-amber-900"] : ["Due", "bg-sky-100 text-sky-800"];

  return (
    <div className="min-h-screen bg-ink-50 px-4 py-8 print:bg-white print:p-0">
      <div className="mx-auto grid max-w-6xl gap-6 lg:grid-cols-[1fr_380px] print:block">
        <article className="rounded-xl border border-ink-200 bg-white p-6 shadow-card sm:p-9 print:border-0 print:p-0 print:shadow-none">
          <header className="flex flex-wrap items-start justify-between gap-4">
            <div>
              {company.logo_url && <div className="mb-3"><BrandLogo src={company.logo_url} alt={company.name ?? ""} className="max-h-14 max-w-[220px]" /></div>}
              <p className="text-xl font-semibold text-ink-900">{company.name || "Invoice"}</p>
              <div className="mt-1 text-[13px] leading-relaxed whitespace-pre-line text-ink-600">
                {[company.address, company.phone, company.email, company.website].filter(Boolean).join("\n")}
              </div>
            </div>
            {/* Right-aligned beside the company on wide screens; under it, left-aligned, on phones. */}
            <div className="sm:text-right">
              <p className="text-2xl font-semibold tracking-tight text-ink-900">Invoice {inv.number}</p>
              <span className={cx("mt-1.5 inline-block rounded-full px-2.5 py-0.5 text-xs font-semibold", status[1])}>{status[0]}</span>
            </div>
          </header>

          <div className="mt-7 grid gap-4 sm:grid-cols-3">
            <div>
              <p className="text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Billed to</p>
              <p className="mt-1 font-medium text-ink-900">{inv.client_name}</p>
              <p className="text-[13px] whitespace-pre-line text-ink-600">{[inv.client_address, cityLine].filter(Boolean).join("\n")}</p>
            </div>
            <div>
              <p className="text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Issued</p>
              <p className="mt-1 text-ink-900">{day(inv.issue_date)}</p>
            </div>
            <div>
              <p className="text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Due</p>
              <p className={cx("mt-1", inv.overdue && !paid ? "font-semibold text-red-700" : "text-ink-900")}>{day(inv.due_date)}</p>
            </div>
          </div>

          <table className="mt-7 w-full text-left text-sm">
            <thead>
              <tr className="border-b border-ink-200 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                <th className="py-2 pr-2 sm:pr-3">Description</th><th className="px-2 py-2 text-right sm:px-3">Qty</th><th className="px-2 py-2 text-right sm:px-3">Price</th><th className="py-2 pl-2 text-right sm:pl-3">Amount</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-ink-100">
              {data.items.map((it, i) => (
                <tr key={i}>
                  <td className="py-2.5 pr-2 whitespace-pre-line text-ink-900 sm:pr-3">{it.description}</td>
                  <td className="px-2 py-2.5 text-right text-ink-700 tabular-nums sm:px-3">{Number(it.quantity)}{it.unit ? ` ${it.unit}` : ""}</td>
                  <td className="px-2 py-2.5 text-right whitespace-nowrap text-ink-700 tabular-nums sm:px-3">{money(it.unit_price)}</td>
                  <td className="py-2.5 pl-2 text-right whitespace-nowrap text-ink-900 tabular-nums sm:pl-3">{money(it.amount)}</td>
                </tr>
              ))}
            </tbody>
          </table>

          <dl className="mt-4 ml-auto w-full max-w-xs space-y-1.5 text-sm">
            <div className="flex justify-between"><dt className="text-ink-600">Subtotal</dt><dd className="tabular-nums">{money(inv.subtotal)}</dd></div>
            {inv.tax_total !== 0 && <div className="flex justify-between"><dt className="text-ink-600">Tax</dt><dd className="tabular-nums">{money(inv.tax_total)}</dd></div>}
            <div className="flex justify-between border-t border-ink-200 pt-1.5 font-semibold text-ink-900"><dt>Total</dt><dd className="tabular-nums">{money(inv.total)}</dd></div>
            {inv.amount_paid !== 0 && <div className="flex justify-between"><dt className="text-ink-600">Paid</dt><dd className="tabular-nums">−{money(inv.amount_paid)}</dd></div>}
            <div className="flex justify-between rounded-md bg-ink-50 px-2 py-1.5 text-base font-semibold text-ink-900"><dt>Balance due</dt><dd className="tabular-nums">{money(Math.max(inv.balance, 0))}</dd></div>
          </dl>

          {inv.notes && <p className="mt-7 text-[13px] whitespace-pre-line text-ink-700">{inv.notes}</p>}
          {data.terms && <p className="mt-3 text-[13px] whitespace-pre-line text-ink-600">{data.terms}</p>}
          {data.footer && <p className="mt-6 border-t border-ink-100 pt-4 text-[12px] whitespace-pre-line text-ink-500">{data.footer}</p>}
        </article>

        <aside className="space-y-4 print:hidden">
          {paid && (
            <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-5 text-center">
              <CheckCircle2 className="mx-auto size-9 text-emerald-600" />
              <p className="mt-2 text-base font-semibold text-emerald-900">This invoice is paid</p>
              <p className="mt-0.5 text-[13px] text-emerald-800">Thank you.</p>
            </div>
          )}
          {inv.status === "void" && <div className="rounded-xl border border-ink-200 bg-white p-5 text-center text-sm text-ink-600">This invoice was voided and does not need to be paid.</div>}
          {pending.length > 0 && !paid && (
            <div className="rounded-xl border border-sky-200 bg-sky-50 p-5 text-center">
              <Clock className="mx-auto size-8 text-sky-600" />
              <p className="mt-2 font-semibold text-sky-900">A payment is processing</p>
              <p className="mt-0.5 text-[13px] text-sky-800">{methodLabel(pending[0]!.method, pending[0]!.method_detail)}. Bank payments take a few business days; this page updates when it completes.</p>
            </div>
          )}
          {canPay && <PayPanel data={data} invoiceKey={invoiceKey} onChanged={onChanged} />}
          {!data.pay.enabled && !paid && inv.status !== "void" && (
            <div className="rounded-xl border border-ink-200 bg-white p-5 text-sm text-ink-700 shadow-card">
              <p className="font-semibold text-ink-900">How to pay</p>
              <p className="mt-1">Online payment is not available for this invoice. Contact {company.name || "the sender"}{company.phone ? ` at ${company.phone}` : ""}{company.email ? ` or ${company.email}` : ""} to arrange payment.</p>
            </div>
          )}
          {data.payments.filter((p) => p.status === "succeeded").length > 0 && (
            <div className="rounded-xl border border-ink-200 bg-white p-5 shadow-card">
              <p className="text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Payments</p>
              <ul className="mt-2 space-y-2 text-[13px]">
                {data.payments.filter((p) => p.status === "succeeded").map((p, i) => (
                  <li key={i} className="flex justify-between gap-3">
                    <span className="text-ink-700">{new Date(p.paid_at).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" })} · {methodLabel(p.method, p.method_detail)}{p.fee_amount > 0 ? ` (plus ${money(p.fee_amount)} card fee)` : ""}</span>
                    <span className="font-medium text-ink-900 tabular-nums">{money(p.amount - p.refunded_amount)}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <Button icon={Printer} className="w-full" onClick={() => window.print()}>Print or save as PDF</Button>
        </aside>
      </div>
    </div>
  );
}
