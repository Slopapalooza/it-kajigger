// Billing settings, in two pages. Receivables: invoice and quote numbering, terms, tax rates, time and materials,
// Stripe, how clients pay, and the card fee. Payables: purchase numbering, how the business pays vendors, and its vendors.
// Administrators only.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, ArrowRight, CheckCircle2, CreditCard, Mail, PlugZap, Plus, ShoppingCart, Trash2, Truck, Wallet, XCircle } from "lucide-react";
import { Link, NavLink, useLocation } from "react-router";
import { useEffect, useState, type ReactNode } from "react";
import { RecordForm, type FieldDef } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Card, EmptyState, ErrorNote, Input, Loading, PageHeader, Select, Switch, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage } from "@/lib/api";
import { useInvalidate, useMode, useScope } from "@/lib/scope";
import { AdminOnly, CopyField, isJsonEqual, NumberInput, SaveBar, Segmented, SettingRow, useUnsavedGuard } from "@/pages/automation/shared";
import { ArchivedBadge, ArchivedToggle, dash, RowMenu, useArchiveActions } from "@/pages/psa/common";
import { currencySymbol, DecimalInput, Note, useTaxRates, type BillingSettings } from "./common";
import { TaxRatesTable } from "./TaxRates";
import { cardFeeCents, fmtCents, fmtPercent, fromNumber, lineTaxCents, parseScaled, scaledText } from "./money";

type Form = {
  currency: string; invoice_prefix: string; net_days: number | undefined; payment_terms: string; invoice_footer: string;
  stripe_publishable_key: string; stripe_secret_key: string; stripe_webhook_secret: string;
  card_enabled: boolean; ach_enabled: boolean;
  card_fee_enabled: boolean; card_fee_percent: string; card_fee_fixed: string; card_fee_credit_only: boolean;
  default_hourly_rate: string; time_increment_minutes: number; labor_tax_rate_id: number | null; materials_bill_on: "received" | "ordered";
  material_markup_percent: string; purchase_prefix: string; quote_prefix: string; quote_valid_days: number | undefined;
};

function fromData(d: BillingSettings): Form {
  return {
    currency: (d.currency || "usd").toUpperCase(), invoice_prefix: d.invoice_prefix ?? "", net_days: d.net_days, payment_terms: d.payment_terms ?? "", invoice_footer: d.invoice_footer ?? "",
    stripe_publishable_key: d.stripe_publishable_key ?? "", stripe_secret_key: "", stripe_webhook_secret: "",
    card_enabled: !!d.card_enabled, ach_enabled: !!d.ach_enabled,
    card_fee_enabled: !!d.card_fee_enabled, card_fee_percent: scaledText(fromNumber(d.card_fee_percent, 2), 2), card_fee_fixed: scaledText(fromNumber(d.card_fee_fixed, 2), 2, 2),
    card_fee_credit_only: !!d.card_fee_credit_only,
    default_hourly_rate: Number(d.default_hourly_rate) ? scaledText(fromNumber(d.default_hourly_rate, 2), 2, 2) : "", time_increment_minutes: Number(d.time_increment_minutes) || 0,
    labor_tax_rate_id: d.labor_tax_rate_id ?? null, materials_bill_on: d.materials_bill_on === "ordered" ? "ordered" : "received",
    material_markup_percent: scaledText(fromNumber(d.material_markup_percent, 3), 3), purchase_prefix: d.purchase_prefix ?? "PO-",
    quote_prefix: d.quote_prefix ?? "Q-", quote_valid_days: d.quote_valid_days ?? 30,
  };
}

const WEBHOOK_EVENTS = ["payment_intent.succeeded", "payment_intent.processing", "payment_intent.payment_failed", "payment_intent.canceled", "charge.refunded", "charge.dispute.created"];
const KEY_RESOURCES = ["PaymentIntents", "Customers", "PaymentMethods", "Confirmation tokens", "Refunds", "Balance (read)"];

function validate(f: Form): string | null {
  if (!/^[A-Za-z]{3}$/.test(f.currency.trim())) return "The currency must be a three-letter code such as USD.";
  if (f.invoice_prefix.length > 12) return "The invoice prefix is limited to 12 characters.";
  if (f.net_days === undefined || !Number.isInteger(f.net_days) || f.net_days < 0 || f.net_days > 365) return "Default payment terms must be a whole number of days between 0 and 365.";
  const pct = parseScaled(f.card_fee_percent, 2);
  if (pct === null || pct < 0 || pct > 1000) return "The card fee percentage must be between 0 and 10, with at most two decimal places.";
  const fixed = parseScaled(f.card_fee_fixed, 2);
  if (fixed === null || fixed < 0 || fixed > 1000) return "The fixed part of the card fee must be between 0.00 and 10.00.";
  if (f.purchase_prefix.length > 12) return "The PO prefix is limited to 12 characters.";
  if (f.quote_prefix.length > 12) return "The quote prefix is limited to 12 characters.";
  if (f.quote_valid_days === undefined || !Number.isInteger(f.quote_valid_days) || f.quote_valid_days < 0 || f.quote_valid_days > 365) return "Quotes can be valid for 0 to 365 days.";
  const rate = f.default_hourly_rate.trim() === "" ? 0 : parseScaled(f.default_hourly_rate, 2);
  if (rate === null || rate < 0 || rate > 10_000_000) return "The default hourly rate must be an amount between 0 and 100,000, with at most two decimal places.";
  const markup = f.material_markup_percent.trim() === "" ? 0 : parseScaled(f.material_markup_percent, 3);
  if (markup === null || markup < 0 || markup > 1_000_000) return "The default markup must be between 0 and 1,000 percent.";
  return null;
}

/**
 * A validated decimal field as a number for the request body. Goes through parseScaled so text the validator
 * accepts, such as "1,250.00", is sent as 1250 rather than Number("1,250.00"), which is NaN and serializes as null.
 */
function decimal(text: string, scale: number): number {
  return Number(scaledText(text.trim() === "" ? 0 : (parseScaled(text, scale) ?? 0), scale));
}

function Code({ children }: { children: ReactNode }) {
  return <code className="rounded bg-ink-100 px-1 py-0.5 font-mono text-[12px] text-ink-800">{children}</code>;
}

/** Heading for a list that saves on its own, outside the settings form. */
function SectionHeading({ title, help }: { title: string; help: ReactNode }) {
  return (
    <div className="mb-2 px-1">
      <h3 className="text-[13px] font-semibold tracking-wide text-ink-700 uppercase">{title}</h3>
      <p className="mt-0.5 text-[13px] text-ink-500">{help}</p>
    </div>
  );
}

/** The tabs between the receivables and payables settings. Single company mode has no receivables, so no tabs. */
function SideTabs() {
  const scope = useScope();
  const { single } = useMode();
  if (single) return null;
  const tab = ({ isActive }: { isActive: boolean }) =>
    `rounded-md px-3 py-1.5 text-[13px] font-medium transition-colors ${isActive ? "bg-white text-ink-900 shadow-sm ring-1 ring-ink-200" : "text-ink-600 hover:text-ink-900"}`;
  return (
    <div className="mb-4 inline-flex gap-1 rounded-lg bg-ink-100 p-1" role="tablist">
      <NavLink to={scope.to("/admin/billing/receivables")} className={tab}>Receivables</NavLink>
      <NavLink to={scope.to("/admin/billing/payables")} className={tab}>Payables</NavLink>
    </div>
  );
}

function BillingSettingsPage({ side }: { side: "ar" | "ap" }) {
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const key = ["billing-settings"];
  const { data, error, isLoading } = useQuery({ queryKey: key, queryFn: () => api.get<BillingSettings>("/billing/settings") });
  const [form, setForm] = useState<Form | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<{ ok: boolean; livemode?: boolean; error?: string } | null>(null);
  const [removing, setRemoving] = useState(false);
  const rates = useTaxRates();
  const company = useQuery({ queryKey: ["settings", "company"], queryFn: () => api.get<{ timezone?: string }>("/settings/company") });
  const { hash } = useLocation();
  const { single } = useMode();

  useEffect(() => {
    if (data && !form) setForm(fromData(data));
  }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const loaded = !!form;
  // Links such as "Manage tax rates" point at a section of this page.
  useEffect(() => {
    if (loaded && hash.length > 1) document.getElementById(hash.slice(1))?.scrollIntoView({ block: "start" });
  }, [loaded, hash]);
  const dirty = !!data && !!form && !isJsonEqual(form, fromData(data));
  useUnsavedGuard(dirty);

  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading || !data || !form) return <Loading />;

  const set = (patch: Partial<Form>) => { setForm((f) => (f ? { ...f, ...patch } : f)); setSaveError(null); };
  const apply = (next: BillingSettings) => {
    qc.setQueryData(key, next);
    setForm(fromData(next));
    invalidate("billing-settings");
  };

  const save = async () => {
    const problem = validate(form);
    if (problem) return setSaveError(problem);
    setSaving(true);
    setSaveError(null);
    try {
      const body: Record<string, unknown> = {
        currency: form.currency.trim().toLowerCase(), invoice_prefix: form.invoice_prefix, net_days: form.net_days, payment_terms: form.payment_terms.trim(), invoice_footer: form.invoice_footer.trim(),
        stripe_publishable_key: form.stripe_publishable_key.trim(), card_enabled: form.card_enabled, ach_enabled: form.ach_enabled,
        card_fee_enabled: form.card_fee_enabled, card_fee_percent: decimal(form.card_fee_percent, 2), card_fee_fixed: decimal(form.card_fee_fixed, 2), card_fee_credit_only: form.card_fee_credit_only,
        default_hourly_rate: decimal(form.default_hourly_rate, 2), time_increment_minutes: form.time_increment_minutes, labor_tax_rate_id: form.labor_tax_rate_id,
        materials_bill_on: form.materials_bill_on, material_markup_percent: decimal(form.material_markup_percent, 3), purchase_prefix: form.purchase_prefix,
        quote_prefix: form.quote_prefix, quote_valid_days: form.quote_valid_days,
      };
      if (form.stripe_secret_key.trim()) body.stripe_secret_key = form.stripe_secret_key.trim();
      if (form.stripe_webhook_secret.trim()) body.stripe_webhook_secret = form.stripe_webhook_secret.trim();
      apply(await api.put<BillingSettings>("/billing/settings", body));
      setTest(null);
      toast("Billing settings saved");
    } catch (e) {
      setSaveError(errorMessage(e));
    } finally {
      setSaving(false);
    }
  };

  const runTest = async () => {
    setTesting(true);
    setTest(null);
    try {
      setTest(await api.post<{ ok: boolean; livemode?: boolean; error?: string }>("/billing/stripe/test"));
    } catch (e) {
      setTest({ ok: false, error: errorMessage(e) });
    } finally {
      setTesting(false);
    }
  };

  const removeKeys = async () => {
    if (!(await confirm({
      title: "Remove the Stripe keys?",
      message: (
        <div className="space-y-2">
          <p>The publishable key, secret key, and webhook signing secret are deleted from IT-Kajigger. Clients can no longer pay online, and autopay stops, until you enter keys again.</p>
          <p>Nothing changes in your Stripe account. Past payments stay on record here.</p>
        </div>
      ),
      confirmLabel: "Remove keys", danger: true,
    }))) return;
    setRemoving(true);
    try {
      apply(await api.put<BillingSettings>("/billing/settings", { clear_stripe: true }));
      setTest(null);
      toast("Stripe keys removed");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setRemoving(false);
    }
  };

  const cur = /^[A-Za-z]{3}$/.test(form.currency.trim()) ? form.currency.trim().toLowerCase() : data.currency;
  const symbol = currencySymbol(cur);
  const keysDirty = form.stripe_publishable_key.trim() !== (data.stripe_publishable_key ?? "") || !!form.stripe_secret_key.trim() || !!form.stripe_webhook_secret.trim();
  const hasAnyKey = !!data.stripe_mode || !!data.stripe_publishable_key || data.has_webhook_secret;
  const pct = parseScaled(form.card_fee_percent, 2);
  const fixed = parseScaled(form.card_fee_fixed, 2);
  const exampleFee = pct !== null && fixed !== null && pct >= 0 && fixed >= 0 ? cardFeeCents(50000, pct, fixed) : null;

  const inc = form.time_increment_minutes;
  const incrementHelp = inc > 0
    ? `Each ticket's unbilled time is rounded up to the next ${inc === 1 ? "whole minute" : `${inc} minutes`} when it is invoiced.${inc > 1 ? ` For example, ${inc === 60 ? 20 : inc + 2} minutes are billed as ${fmtHours(Math.ceil((inc === 60 ? 20 : inc + 2) / inc) * inc)}.` : ""}`
    : "Time is billed exactly as logged, in hours rounded to two decimal places.";
  const markupMilli = form.material_markup_percent.trim() === "" ? 0 : parseScaled(form.material_markup_percent, 3);
  const markupHelp = <>Prices a material that has a cost but no price. {markupMilli !== null && markupMilli >= 0 ? <>A part that costs {fmtCents(10000, cur)} is billed at <span className="font-medium text-ink-700 tabular-nums">{fmtCents(lineTaxCents(10000, 100_000 + markupMilli), cur)}</span>.</> : null}</>;

  const stripeStatus = data.stripe_configured
    ? data.stripe_mode === "live"
      ? <Badge tone="green" dot>Live mode</Badge>
      : <Badge tone="yellow" dot>Test mode</Badge>
    : <Badge tone="gray" dot>Not configured</Badge>;
  const stripeDetail = data.stripe_configured
    ? data.stripe_mode === "live" ? "Clients can pay invoices online. Real money moves." : "Stripe test keys are saved. Only Stripe's test cards work; no real money moves."
    : data.stripe_mode ? "A secret key is saved, but the publishable key is missing. Add it to finish."
    : data.stripe_publishable_key ? "A publishable key is saved, but the secret key is missing. Add it to finish."
    : "Clients cannot pay online yet. Add your Stripe keys below to accept cards and bank payments.";

  return (
    <>
      <PageHeader icon={side === "ar" ? CreditCard : ShoppingCart} title={side === "ar" ? "Receivables settings" : single ? "Purchase settings" : "Payables settings"} />
      <SideTabs />
      {side === "ap" ? (
        <div className="max-w-4xl space-y-4">
          <Card title="Purchases">
            <div className="divide-y divide-ink-100 [&>*:first-child>*]:pt-0 [&>*:last-child>*]:pb-0">
              <SettingRow label="PO prefix" help={<>Put in front of purchase numbers, for example <span className="font-medium text-ink-700 tabular-nums">{form.purchase_prefix}1001</span>. Up to 12 characters.</>}>
                <span className="inline-block w-40"><Input value={form.purchase_prefix} maxLength={12} aria-label="PO prefix" onChange={(e) => set({ purchase_prefix: e.target.value })} /></span>
              </SettingRow>
            </div>
          </Card>
          <PaymentMethodsCard />
          <Card title={single ? "Your suppliers" : "Your vendors"}>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <p className="min-w-0 flex-1 text-[13px] text-ink-600">{single ? "Distributors and suppliers you buy from." : "Distributors and suppliers you buy from. A client's own vendors are in that client's documentation."}</p>
              <Link to="/admin/vendors"><Button icon={Truck}>{single ? "Open suppliers" : "Open vendors"} <ArrowRight className="size-3.5" /></Button></Link>
            </div>
          </Card>
        </div>
      ) : (
      <div className="max-w-4xl space-y-4">
        <Card title="Invoices">
          <div className="divide-y divide-ink-100 [&>*:first-child>*]:pt-0 [&>*:last-child>*]:pb-0">
            <SettingRow label="Currency" help="Three-letter ISO code. New invoices use it; invoices that already exist keep the currency they were created with.">
              <span className="inline-block w-24"><Input value={form.currency} maxLength={3} aria-label="Currency" className="uppercase" onChange={(e) => set({ currency: e.target.value.toUpperCase() })} /></span>
            </SettingRow>
            <SettingRow label="Invoice prefix" help={<>Put in front of the invoice number, for example <span className="font-medium text-ink-700 tabular-nums">{form.invoice_prefix}1001</span>. Up to 12 characters.</>}>
              <span className="inline-block w-40"><Input value={form.invoice_prefix} maxLength={12} aria-label="Invoice prefix" onChange={(e) => set({ invoice_prefix: e.target.value })} /></span>
            </SettingRow>
            <SettingRow label="Time zone" help="Decides the date on new invoices and quotes, due dates, and when invoices become overdue.">
              <span className="inline-flex items-center gap-3 text-[13px]">
                <span className="font-medium text-ink-800">{company.data?.timezone ? company.data.timezone.replace(/_/g, " ") : "UTC (not set)"}</span>
                <Link to="/admin/settings" className="font-medium text-brand-700 hover:underline">Change</Link>
              </span>
            </SettingRow>
            <SettingRow stack label="Invoice footer" help="Printed at the bottom of every invoice, for example your tax ID or a thank-you line.">
              <Textarea rows={2} value={form.invoice_footer} maxLength={2000} aria-label="Invoice footer" onChange={(e) => set({ invoice_footer: e.target.value })} />
            </SettingRow>
          </div>
        </Card>

        <Card title="Quotes">
          <div className="divide-y divide-ink-100 [&>*:first-child>*]:pt-0 [&>*:last-child>*]:pb-0">
            <SettingRow label="Quote prefix" help={<>Put in front of the quote number, for example <span className="font-medium text-ink-700 tabular-nums">{form.quote_prefix}1001</span>. Up to 12 characters.</>}>
              <span className="inline-block w-40"><Input value={form.quote_prefix} maxLength={12} aria-label="Quote prefix" onChange={(e) => set({ quote_prefix: e.target.value })} /></span>
            </SettingRow>
            <SettingRow label="Valid for" help="Sets a new quote's valid-until date. 0 leaves it open-ended. Each quote can change its own date.">
              <NumberInput value={form.quote_valid_days} min={0} max={365} step={1} suffix="days" ariaLabel="Quote validity in days" onChange={(v) => set({ quote_valid_days: v })} />
            </SettingRow>
          </div>
        </Card>

        <Card title="Invoice and quote emails">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="min-w-0 flex-1 text-[13px] text-ink-600">The subject and text of the email sent with each invoice and quote.</p>
            <div className="flex flex-wrap gap-2">
              <Link to="/admin/email-templates/invoice"><Button icon={Mail}>Invoice email</Button></Link>
              <Link to="/admin/email-templates/quote"><Button icon={Mail}>Quote email</Button></Link>
            </div>
          </div>
        </Card>

        <Card title="Default terms" help="A client can override these on the Billing card in its client settings.">
          <div className="divide-y divide-ink-100 [&>*:first-child>*]:pt-0 [&>*:last-child>*]:pb-0">
            <SettingRow label="Net days" help="How many days after the issue date an invoice is due. A recurring invoice can set its own.">
              <NumberInput value={form.net_days} min={0} max={365} step={1} suffix="days" ariaLabel="Default payment terms in days" onChange={(v) => set({ net_days: v })} />
            </SettingRow>
            <SettingRow stack label="Terms text" help="Printed on invoices, for example how to pay by check or when late fees apply.">
              <Textarea rows={2} value={form.payment_terms} maxLength={2000} aria-label="Payment terms text" placeholder="Payment is due within 30 days of the invoice date." onChange={(e) => set({ payment_terms: e.target.value })} />
            </SettingRow>
          </div>
        </Card>

        <section id="tax-rates" className="scroll-mt-4">
          <SectionHeading title="Tax rates" help="Chosen on products and on invoice and quote lines. Changes save right away." />
          <TaxRatesTable canWrite dense />
        </section>

        <Card title="Time and materials">
          <div className="divide-y divide-ink-100 [&>*:first-child>*]:pt-0 [&>*:last-child>*]:pb-0">
            <SettingRow label="Default hourly rate" help="Used to bill ticket time for clients that have no hourly rate of their own.">
              <span className="inline-flex items-center gap-2"><DecimalInput className="w-28" value={form.default_hourly_rate} prefix={symbol} placeholder="0.00" ariaLabel="Default hourly rate" onChange={(v) => set({ default_hourly_rate: v })} /><span className="text-[13px] text-ink-500">per hour</span></span>
            </SettingRow>
            <SettingRow label="Time increment" help={incrementHelp}>
              <Select className="w-52" aria-label="Time increment" value={form.time_increment_minutes} onChange={(e) => set({ time_increment_minutes: Number(e.target.value) })}>
                <option value={0}>Exact time</option>
                {[1, 5, 6, 10, 15, 30, 60].map((m) => <option key={m} value={m}>Round up to {m} {m === 1 ? "minute" : "minutes"}</option>)}
              </Select>
            </SettingRow>
            <SettingRow label="Tax on labor" help="The tax rate added to time lines. Most places do not tax labor.">
              <Select className="w-52" aria-label="Tax on labor" value={form.labor_tax_rate_id ?? ""} onChange={(e) => set({ labor_tax_rate_id: e.target.value ? Number(e.target.value) : null })}>
                <option value="">Not taxed</option>
                {form.labor_tax_rate_id && !(rates.data?.items ?? []).some((r) => r.id === form.labor_tax_rate_id) && <option value={form.labor_tax_rate_id}>Archived rate</option>}
                {(rates.data?.items ?? []).map((r) => <option key={r.id} value={r.id}>{r.name} ({fmtPercent(r.percent)})</option>)}
              </Select>
            </SettingRow>
            <SettingRow label="Bill materials" help="When a part on a ticket becomes ready to bill. Automatic billing and the Bill everything action only pick up materials that are ready.">
              <Segmented<"received" | "ordered"> label="Bill materials" value={form.materials_bill_on} onChange={(v) => set({ materials_bill_on: v })} options={[{ value: "received", label: "When received" }, { value: "ordered", label: "When ordered" }]} />
            </SettingRow>
            <SettingRow label="Default markup" help={markupHelp}>
              <DecimalInput className="w-24" value={form.material_markup_percent} suffix="%" ariaLabel="Default markup percent" onChange={(v) => set({ material_markup_percent: v })} />
            </SettingRow>
          </div>
        </Card>

        <Card title="Online payments (Stripe)" actions={stripeStatus}>
          <div className="space-y-4">
            <p className="text-[13px] leading-relaxed text-ink-600">{stripeDetail}</p>
            {data.public_url_is_loopback && (
              <Note tone="yellow">
                <span className="flex items-start gap-2">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <span>
                    This server's public address is a localhost address, so payment links in emails will not open for clients and Stripe cannot reach the webhook.
                    Set the server's public URL to the address people use to reach it before taking real payments.
                  </span>
                </span>
              </Note>
            )}
            <div className="divide-y divide-ink-100 border-t border-ink-100">
              <SettingRow label="Publishable key" help={<>Starts with <Code>pk_test_</Code> or <Code>pk_live_</Code>. It is used on the client's payment page and is safe to show.</>}>
                <Input value={form.stripe_publishable_key} aria-label="Publishable key" autoComplete="off" spellCheck={false} className="font-mono text-[12.5px]" placeholder="pk_live_…" onChange={(e) => set({ stripe_publishable_key: e.target.value })} />
              </SettingRow>
              <SettingRow
                label="Secret key"
                marker={data.stripe_mode ? <Badge tone="green">Saved</Badge> : undefined}
                help={
                  <>
                    Use a <span className="font-medium text-ink-700">restricted key</span> (<Code>rk_…</Code>) instead of your full secret key. Give it write access to{" "}
                    {KEY_RESOURCES.slice(0, -1).join(", ")}, and read access to Balance. The key is stored encrypted and is never shown again.
                  </>
                }
              >
                <Input
                  type="password" value={form.stripe_secret_key} aria-label="Secret key" autoComplete="new-password" spellCheck={false} className="font-mono text-[12.5px]"
                  placeholder={data.stripe_mode ? "Saved. Enter a new key to replace it." : "rk_live_…"} onChange={(e) => set({ stripe_secret_key: e.target.value })}
                />
              </SettingRow>
              <SettingRow
                label="Webhook signing secret"
                marker={data.has_webhook_secret ? <Badge tone="green">Saved</Badge> : undefined}
                help={<>Starts with <Code>whsec_</Code>. Stripe shows it after you add the webhook endpoint below. Stored encrypted and never shown again.</>}
              >
                <Input
                  type="password" value={form.stripe_webhook_secret} aria-label="Webhook signing secret" autoComplete="new-password" spellCheck={false} className="font-mono text-[12.5px]"
                  placeholder={data.has_webhook_secret ? "Saved. Enter a new secret to replace it." : "whsec_…"} onChange={(e) => set({ stripe_webhook_secret: e.target.value })}
                />
              </SettingRow>
            </div>
            <div className="rounded-lg border border-ink-200 bg-ink-50/60 p-3.5">
              <CopyField label="Webhook URL" value={data.webhook_url} hint="In Stripe, add this as a webhook endpoint (Developers, Webhooks), then paste the endpoint's signing secret above." />
              <div className="mt-3 text-[13px] font-medium text-ink-700">Events to send</div>
              <ul className="mt-1.5 flex flex-wrap gap-1.5">
                {WEBHOOK_EVENTS.map((e) => <li key={e} className="rounded border border-ink-200 bg-white px-1.5 py-0.5 font-mono text-[12px] text-ink-800">{e}</li>)}
              </ul>
              <p className="mt-2 text-[12.5px] text-ink-500">The webhook is how bank payments, refunds made in Stripe, and disputes reach IT-Kajigger, and card payments whose confirmation was lost on the way. Set it up before you accept payments.</p>
            </div>
            <div className="flex flex-wrap items-center gap-3 border-t border-ink-100 pt-3.5">
              <Button icon={PlugZap} loading={testing} disabled={keysDirty} onClick={() => void runTest()}>Test connection</Button>
              {keysDirty ? <span className="text-[13px] text-ink-500">Save your changes to test the new keys.</span> : null}
              {test && !keysDirty && (
                test.ok ? (
                  <span role="status" className="inline-flex items-center gap-1.5 text-[13px] font-medium text-emerald-700"><CheckCircle2 className="size-4" />Connected to Stripe in {test.livemode ? "live" : "test"} mode.</span>
                ) : (
                  <span role="status" className="inline-flex items-start gap-1.5 text-[13px] font-medium text-red-700"><XCircle className="mt-0.5 size-4 shrink-0" />Not connected: {test.error || "unknown error"}.</span>
                )
              )}
              {hasAnyKey && <Button variant="ghost" icon={Trash2} loading={removing} className="ml-auto text-red-700! hover:bg-red-50!" onClick={() => void removeKeys()}>Remove Stripe keys</Button>}
            </div>
          </div>
        </Card>

        <Card title="How clients can pay">
          <div className="divide-y divide-ink-100 [&>*:first-child>*]:pt-0 [&>*:last-child>*]:pb-0">
            {!data.stripe_configured && <p className="pb-3 text-[13px] text-ink-500">These take effect once Stripe is connected.</p>}
            <SettingRow label="Accept cards" help="Credit, debit, and prepaid cards on the client's payment page.">
              <Switch checked={form.card_enabled} onChange={(v) => set({ card_enabled: v })} />
            </SettingRow>
            <SettingRow
              label="Accept ACH bank payments"
              help="Clients pay from a US bank account. A bank payment takes a few business days to clear: the invoice shows it as processing until Stripe confirms it through the webhook, so the webhook must be set up."
            >
              <Switch checked={form.ach_enabled} onChange={(v) => set({ ach_enabled: v })} />
            </SettingRow>
            {form.ach_enabled && data.stripe_configured && !data.has_webhook_secret && (
              <div className="py-3"><Note tone="yellow">Bank payments are on, but no webhook signing secret is saved. Without the webhook, bank payments stay "processing" and never complete here.</Note></div>
            )}
          </div>
        </Card>

        <Card title="Card processing fee" help="A surcharge added to card payments to cover what the card processor charges you. Individual clients can be exempted in their client settings, under Billing.">
          <div className="space-y-4">
            <Note tone="yellow">
              <span className="flex items-start gap-2">
                <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                <span>
                  <strong className="font-semibold">Check the rules before you turn this on.</strong> Surcharge rules differ by state, country, and card network: some places do not allow
                  surcharges at all, others cap the amount, and most require that the fee is disclosed before the client pays. Your business is responsible for making sure this fee is allowed where
                  you and your clients are.
                </span>
              </span>
            </Note>
            <div className="divide-y divide-ink-100 [&>*:first-child>*]:pt-0 [&>*:last-child>*]:pb-0">
              <SettingRow label="Add a processing fee to card payments" help="Added on top of what the client pays by card. It is not an invoice line, and bank payments never carry it.">
                <Switch checked={form.card_fee_enabled} onChange={(v) => set({ card_fee_enabled: v })} />
              </SettingRow>
              <SettingRow label="Fee" help="A percentage of the amount paid plus a fixed amount per payment. Up to 10% and 10.00.">
                <span className="inline-flex flex-wrap items-center gap-2">
                  <DecimalInput className="w-24" value={form.card_fee_percent} suffix="%" ariaLabel="Fee percentage" disabled={!form.card_fee_enabled} onChange={(v) => set({ card_fee_percent: v })} />
                  <span className="text-[13px] text-ink-500">plus</span>
                  <DecimalInput className="w-24" value={form.card_fee_fixed} prefix={symbol} ariaLabel="Fixed fee amount" disabled={!form.card_fee_enabled} onChange={(v) => set({ card_fee_fixed: v })} />
                </span>
              </SettingRow>
              <SettingRow label="Credit cards only" help="When on, debit and prepaid cards are not charged the fee; only credit cards are. Many card network rules do not allow a surcharge on debit cards, so leave this on unless you are sure.">
                <Switch checked={form.card_fee_credit_only} disabled={!form.card_fee_enabled} onChange={(v) => set({ card_fee_credit_only: v })} />
              </SettingRow>
            </div>
            <div className="rounded-lg border border-ink-200 bg-ink-50/60 px-3.5 py-3 text-[13px] text-ink-700">
              <div className="text-[11px] font-semibold tracking-wider text-ink-400 uppercase">Example</div>
              {!form.card_fee_enabled ? (
                <p className="mt-1">The fee is off. A {fmtCents(50000, cur)} invoice paid by card is charged <span className="font-semibold tabular-nums">{fmtCents(50000, cur)}</span>.</p>
              ) : exampleFee === null ? (
                <p className="mt-1 text-ink-500">Enter a valid percentage and fixed amount to see an example.</p>
              ) : (
                <p className="mt-1">
                  A {fmtCents(50000, cur)} invoice paid by credit card is charged <span className="font-semibold tabular-nums">{fmtCents(50000 + exampleFee, cur)}</span>{" "}
                  ({fmtCents(50000, cur)} plus a {fmtCents(exampleFee, cur)} fee).{" "}
                  {form.card_fee_credit_only ? <>Paid by debit card or bank account, it is charged {fmtCents(50000, cur)}.</> : <>Debit and prepaid cards pay the same fee. Paid by bank account, it is charged {fmtCents(50000, cur)}.</>}
                </p>
              )}
            </div>
          </div>
        </Card>
      </div>
      )}
      <SaveBar dirty={dirty} saving={saving} error={saveError} onSave={() => void save()} onDiscard={() => { setForm(fromData(data)); setSaveError(null); }} saveLabel="Save billing settings" />
    </>
  );
}

/** "1 hour", "15 minutes", "1.5 hours". */
function fmtHours(minutes: number): string {
  if (minutes < 60) return `${minutes} minutes`;
  const hours = scaledText(Math.round((minutes * 100) / 60), 2);
  return `${hours} ${hours === "1" ? "hour" : "hours"}`;
}

type PurchaseMethod = { id: number; name: string; kind: string; last4: string | null; notes: string | null; archived_at: string | null };
const METHOD_KINDS: Record<string, string> = { card: "Card", ach: "Bank account (ACH)", check: "Check", cash: "Cash", terms: "Vendor terms", other: "Other" };
const methodFields: FieldDef[] = [
  { name: "name", label: "Name", required: true, placeholder: "Company Visa" },
  { name: "kind", label: "Kind", type: "select", required: true, options: Object.entries(METHOD_KINDS).map(([value, label]) => ({ value, label })) },
  { name: "last4", label: "Last four digits", placeholder: "4242", hint: "Optional. Helps tell cards and accounts apart. Never enter a full number." },
  { name: "notes", label: "Notes", type: "textarea", rows: 2 },
];

function methodPayload(v: Record<string, any>): Record<string, any> {
  const last4 = String(v.last4 ?? "").trim();
  if (!String(v.name ?? "").trim()) throw new Error("Enter a name.");
  if (last4 && !/^\d{4}$/.test(last4)) throw new Error("Enter exactly the last four digits, or leave the field empty.");
  return { ...v, name: String(v.name).trim(), kind: v.kind || "card", last4: last4 || null };
}

/** How the business pays its vendors (the "Paid with" choices on a purchase). Saves on its own, apart from the settings form. */
function PaymentMethodsCard() {
  const { single } = useMode();
  const invalidate = useInvalidate();
  const [archived, setArchived] = useState(false);
  const [editing, setEditing] = useState<PurchaseMethod | null | undefined>(undefined);
  const list = useList<PurchaseMethod>("/billing/purchase-payment-methods/", { archived: archived ? "1" : undefined }, { sort: "name" });
  const actions = useArchiveActions("/billing/purchase-payment-methods", "payment method");
  const columns: Column<PurchaseMethod>[] = [
    { key: "name", header: "Name", className: "w-full", cell: (m) => <span className="inline-flex items-center gap-2"><span className="font-medium text-ink-900">{m.name}</span><ArchivedBadge row={m} /></span> },
    { key: "kind", header: "Kind", cell: (m) => <span className="whitespace-nowrap text-ink-700">{METHOD_KINDS[m.kind] ?? m.kind}</span> },
    { key: "last4", header: "Last four", cell: (m) => (m.last4 ? <span className="tabular-nums text-ink-700">··{m.last4}</span> : dash) },
    { key: "actions", header: "", className: "w-10 text-right", cell: (m) => <RowMenu label={m.name} items={actions.menu(m, () => setEditing(m))} /> },
  ];
  return (
    <section>
      <SectionHeading title={single ? "How you pay suppliers" : "How you pay vendors"} help={<>Your company cards and bank accounts: the "Paid with" choices on purchases. Changes save right away.</>} />
      <DataTable
        columns={columns}
        list={list}
        hideSearch
        dense
        onRowClick={(m) => !m.archived_at && setEditing(m)}
        toolbar={<ArchivedToggle value={archived} onChange={setArchived} />}
        actions={<Button size="sm" icon={Plus} onClick={() => setEditing(null)}>Add payment method</Button>}
        empty={<EmptyState icon={Wallet} title={archived ? "No archived payment methods" : "No payment methods yet"}>{archived ? undefined : "Add the company cards and bank accounts you buy with, so each purchase can record how it was paid."}</EmptyState>}
      />
      <RecordForm
        open={editing !== undefined} onClose={() => setEditing(undefined)} noun="payment method" path="/billing/purchase-payment-methods" fields={methodFields}
        record={editing} defaults={{ kind: "card" }} transform={methodPayload} onSaved={() => invalidate("list", "lookup")}
      />
    </section>
  );
}

export default function BillingSettingsRoute() {
  return <AdminOnly><BillingSettingsPage side="ar" /></AdminOnly>;
}

export function PayablesSettingsRoute() {
  return <AdminOnly><BillingSettingsPage side="ap" /></AdminOnly>;
}
