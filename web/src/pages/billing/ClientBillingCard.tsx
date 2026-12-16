// "Billing" card for the client settings page: terms, exemptions, automatic billing, and the saved payment method.
import { CalendarClock, CreditCard, Landmark, Zap } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { Button, Card, Checkbox, ErrorNote, Field, Input, Loading, Select, Switch, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { dateInput, fmtMinutes } from "@/lib/format";
import { useInvalidate, type Client } from "@/lib/scope";
import { Segmented } from "@/pages/automation/shared";
import { fmtDay } from "@/pages/psa/common";
import { autoBillLabel, currencySymbol, DecimalInput, describeMethod, todayInput, useBillingSettings, useClientProfile, type ClientProfile } from "./common";
import { centsText, fmtMoney, parseScaled, toCents } from "./money";
import { SweepDialog, sweepMessage } from "./Unbilled";

type Props = {
  /** The client record from `/clients/{id}`. */
  client: Client;
  canWrite: boolean;
  /** Called after any change so the page can refetch the client. */
  onSaved: () => void;
};

type Terms = { email: string; net_days: number | undefined; payment_terms: string; hourly_rate: string };
type Auto = { auto_bill: ClientProfile["auto_bill"]; time: boolean; materials: boolean; resolved_only: boolean; send: boolean; autopay: boolean; next: string };

const termsFrom = (p: ClientProfile): Terms => ({
  email: p.billing_email ?? "", net_days: p.net_days ?? undefined, payment_terms: p.payment_terms ?? "",
  hourly_rate: p.hourly_rate === null || p.hourly_rate === undefined ? "" : centsText(toCents(p.hourly_rate)),
});
const autoFrom = (p: ClientProfile): Auto => ({
  auto_bill: p.auto_bill ?? "off", time: p.auto_bill_time, materials: p.auto_bill_materials, resolved_only: p.auto_bill_resolved_only,
  send: p.auto_bill_send, autopay: p.auto_bill_autopay, next: dateInput(p.auto_bill_next),
});
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

function TermsForm({ profile, canWrite, currency, onChanged }: { profile: ClientProfile; canWrite: boolean; currency: string; onChanged: () => void }) {
  const { toast } = useFeedback();
  const [form, setForm] = useState<Terms>(() => termsFrom(profile));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const saved = termsFrom(profile);
  const dirty = !same(form, saved);
  useEffect(() => {
    if (!dirty) setForm(saved);
  }, [JSON.stringify(saved)]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (patch: Partial<Terms>) => { setForm((f) => ({ ...f, ...patch })); setError(null); };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const email = form.email.trim();
    const rate = form.hourly_rate.trim() === "" ? null : parseScaled(form.hourly_rate, 2);
    if (email && !/^\S+@\S+\.\S+$/.test(email)) return setError(new Error("Enter a valid billing email address, or leave it empty."));
    if (form.net_days !== undefined && (!Number.isInteger(form.net_days) || form.net_days < 0 || form.net_days > 365)) return setError(new Error("Net days must be a whole number between 0 and 365, or empty for the default."));
    if (form.hourly_rate.trim() !== "" && (rate === null || rate < 0)) return setError(new Error("Enter the hourly rate as an amount with at most two decimal places, or leave it empty for the default."));
    setBusy(true);
    setError(null);
    try {
      await api.patch(`/clients/${profile.client_id}`, {
        billing_email: email || null, net_days: form.net_days ?? null, payment_terms: form.payment_terms.trim() || null, hourly_rate: rate === null ? null : Number(centsText(rate)),
      });
      // Keep the form in the saved shape ("150" becomes "150.00") so it no longer counts as edited.
      setForm({ email, net_days: form.net_days, payment_terms: form.payment_terms.trim(), hourly_rate: rate === null ? "" : centsText(rate) });
      toast("Billing terms saved");
      onChanged();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const defaultRate = Number(profile.default_hourly_rate) > 0 ? fmtMoney(profile.default_hourly_rate, currency) : "none set";

  return (
    <form onSubmit={submit} className="space-y-3.5">
      <fieldset disabled={!canWrite} className="space-y-3.5">
        <Field label="Billing email" hint="Invoices are emailed here. When empty, they go to the client's billing contacts, or the primary contact.">
          <Input type="email" value={form.email} placeholder="accounts@example.com" maxLength={254} onChange={(e) => set({ email: e.target.value })} />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Net days" help="How many days after the issue date this client's invoices are due.">
            <Input type="number" min={0} max={365} step={1} aria-label="Net days" placeholder={`Default: Net ${profile.default_net_days}`} value={form.net_days ?? ""} onChange={(e) => set({ net_days: e.target.value === "" ? undefined : Number(e.target.value) })} />
          </Field>
          <Field label="Hourly rate" help="This client's rate for ticket time, times each work type's multiplier. Work types with a rate of their own keep it. Empty uses the default rate.">
            <DecimalInput value={form.hourly_rate} prefix={currencySymbol(currency)} placeholder={`Default: ${defaultRate}`} ariaLabel="Hourly rate" onChange={(v) => set({ hourly_rate: v })} />
          </Field>
        </div>
        <Field label="Terms text" hint="Empty fields use the defaults from Receivables settings.">
          <Textarea rows={2} value={form.payment_terms} maxLength={2000} placeholder={profile.default_payment_terms ? `Default: ${profile.default_payment_terms}` : "Default: no terms text is set"} onChange={(e) => set({ payment_terms: e.target.value })} />
        </Field>
      </fieldset>
      <ErrorNote error={error} />
      {canWrite && (
        <div className="flex items-center justify-end gap-2">
          {dirty && <Button size="sm" onClick={() => { setForm(saved); setError(null); }}>Discard</Button>}
          <Button size="sm" variant="primary" type="submit" loading={busy} disabled={!dirty}>Save</Button>
        </div>
      )}
    </form>
  );
}

function AutoBilling({ profile, canWrite, currency, onChanged }: { profile: ClientProfile; canWrite: boolean; currency: string; onChanged: () => void }) {
  const { toast } = useFeedback();
  const navigate = useNavigate();
  const [form, setForm] = useState<Auto>(() => autoFrom(profile));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [sweeping, setSweeping] = useState(false);
  const saved = autoFrom(profile);
  const dirty = !same(form, saved);
  useEffect(() => {
    if (!dirty) setForm(saved);
  }, [JSON.stringify(saved)]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (patch: Partial<Auto>) => { setForm((f) => ({ ...f, ...patch })); setError(null); };
  const on = form.auto_bill !== "off";

  const save = async () => {
    if (on && !form.time && !form.materials) return setError(new Error("Include time, materials, or both."));
    if (on && form.next && form.next < todayInput()) return setError(new Error("The next billing date cannot be in the past."));
    setBusy(true);
    setError(null);
    try {
      const body: Record<string, unknown> = { auto_bill: form.auto_bill };
      if (on) {
        Object.assign(body, { auto_bill_time: form.time, auto_bill_materials: form.materials, auto_bill_resolved_only: form.resolved_only, auto_bill_send: form.send, auto_bill_autopay: form.send && profile.has_autopay && form.autopay });
        // Without a date the server starts at the next period boundary.
        if (form.next) body.auto_bill_next = form.next;
      }
      const next = await api.patch<ClientProfile>(`/billing/clients/${profile.client_id}/auto-billing`, body);
      setForm(autoFrom(next));
      toast(next.auto_bill === "off" ? "Automatic billing turned off" : `Automatic billing saved; next on ${fmtDay(next.auto_bill_next)}`);
      onChanged();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  const minutes = Number(profile.unbilled_minutes) || 0;
  const materials = Number(profile.unbilled_materials_amount) || 0;
  const waiting = minutes > 0 || Number(profile.unbilled_materials) > 0;

  return (
    <div className="space-y-3">
      <div className="flex items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-1.5 text-sm font-medium text-ink-900"><CalendarClock className="size-4 text-ink-400" />Automatic billing</div>
          <p className="mt-0.5 text-[12.5px] leading-snug text-ink-500">Puts unbilled time and materials on one invoice on each billing date.</p>
        </div>
        <Select className="w-32 shrink-0" aria-label="Automatic billing frequency" disabled={!canWrite} value={form.auto_bill} onChange={(e) => set({ auto_bill: e.target.value as Auto["auto_bill"], next: e.target.value === saved.auto_bill ? saved.next : "" })}>
          {Object.entries(autoBillLabel).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
        </Select>
      </div>
      {on && (
        <fieldset disabled={!canWrite} className="space-y-3 rounded-lg border border-ink-200 bg-ink-50/50 p-3">
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            <Checkbox checked={form.time} disabled={!canWrite} onChange={(v) => set({ time: v })} label="Include time" />
            <Checkbox checked={form.materials} disabled={!canWrite} onChange={(v) => set({ materials: v })} label="Include materials" />
            <Checkbox checked={form.resolved_only} disabled={!canWrite} onChange={(v) => set({ resolved_only: v })} label="Resolved tickets only" help="Only time and materials on tickets that are resolved or closed. Time logged without a ticket is always included." />
          </div>
          <div>
            <Segmented<"draft" | "send"> label="What happens to the invoice" disabled={!canWrite} value={form.send ? "send" : "draft"} onChange={(v) => set({ send: v === "send", autopay: v === "send" ? form.autopay : false })}
              options={[{ value: "draft", label: "Leave a draft for review" }, { value: "send", label: "Send automatically" }]} />
          </div>
          <div>
            <Checkbox checked={form.send && profile.has_autopay && form.autopay} disabled={!canWrite || !form.send || !profile.has_autopay} onChange={(v) => set({ autopay: v })} label="Charge the saved payment method" />
            {(!form.send || !profile.has_autopay) && <p className="mt-0.5 ml-6 text-[12px] text-ink-500">{!profile.has_autopay ? "This client has no saved payment method." : "Only invoices that are sent automatically can be charged."}</p>}
          </div>
          <Field label="Next billing date" hint={form.next ? `Later dates keep the same day of the ${form.auto_bill === "weekly" ? "week" : form.auto_bill === "daily" ? "schedule" : "month"}.` : "Empty starts at the next period: tomorrow, next Monday, or the first of next month or quarter."}>
            <span className="inline-block w-44"><Input type="date" min={todayInput()} value={form.next} onChange={(e) => set({ next: e.target.value })} /></span>
          </Field>
          {profile.auto_bill_last && <p className="text-[12px] text-ink-500">Last billed automatically on {fmtDay(profile.auto_bill_last)}.</p>}
        </fieldset>
      )}
      <ErrorNote error={error} />
      {canWrite && dirty && (
        <div className="flex items-center justify-end gap-2">
          <Button size="sm" onClick={() => { setForm(saved); setError(null); }}>Discard</Button>
          <Button size="sm" variant="primary" loading={busy} onClick={() => void save()}>Save automatic billing</Button>
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-200 px-3 py-2">
        <div className="text-[13px] text-ink-700">
          <span className="text-ink-500">Waiting to be billed: </span>
          {waiting ? <span className="font-medium text-ink-900">{[minutes > 0 ? `${fmtMinutes(minutes)} of time` : null, Number(profile.unbilled_materials) > 0 ? `${fmtMoney(materials, currency)} of materials` : null].filter(Boolean).join(" and ")}</span> : "nothing"}
        </div>
        {canWrite && waiting && <Button size="sm" icon={Zap} onClick={() => setSweeping(true)}>Bill now</Button>}
      </div>
      {sweeping && (
        <SweepDialog
          open clientId={profile.client_id} clientName={profile.client_name} defaultResolvedOnly={profile.auto_bill_resolved_only} onClose={() => setSweeping(false)}
          onDone={(res) => {
            toast(sweepMessage(res), res.emailed === false || res.autopay_error ? "info" : "success");
            onChanged();
            navigate(`/c/${profile.client_id}/invoices/${res.invoice_id}`);
          }}
        />
      )}
    </div>
  );
}

export function ClientBillingCard({ client, canWrite, onSaved }: Props) {
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const settings = useBillingSettings();
  const { data: profile, error, isLoading } = useClientProfile(client.id);
  const [busy, setBusy] = useState<string | null>(null);
  const currency = settings.data?.currency ?? "usd";
  const changed = () => { invalidate("billing-profile", "unbilled", "billing-summary"); onSaved(); };

  if (error) return <Card title="Billing"><ErrorNote error={error} /></Card>;
  if (isLoading || !profile) return <Card title="Billing"><Loading /></Card>;

  const toggle = async (name: string, body: Record<string, unknown>, done: string) => {
    setBusy(name);
    try {
      await api.patch(`/clients/${client.id}`, body);
      toast(done);
      changed();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const removeMethod = async () => {
    if (!(await confirm({
      title: "Remove the saved payment method?",
      message: (
        <div className="space-y-2">
          <p><strong className="font-semibold">{describeMethod(profile.autopay_method)}</strong> is forgotten here and detached at the payment processor.</p>
          <p>Autopay is turned off on this client's recurring invoices. The client can save a payment method again the next time they pay online.</p>
        </div>
      ),
      confirmLabel: "Remove payment method", danger: true,
    }))) return;
    setBusy("autopay");
    try {
      await api.del(`/billing/clients/${client.id}/autopay`);
      toast("Saved payment method removed");
      changed();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const method = profile.autopay_method;
  const MethodIcon = method && (method.type === "ach" || method.bank_name) ? Landmark : CreditCard;

  return (
    <Card title="Billing">
      <TermsForm profile={profile} canWrite={canWrite} currency={currency} onChanged={changed} />
      <div className="mt-4 divide-y divide-ink-100 border-t border-ink-100">
        <div className="flex items-start justify-between gap-4 py-3">
          <div>
            <div className="text-sm font-medium text-ink-900">Tax exempt</div>
            <p className="mt-0.5 text-[12.5px] leading-snug text-ink-500">Applies to invoices saved from now on.</p>
          </div>
          <Switch checked={!!profile.tax_exempt} disabled={!canWrite || busy !== null} onChange={(v) => void toggle("tax", { tax_exempt: v }, v ? "Client marked tax exempt" : "Client is no longer tax exempt")} />
        </div>
        <div className="flex items-start justify-between gap-4 py-3">
          <div>
            <div className="text-sm font-medium text-ink-900">Exempt from the card fee</div>
            {settings.data && !settings.data.card_fee_enabled && <p className="mt-0.5 text-[12.5px] leading-snug text-ink-500">The card fee is off for every client in Receivables settings.</p>}
          </div>
          <Switch checked={!!profile.card_fee_exempt} disabled={!canWrite || busy !== null} onChange={(v) => void toggle("fee", { card_fee_exempt: v }, v ? "Client exempted from the card fee" : "Client pays the card fee again")} />
        </div>
        <div className="py-3"><AutoBilling profile={profile} canWrite={canWrite} currency={currency} onChanged={changed} /></div>
        <div className="pt-3">
          <div className="text-sm font-medium text-ink-900">Saved payment method</div>
          {method ? (
            <div className="mt-2 flex items-center gap-3 rounded-lg border border-ink-200 bg-ink-50/60 px-3 py-2">
              <MethodIcon className="size-4 shrink-0 text-ink-500" />
              <div className="min-w-0 flex-1">
                <div className="truncate text-[13.5px] font-medium text-ink-900">{describeMethod(method)}</div>
                <div className="text-[12px] text-ink-500">Used for autopay and "Charge saved method" on invoices.</div>
              </div>
              {canWrite && <Button size="sm" variant="secondary" loading={busy === "autopay"} onClick={() => void removeMethod()}>Remove</Button>}
            </div>
          ) : (
            <p className="mt-0.5 text-[12.5px] leading-snug text-ink-500">None. The client can save one when paying an invoice online.</p>
          )}
        </div>
      </div>
    </Card>
  );
}
