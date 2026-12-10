// Client portal: the company's saved payment method (a card or bank account in Stripe), and any card fee.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CreditCard, Info, Landmark, Lock, Trash2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { Badge, Button, Card, ErrorNote, Loading, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { loadStripe, stripeAppearance } from "@/lib/stripe";

export type PaymentSetup = {
  enabled: boolean; methods: string[]; autopay: boolean; fee_note: string; card_fee: boolean; publishable_key: string; test_mode: boolean;
  saved: { type: "card" | "ach"; brand?: string; last4?: string; funding?: string; bank_name?: string } | null;
};

function describe(s: NonNullable<PaymentSetup["saved"]>): string {
  if (s.type === "ach") return `${s.bank_name || "Bank account"} ending ${s.last4 ?? "????"}`;
  const brand = (s.brand ?? "card").replace(/^./, (c) => c.toUpperCase());
  return `${brand}${s.funding && s.funding !== "unknown" ? ` ${s.funding}` : ""} card ending ${s.last4 ?? "????"}`;
}

/** The card processing fee notice, shown wherever clients choose how to pay. */
export function FeeNotice({ note }: { note: string }) {
  if (!note) return null;
  return (
    <div className="flex gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-[13px] text-amber-900">
      <Info className="mt-0.5 size-4 shrink-0" /><span>{note}</span>
    </div>
  );
}

function AddMethod({ setup, onDone, onCancel }: { setup: PaymentSetup; onDone: (state: string) => void; onCancel: () => void }) {
  const mountRef = useRef<HTMLDivElement>(null);
  const stripeRef = useRef<any>(null); // eslint-disable-line @typescript-eslint/no-explicit-any
  const elementsRef = useRef<any>(null); // eslint-disable-line @typescript-eslint/no-explicit-any
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const { client_secret } = await api.post<{ client_secret: string }>("/portal/billing/setup");
        const stripe = await loadStripe(setup.publishable_key);
        if (cancelled || !mountRef.current) return;
        stripeRef.current = stripe;
        const elements = stripe.elements({ clientSecret: client_secret, appearance: stripeAppearance });
        elementsRef.current = elements;
        const el = elements.create("payment", { layout: "tabs" });
        el.on("ready", () => !cancelled && setReady(true));
        el.mount(mountRef.current);
      } catch (e) {
        if (!cancelled) setError(errorMessage(e));
      }
    })();
    return () => { cancelled = true; };
  }, [setup.publishable_key]);

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await stripeRef.current.confirmSetup({
        elements: elementsRef.current, redirect: "if_required",
        confirmParams: { return_url: `${window.location.origin}/portal/billing` },
      });
      if (res.error) {
        setError(res.error.message ?? "The payment method could not be saved.");
        return;
      }
      const out = await api.post<{ state: string }>("/portal/billing/method", { setup_intent_id: res.setupIntent.id });
      onDone(out.state);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-3">
      <FeeNotice note={setup.fee_note} />
      <div ref={mountRef} className="min-h-24" />
      {!ready && !error && <Loading />}
      {error && <ErrorNote error={new Error(error)} />}
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="primary" disabled={!ready} loading={busy} onClick={() => void save()}>Save payment method</Button>
        <Button onClick={onCancel}>Cancel</Button>
        <span className="ml-auto inline-flex items-center gap-1 text-[12px] text-ink-500"><Lock className="size-3.5" />Secured by Stripe</span>
      </div>
      {setup.test_mode && <p className="rounded-md bg-amber-50 px-2.5 py-1.5 text-[12.5px] text-amber-900">Test mode: use Stripe's test cards and bank accounts.</p>}
    </div>
  );
}

export default function PaymentMethodPage() {
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const [sp, setSp] = useSearchParams();
  const { data, error, isLoading } = useQuery({ queryKey: ["portal", "billing"], queryFn: () => api.get<PaymentSetup>("/portal/billing") });
  const [adding, setAdding] = useState(false);
  const refresh = () => void qc.invalidateQueries({ queryKey: ["portal", "billing"] });
  const done = (state: string) => {
    setAdding(false);
    toast(state === "verifying" ? "Your bank account is being verified. Stripe will email you if anything else is needed." : "Payment method saved");
    refresh();
  };
  // Returning from a bank or card check that needed its own page.
  useEffect(() => {
    const id = sp.get("setup_intent");
    if (!id) return;
    setSp({}, { replace: true });
    api.post<{ state: string }>("/portal/billing/method", { setup_intent_id: id }).then((r) => done(r.state), (e) => toast(errorMessage(e), "error"));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  if (error) return <ErrorNote error={error} />;
  if (isLoading || !data) return <Loading />;
  const remove = async () => {
    if (!(await confirm({ title: "Remove the payment method?", message: data.autopay ? "Invoices that are paid automatically will need to be paid by hand." : "You can add another one at any time.", confirmLabel: "Remove", danger: true }))) return;
    try {
      qc.setQueryData(["portal", "billing"], await api.del<PaymentSetup>("/portal/billing/method"));
      toast("Payment method removed");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const accepted = [data.methods.includes("card") && "cards", data.methods.includes("us_bank_account") && "bank accounts (ACH)"].filter(Boolean).join(" and ");

  return (
    <>
      <h1 className="mb-4 text-xl font-semibold text-ink-900">Payment method</h1>
      {!data.enabled ? (
        <Card><p className="py-6 text-center text-[13.5px] text-ink-500">Online payments are not available. Contact us to arrange payment.</p></Card>
      ) : (
        <div className="space-y-4">
          <Card title="Saved for payments" actions={data.autopay && data.saved ? <Badge tone="green" dot>Automatic payments on</Badge> : undefined}>
            {adding ? <AddMethod setup={data} onDone={done} onCancel={() => setAdding(false)} /> : (
              <div className="space-y-3">
                {data.saved ? (
                  <div className="flex items-center gap-3 rounded-lg border border-ink-200 px-3.5 py-3">
                    {data.saved.type === "ach" ? <Landmark className="size-5 text-ink-500" /> : <CreditCard className="size-5 text-ink-500" />}
                    <span className="flex-1 text-[14px] font-medium text-ink-900">{describe(data.saved)}</span>
                    <Button size="sm" icon={Trash2} onClick={() => void remove()}>Remove</Button>
                  </div>
                ) : (
                  <p className="text-[13.5px] text-ink-600">No payment method is saved. Save one to pay invoices faster, and so invoices set up for automatic payment are charged to it.</p>
                )}
                <p className="text-[12.5px] text-ink-500">We accept {accepted}. Card and bank details go directly to Stripe, our payment processor; we never see or store them.</p>
                {data.autopay && <p className="text-[12.5px] text-ink-500">Some of your invoices are paid automatically with the saved method when they are issued.</p>}
                <FeeNotice note={data.fee_note} />
                <Button variant="primary" onClick={() => setAdding(true)}>{data.saved ? "Replace payment method" : "Add a payment method"}</Button>
              </div>
            )}
          </Card>
        </div>
      )}
    </>
  );
}
