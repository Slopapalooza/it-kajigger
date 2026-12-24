// Client portal settings. Administrators only. In single company mode it is the employee self-service portal, without
// invoices, quotes, or payments (the server turns those off whatever is saved here).
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, Globe } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge, Button, Card, ErrorNote, Field, Input, Loading, PageHeader, Switch, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage } from "@/lib/api";
import { Link } from "react-router";
import { useMode } from "@/lib/scope";
import { useBillingSettings } from "@/pages/billing/common";
import { AdminOnly, CopyField, isJsonEqual, useUnsavedGuard } from "../shared";

type Settings = { enabled: boolean; title: string; welcome: string; new_tickets: boolean; show_invoices: boolean; payment_methods: boolean; show_quotes: boolean; show_articles: boolean };
const defaults: Settings = { enabled: false, title: "", welcome: "", new_tickets: true, show_invoices: true, payment_methods: true, show_quotes: true, show_articles: true };

const MANAGER_HELP = "Portal managers are contacts whose \"Sees in the portal\" is set to all of the client's requests, invoices, and quotes.";

function Page() {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const { data, error, isLoading } = useQuery({ queryKey: ["settings", "portal"], queryFn: () => api.get<Partial<Settings>>("/settings/portal") });
  const billing = useBillingSettings();
  const { single } = useMode();
  const name = single ? "Self-service portal" : "Client portal";
  const saved = { ...defaults, ...(data ?? {}) };
  const [form, setForm] = useState<Settings | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (data && !form) setForm({ ...defaults, ...data }); }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const dirty = !!form && !isJsonEqual(form, saved);
  useUnsavedGuard(dirty);
  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading || !form) return <Loading />;
  const set = (p: Partial<Settings>) => setForm({ ...form, ...p });
  const url = `${window.location.origin}/portal`;
  const save = async () => {
    setBusy(true);
    try {
      const next = await api.put<Settings>("/settings/portal", form);
      qc.setQueryData(["settings", "portal"], next);
      setForm({ ...defaults, ...next });
      toast(`${name} settings saved`);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <PageHeader icon={Globe} title={name} />
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_340px]">
        <Card title="Portal" actions={saved.enabled ? <Badge tone="green" dot>Open</Badge> : <Badge dot>Closed</Badge>}>
          <div className="space-y-4">
            <Switch checked={form.enabled} onChange={(enabled) => set({ enabled })} label="Open the portal" />
            <div className="grid gap-3.5 sm:grid-cols-2">
              <Field label="Title" hint="Leave empty for your company name followed by “support”."><Input value={form.title} onChange={(e) => set({ title: e.target.value })} /></Field>
              <Field label="Welcome text" hint="On the sign-in page."><Textarea rows={2} value={form.welcome} onChange={(e) => set({ welcome: e.target.value })} /></Field>
            </div>
            <div className="grid justify-items-start gap-2.5 rounded-lg border border-ink-200 p-3.5">
              <Switch checked={form.new_tickets} onChange={(new_tickets) => set({ new_tickets })} label={single ? "People can open new requests" : "Contacts can open new requests"} />
              {!single && <>
              <Switch checked={form.show_invoices} onChange={(show_invoices) => set({ show_invoices })} label="Show invoices to portal managers and billing contacts" help={MANAGER_HELP} />
              <Switch checked={form.payment_methods && form.show_invoices} disabled={!form.show_invoices} onChange={(payment_methods) => set({ payment_methods })}
                label="Let those contacts save a card or bank account (ACH) to pay invoices" />
              {form.payment_methods && form.show_invoices && billing.data && (!billing.data.stripe_configured || (!billing.data.card_enabled && !billing.data.ach_enabled)) && (
                <p className="ml-12 rounded-md bg-amber-50 px-2.5 py-1.5 text-[12.5px] text-amber-900">
                  {billing.data.stripe_configured ? "Cards and bank payments are both turned off" : "Stripe is not set up"}, so clients don't see the Payment method page yet.{" "}
                  <Link to="/admin/billing/receivables" className="font-medium underline">Set up online payments under Administration › Receivables settings</Link>.
                </p>
              )}
              <Switch checked={form.show_quotes} onChange={(show_quotes) => set({ show_quotes })} label="Show quotes to portal managers and billing contacts" help={MANAGER_HELP} />
              </>}
              <Switch checked={form.show_articles} onChange={(show_articles) => set({ show_articles })} label="Show the knowledge base articles shared in the portal" />
            </div>
            <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
              {dirty && <Button onClick={() => setForm(saved)}>Discard</Button>}
              <Button variant="primary" disabled={!dirty} loading={busy} onClick={() => void save()}>Save</Button>
            </div>
          </div>
        </Card>
        <div className="space-y-4">
          <Card title="Give access">
            <div className="space-y-3 text-[13px] text-ink-600">
              <CopyField label="Portal address" value={url} />
              {single ? (
                <p>On a person under Documentation › People, choose <span className="font-medium">Invite to the client portal</span>. They get a sign-in link by email and can set a password later.</p>
              ) : (
                <p>On a contact, choose <span className="font-medium">Invite to the client portal</span>. They get a sign-in link by email and can set a password later. A contact who sees "all of the client's requests" also sees its invoices and quotes.</p>
              )}
              <p>Share an article from its page with <span className="font-medium">Share in the client portal</span>.</p>
              <a href={url} target="_blank" rel="noreferrer"><Button icon={ExternalLink}>Open the portal</Button></a>
            </div>
          </Card>
        </div>
      </div>
    </>
  );
}

export default function ClientPortal() {
  return <AdminOnly><Page /></AdminOnly>;
}
