// Administration > Settings > Mode: MSP mode (client companies) or single company mode (one organization's own IT).
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Building, Building2, Check } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Badge, Button, Card, cx, ErrorNote, Loading, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";

type ModeView = {
  mode: "msp" | "single";
  company_client_id: number;
  company_name: string | null;
  active_clients: number;
  billing_records: number;
};

/** What each mode shows, for the two cards. */
const MODES: { id: ModeView["mode"]; title: string; icon: typeof Building; blurb: string; items: string[] }[] = [
  {
    id: "single", title: "Single company", icon: Building,
    blurb: "For an internal IT team supporting its own organization. Everything belongs to the one company.",
    items: [
      "No client switcher or client columns",
      "Invoicing, quotes, agreements, payments, products, and accounting sync are hidden",
      "The portal is an employee self-service portal",
      "Tickets, time, projects, devices, automation, documentation, purchasing, and NetBox work as usual",
    ],
  },
  {
    id: "msp", title: "MSP (client companies)", icon: Building2,
    blurb: "For a managed service provider supporting many client companies and billing them.",
    items: ["Clients, client switching, and per-client settings", "Billing: invoices, quotes, agreements, recurring, payments, products", "Accounting sync and the client portal's billing pages"],
  },
];

export function ModeTab() {
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const { data, error: loadError, isLoading } = useQuery({ queryKey: ["settings", "mode"], queryFn: () => api.get<ModeView>("/settings/mode") });
  if (isLoading) return <Loading />;
  if (loadError || !data) return <ErrorNote error={loadError} />;

  const blocked = data.mode === "msp" && data.active_clients > 1;
  const switchTo = async (mode: ModeView["mode"]) => {
    const toSingle = mode === "single";
    const message: ReactNode = toSingle ? (
      <div className="space-y-2">
        <p>
          {data.active_clients === 1
            ? <>The one client, <strong>{data.company_name}</strong>, becomes the company. Everything stays where it is.</>
            : <>A company record is created from the company name under the Company tab.</>}
        </p>
        <p>Client management, billing, and accounting sync are hidden, and recurring invoices, automatic billing, and accounting sync stop running.</p>
        {data.billing_records > 0 && (
          <p>The {data.billing_records} existing billing records (invoices, quotes, agreements, recurring invoices) are kept, and come back when you switch to MSP mode.</p>
        )}
      </div>
    ) : (
      <div className="space-y-2">
        <p>{data.company_name ? <><strong>{data.company_name}</strong> becomes your first client.</> : "Your company becomes your first client."} Nothing in the data changes.</p>
        <p>Clients, billing, and accounting come back. Recurring invoices and agreements that came due while billing was off are billed on the next run, so check them under Billing first.</p>
      </div>
    );
    const ok = await confirm({ title: toSingle ? "Switch to single company mode?" : "Switch to MSP mode?", message, confirmLabel: "Switch" });
    if (!ok) return;
    setBusy(true);
    setError(null);
    try {
      await api.put("/settings/mode", { mode });
      // The whole UI depends on the mode: reload what was cached under the old one.
      await qc.invalidateQueries();
      toast(toSingle ? "Switched to single company mode" : "Switched to MSP mode");
    } catch (err) {
      setError(err);
      toast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <Card title="How this server is used">
        <p className="mb-4 text-[13.5px] text-ink-600">
          The mode only changes what is shown and which features run. Switching never deletes anything, and you can switch back at any time.
        </p>
        <div className="grid gap-3 lg:grid-cols-2">
          {MODES.map((m) => {
            const current = data.mode === m.id;
            return (
              <div key={m.id} className={cx("flex flex-col rounded-xl border p-4", current ? "border-brand-300 bg-brand-50/40" : "border-ink-200")}>
                <div className="flex items-center gap-2">
                  <m.icon className="size-5 text-ink-500" />
                  <h3 className="flex-1 font-semibold text-ink-900">{m.title}</h3>
                  {current && <Badge tone="blue" dot>Current mode</Badge>}
                </div>
                <p className="mt-1.5 text-[13px] text-ink-600">{m.blurb}</p>
                <ul className="mt-3 flex-1 space-y-1.5 text-[13px] text-ink-700">
                  {m.items.map((it) => (
                    <li key={it} className="flex gap-2"><Check className="mt-0.5 size-3.5 shrink-0 text-brand-600" />{it}</li>
                  ))}
                </ul>
                {current && m.id === "single" && data.company_name && (
                  <p className="mt-3 text-[13px] text-ink-500">The company: <strong className="text-ink-800">{data.company_name}</strong></p>
                )}
                {!current && (
                  <div className="mt-4">
                    {m.id === "single" && blocked ? (
                      <p className="text-[13px] text-amber-800">
                        There are {data.active_clients} active clients. Single company mode needs exactly one: archive the others under Clients first.
                      </p>
                    ) : (
                      <Button variant="primary" loading={busy} onClick={() => void switchTo(m.id)}>Switch to {m.id === "single" ? "single company" : "MSP"} mode</Button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
        <ErrorNote error={error} className="mt-3" />
      </Card>
    </div>
  );
}
