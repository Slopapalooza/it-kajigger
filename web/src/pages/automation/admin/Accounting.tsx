// Accounting sync: QuickBooks Online, Xero, or QuickBooks Desktop (Web Connector). Administrators only.
// Setup is a checklist: connect, read the accounting system's lists, map invoice lines, taxes, deposits, Stripe
// payouts, and purchases to its accounts and items, and match clients and vendors to its customers and vendors.
// Nothing is sent until every required step is done.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, BookOpenCheck, CheckCircle2, Circle, Download, KeyRound, Link2, RefreshCcw, RotateCcw, Unlink } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { Badge, Button, Card, cx, ErrorNote, Field, Input, Loading, PageHeader, Switch, Tabs, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage, type List } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { AdminOnly, CopyField, isJsonEqual, SaveBar, Segmented, useUnsavedGuard } from "../shared";
import {
  MappingPanel, MatchPanel, SYSTEM_NAMES, type CatalogSummary, type Checklist, type MapRow, type Provider, type Ref, type ReviewCounts,
} from "./AccountingParts";
import { companyNames } from "./companyNames";

type Settings = {
  provider: Provider; client_id: string; sandbox: boolean; xero_scopes: string; sync_from: string; auto_sync: boolean;
  sync_payments: boolean; sync_purchases: boolean; sync_payouts: boolean; new_customers: "create" | "wait"; new_vendors: "create" | "wait";
  us_sales_tax: boolean; map: Record<string, Ref>;
};
type Status = {
  settings: Settings; catalog: CatalogSummary; connected: boolean; has_client_secret: boolean; has_qbd_password: boolean; redirect_url: string; qbwc_url: string;
  counts: Record<string, number>; pending: number; sync_from: string; checklist: Checklist; mapping: MapRow[];
  billing: { card_enabled: boolean; ach_enabled: boolean; card_fee_enabled: boolean; stripe_configured: boolean };
  review: { client: ReviewCounts | null; vendor: ReviewCounts | null };
  connection: { company: string; connected_at: string | null; connected_by: string; last_pass_at: string | null; last_error: string; qbwc_at: string | null };
  company: { id: string; name: string } | null; // the company the links and mappings belong to
  new_company: NewCompany | null;
};
/** Another company than the one the links belong to: it connected, and nothing is sent to it until this is decided. */
type NewCompany = { id: string; name: string; found_at: string; found_by: string; can_keep: boolean };
type SyncRecord = {
  entity: string; local_id: number; status: string; external_id: string | null; external_number: string | null; error: string | null; warning: string | null;
  missing: string | null; attempts: number; next_try_at: string | null; updated_at: string; label: string | null; client_name: string | null;
};
type Tab = "setup" | "mapping" | "customers" | "vendors" | "records";

const PROVIDERS: { id: Provider; label: string; note: string }[] = [
  { id: "qbo", label: "QuickBooks Online", note: "Connects with your own Intuit developer app." },
  { id: "xero", label: "Xero", note: "Connects with your own Xero app." },
  { id: "qbd", label: "QuickBooks Desktop", note: "Through the QuickBooks Web Connector on the bookkeeping PC." },
  { id: "", label: "Off", note: "Nothing is sent." },
];
const ENTITY: Record<string, string> = {
  client: "Customer", vendor: "Vendor", invoice: "Invoice", payment: "Payment on", surcharge: "Card surcharge on", purchase: "Purchase",
  purchase_payment: "Bill payment for", payout: "Stripe payout",
};

function Page() {
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const [sp, setSp] = useSearchParams();
  const { data, error, isLoading } = useQuery({ queryKey: ["accounting"], queryFn: () => api.get<Status>("/accounting") });
  const [form, setForm] = useState<Settings | null>(null);
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [qbdPass, setQbdPass] = useState<string | null>(null);
  const [recordFilter, setRecordFilter] = useState<"failed" | "waiting" | "">("failed");
  const tab = (sp.get("tab") as Tab) || "setup";
  const focus = sp.get("focus") ?? ""; // "Fix it": the mapping key or client/vendor id to show
  const setTab = (t: string, show?: string) => setSp((p) => {
    const n = new URLSearchParams(p);
    if (t === "setup") n.delete("tab"); else n.set("tab", t);
    if (show) n.set("focus", show); else n.delete("focus");
    return n;
  }, { replace: true });
  const records = useQuery({
    queryKey: ["accounting", "records", recordFilter], enabled: !!data?.settings.provider,
    queryFn: () => api.get<List<SyncRecord>>("/accounting/records", recordFilter ? { status: recordFilter } : {}),
  });
  useEffect(() => { if (data && !form) setForm(data.settings); }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    const e = sp.get("error");
    if (sp.get("connected")) toast("Connected. The lists were read; map them next.");
    if (e) toast(e, "error");
    if (e || sp.get("connected")) setSp(sp.get("connected") ? { tab: "mapping" } : {}, { replace: true });
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading || !data || !form) return <Loading />;
  const set = (p: Partial<Settings>) => setForm({ ...form, ...p });
  const dirty = !isJsonEqual(form, data.settings) || secret !== "";
  const providerChanged = form.provider !== data.settings.provider;
  const apply = (s: Status) => { qc.setQueryData(["accounting"], s); setForm(s.settings); void qc.invalidateQueries({ queryKey: ["accounting"] }); };
  const run = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try { await fn(); } catch (e) { toast(errorMessage(e), "error"); } finally { setBusy(null); }
  };
  const save = () => run("save", async () => {
    apply(await api.put<Status>("/accounting", { ...form, client_secret: secret || undefined, company_id: data.company?.id }));
    setSecret("");
    toast("Accounting settings saved");
  });
  const connect = () => run("connect", async () => {
    const res = await api.post<{ url: string }>("/accounting/connect");
    window.location.href = res.url;
  });
  const disconnect = () => run("disconnect", async () => {
    if (!(await confirm({ title: `Disconnect ${SYSTEM_NAMES[form.provider]}?`, message: "Nothing more is sent until you connect again. What was sent, the mappings, and the links stay.", confirmLabel: "Disconnect", danger: true }))) return;
    apply(await api.post<Status>("/accounting/disconnect"));
  });
  const refresh = () => run("lists", async () => {
    apply(await api.post<Status>("/accounting/catalog/refresh"));
    toast(form.provider === "qbd" ? "The lists will be read on the next Web Connector run" : "Lists read");
  });
  const decide = (n: NewCompany, action: "new_links" | "same_company" | "cancel") => run(action, async () => {
    const names = companyNames(n, data.company, form.provider === "qbd");
    if (action === "new_links" && !(await confirm({
      title: `Start with new links for ${names.waiting}?`, confirmLabel: "Start with new links", danger: true,
      message: `The customer and vendor links, the mappings, and the list of what was sent${names.linked ? ` to ${names.linked}` : ""} are removed here and cannot be brought back. Nothing changes in the accounting system, and clients and vendors you skipped stay skipped. Then map and link again, and confirm the first date to send, so nothing that is already in the books of ${names.waiting} is sent again.`,
    }))) return;
    const s = await api.post<Status>("/accounting/company", { id: n.id, action });
    if (action === "cancel") {
      qc.setQueryData(["accounting"], s);
      toast(`${names.waiting} was not connected`);
      return;
    }
    apply(s);
    toast(action === "same_company" ? `Connected to ${names.waiting} with the links you have`
      : form.provider === "qbd" ? `The lists of ${names.waiting} will be read on the next Web Connector run` : `Connected to ${names.waiting}. Map its accounts next.`);
  });
  const apiSystem = form.provider === "qbo" || form.provider === "xero";
  const system = SYSTEM_NAMES[form.provider];
  const ck = data.checklist;
  const left = ck.items.filter((i) => i.required && !i.done).length;
  const active = !!form.provider && !providerChanged;
  const tabs = [
    { id: "setup", label: "Setup", count: left || null },
    ...(active ? [
      { id: "mapping", label: "Mapping", count: data.mapping.filter((r) => r.required && !data.settings.map[r.key]?.id).length || null },
      { id: "customers", label: "Customers", count: data.review.client?.likely || null },
      ...(data.settings.sync_purchases ? [{ id: "vendors", label: "Vendors", count: data.review.vendor?.likely || null }] : []),
      { id: "records", label: "Records", count: (data.counts.failed ?? 0) + (data.counts.waiting ?? 0) || null },
    ] : []),
  ];

  return (
    <>
      <UnsavedGuard dirty={dirty} />
      <PageHeader icon={BookOpenCheck} title="Accounting" subtitle="One-way sync of invoices, payments, purchases, and Stripe payouts to your accounting system." />
      {active && data.new_company && (
        <CompanyNotice company={data.new_company} linked={data.company} desktop={form.provider === "qbd"} connected={data.connected} busy={busy}
          onDecide={(action) => void decide(data.new_company!, action)} />
      )}
      {active && !ck.ready && tab !== "setup" && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-300 bg-amber-50 px-4 py-2.5 text-[13px] text-amber-900">
          <span className="flex items-center gap-2"><AlertTriangle className="size-4" />Syncing is paused until the setup checklist is done ({left} left).</span>
          <Button size="sm" onClick={() => setTab("setup")}>Open the checklist</Button>
        </div>
      )}
      <Tabs value={active ? tab : "setup"} onChange={(t) => setTab(t)} tabs={tabs} />

      {(tab === "setup" || !active) && (
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_400px]">
          <div className="min-w-0 space-y-4">
            <Card title="Accounting system">
              <div className="grid gap-2 sm:grid-cols-2">
                {PROVIDERS.map((p) => (
                  <button key={p.id || "off"} type="button" onClick={() => set({ provider: p.id })}
                    className={cx("rounded-lg border p-3 text-left transition-colors", form.provider === p.id ? "border-brand-500 bg-brand-50/60" : "border-ink-200 hover:border-brand-300")}>
                    <div className="text-[13.5px] font-medium text-ink-900">{p.label}</div>
                    <div className="text-[12px] text-ink-500">{p.note}</div>
                  </button>
                ))}
              </div>
              {providerChanged && data.settings.provider && <p className="mt-3 text-[12.5px] text-amber-700">Saving switches systems: the connection and mappings start over. What was sent to {SYSTEM_NAMES[data.settings.provider]} stays recorded.</p>}
            </Card>

            {apiSystem && (
              <Card title="Connection" actions={data.connected && !providerChanged ? <Badge tone="green" dot>Connected</Badge> : <Badge dot>Not connected</Badge>}>
                <div className="space-y-3.5">
                  <div className="grid gap-3.5 sm:grid-cols-2">
                    <Field label="Client ID"><Input value={form.client_id} onChange={(e) => set({ client_id: e.target.value })} /></Field>
                    <Field label="Client secret" hint={data.has_client_secret ? "Stored. Enter a new one to replace it." : undefined}>
                      <Input type="password" autoComplete="new-password" value={secret} placeholder={data.has_client_secret ? "••••••••" : ""} onChange={(e) => setSecret(e.target.value)} />
                    </Field>
                  </div>
                  <CopyField label="Redirect URI to register in the app" value={data.redirect_url} />
                  {form.provider === "qbo" && <Switch checked={form.sandbox} onChange={(sandbox) => set({ sandbox })} label="Sandbox company (for testing)" />}
                  {form.provider === "xero" && (
                    <Field label="Scopes" hint="Apps created since March 2, 2026 need these granular scopes. Card surcharges and Stripe payouts need accounting.banktransactions. An older app can use accounting.transactions instead of accounting.invoices, accounting.payments, and accounting.banktransactions.">
                      <Input className="font-mono text-[12.5px]" value={form.xero_scopes} onChange={(e) => set({ xero_scopes: e.target.value })} />
                    </Field>
                  )}
                  {data.connected && !providerChanged && (
                    <p className="text-[13px] text-ink-600">
                      <span className="font-medium text-ink-900">{data.connection.company}</span>
                      {data.connection.connected_at && <> · connected by {data.connection.connected_by} on {fmtDateTime(data.connection.connected_at)}</>}
                    </p>
                  )}
                  {data.connection.last_error && !providerChanged && <ErrorNote error={new Error(data.connection.last_error)} />}
                  <div className="flex flex-wrap gap-2">
                    <Button icon={Link2} disabled={dirty} loading={busy === "connect"} onClick={() => void connect()}>{data.connected ? "Connect again" : `Connect to ${system}`}</Button>
                    {data.connected && <Button icon={Unlink} disabled={dirty} onClick={() => void disconnect()}>Disconnect</Button>}
                    {dirty && <span className="self-center text-[12.5px] text-ink-500">Save first.</span>}
                  </div>
                </div>
              </Card>
            )}

            {form.provider === "qbd" && (
              <Card title="QuickBooks Web Connector" actions={data.connection.qbwc_at ? <Badge tone="green" dot>Last run {fmtDateTime(data.connection.qbwc_at)}</Badge> : <Badge dot>Never run</Badge>}>
                <div className="space-y-3 text-[13px] text-ink-600">
                  <p>On the PC with QuickBooks: open the Web Connector, choose <span className="font-medium">Add an application</span>, and load the file below. Enter the password when the Web Connector asks, and leave QuickBooks open with the company file. The Web Connector needs this server's address over HTTPS.</p>
                  {data.company && !providerChanged && <p>Company file: <span className="font-medium break-all text-ink-900">{data.company.id}</span></p>}
                  <CopyField label="Service address" value={data.qbwc_url} />
                  {qbdPass && <CopyField label="Password (shown once)" value={qbdPass} />}
                  <div className="flex flex-wrap gap-2">
                    <a href="/api/v1/accounting/qbd/app.qwc"><Button icon={Download} disabled={providerChanged}>Download the .qwc file</Button></a>
                    <Button icon={KeyRound} disabled={providerChanged} onClick={() => void run("pass", async () => {
                      if (data.has_qbd_password && !(await confirm({ title: "Make a new password?", message: "The Web Connector stops working until you enter the new one.", confirmLabel: "Make a new password" }))) return;
                      const res = await api.post<{ password: string }>("/accounting/qbd/password");
                      setQbdPass(res.password);
                      void qc.invalidateQueries({ queryKey: ["accounting"] });
                    })}>{data.has_qbd_password ? "Make a new password" : "Make the password"}</Button>
                  </div>
                  <p className="text-[12.5px] text-ink-500">The first run reads the lists. Changes to invoices and purchases after they reach QuickBooks Desktop are not sent; voids are.</p>
                </div>
              </Card>
            )}

            {active && (
              <Card title="What to send">
                <div className="space-y-3.5">
                  <Field label="First date to send" hint="Invoices, payments, purchases, and payouts dated before it are never sent, so what is already in the books is not entered twice. Pick the day after the last one entered by hand.">
                    <Input type="date" className="max-w-xs" value={form.sync_from || data.sync_from} onChange={(e) => set({ sync_from: e.target.value })} />
                  </Field>
                  {apiSystem && <Switch checked={form.auto_sync} onChange={(auto_sync) => set({ auto_sync })} label="Send automatically every few minutes" />}
                  <Switch checked={form.sync_payments} onChange={(sync_payments) => set({ sync_payments })} label="Payments, applied to their invoices (and card surcharges collected with them)" />
                  <Switch checked={form.sync_purchases} onChange={(sync_purchases) => set({ sync_purchases })} label="Purchases as bills from their vendors, and bill payments when they are paid" />
                  <Switch checked={form.sync_payouts} onChange={(sync_payouts) => set({ sync_payouts })} label="Stripe payouts: clearing account to bank, less Stripe's fees" />
                  {form.provider === "qbo" && <Switch checked={form.us_sales_tax} onChange={(us_sales_tax) => set({ us_sales_tax })} label="US sales tax (lines are taxable or not; turn off for companies outside the US)" />}
                  <RuleField label="Clients with no link yet" value={form.new_customers} onChange={(new_customers) => set({ new_customers })} theirs="customer" system={system} />
                  {form.sync_purchases && <RuleField label="Vendors with no link yet" value={form.new_vendors} onChange={(new_vendors) => set({ new_vendors })} theirs="vendor" system={system} />}
                </div>
              </Card>
            )}
          </div>

          {active && (
            <div className="space-y-4">
              <ChecklistCard checklist={ck} onOpen={setTab} />
              <SyncCard data={data} apiSystem={apiSystem} dirty={dirty} busy={busy === "sync"} onSync={() => void run("sync", async () => {
                const st = await api.post<Record<string, number>>("/accounting/sync");
                const parts = [["invoices", "invoices"], ["payments", "payments"], ["surcharges", "surcharges"], ["purchases", "purchases"], ["bill_payments", "bill payments"], ["payouts", "payouts"], ["voids", "voids"]]
                  .filter(([k]) => st[k]).map(([k, l]) => `${st[k]} ${l}`);
                toast(`Sent ${parts.join(", ") || "nothing new"}${st.failed ? `; ${st.failed} failed` : ""}`, st.failed ? "error" : undefined);
                void qc.invalidateQueries({ queryKey: ["accounting"] });
              })} />
            </div>
          )}
        </div>
      )}

      {active && tab === "mapping" && (
        <MappingPanel provider={form.provider} rows={data.mapping} value={form.map} onChange={(map) => set({ map })} catalog={data.catalog}
          connected={data.connected} busy={busy === "lists"} onRefresh={() => void refresh()} syncPurchases={form.sync_purchases} syncPayouts={form.sync_payouts} focus={focus} />
      )}
      {active && tab === "customers" && <MatchPanel key={focus} kind="client" provider={form.provider} onOpenSetup={() => setTab("setup")} focus={focus} />}
      {active && tab === "vendors" && <MatchPanel key={focus} kind="vendor" provider={form.provider} onOpenSetup={() => setTab("setup")} focus={focus} />}
      {active && tab === "records" && (
        <Card title="Records" pad={false} actions={
          <span className="flex items-center gap-2">
            <Segmented value={recordFilter} onChange={setRecordFilter} label="Show" options={[{ value: "failed", label: "Needs attention" }, { value: "waiting", label: "Waiting for setup" }, { value: "", label: "All" }]} />
            {(data.counts.failed ?? 0) + (data.counts.waiting ?? 0) > 0 && <Button size="sm" icon={RotateCcw} onClick={() => void run("retry", async () => { await api.post("/accounting/retry"); toast("Failed records will be tried on the next pass"); void qc.invalidateQueries({ queryKey: ["accounting"] }); })}>Retry all</Button>}
          </span>
        }>
          {records.isLoading ? <Loading /> : (records.data?.items.length ?? 0) === 0 ? (
            <p className="px-4 py-6 text-center text-[13px] text-ink-500">{recordFilter ? "Nothing here." : "Nothing sent yet."}</p>
          ) : (
            <ul className="divide-y divide-ink-100">
              {records.data!.items.map((r) => {
                const fix = r.missing?.startsWith("link:client") ? "customers" : r.missing?.startsWith("link:vendor") ? "vendors" : r.missing ? "mapping" : null;
                return (
                  <li key={r.entity + r.local_id} className="px-4 py-2.5 text-[13px]">
                    <div className="flex items-center justify-between gap-2">
                      <span className="min-w-0 truncate"><span className="text-ink-500">{ENTITY[r.entity] ?? r.entity}</span>{" "}
                        <span className="font-medium text-ink-900">{r.label ?? `#${r.local_id}`}</span>{r.client_name && <span className="text-ink-500"> · {r.client_name}</span>}</span>
                      <Badge tone={r.status === "failed" ? (r.missing ? "yellow" : "red") : r.status === "voided" ? "gray" : "green"}>
                        {r.status === "synced" ? "Sent" : r.status === "voided" ? "Voided" : r.missing ? "Waiting" : "Failed"}
                      </Badge>
                    </div>
                    {r.error && r.status === "failed" && <p className={cx("mt-0.5 text-[12.5px]", r.missing ? "text-amber-800" : "text-red-700")}>{r.error}</p>}
                    {r.warning && <p className="mt-0.5 text-[12.5px] text-amber-700">{r.warning}</p>}
                    {r.status === "failed" && (
                      <div className="mt-0.5 flex items-center gap-2 text-[12px] text-ink-400">
                        {r.missing ? "Tried again as soon as it is fixed" : r.next_try_at ? `Next try ${fmtDateTime(r.next_try_at)}` : "Waiting for Retry"}
                        {fix && <button type="button" className="font-medium text-brand-700 hover:underline" onClick={() => setTab(fix, fix === "mapping" ? r.missing! : r.missing!.split(":")[2])}>Fix it</button>}
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </Card>
      )}
      <SaveBar dirty={dirty} saving={busy === "save"} onSave={() => void save()} onDiscard={() => { setForm(data.settings); setSecret(""); }} saveLabel="Save accounting settings" />
    </>
  );
}

/** Asks what to do with a company that is not the one the links and mappings belong to. */
function CompanyNotice({ company, linked, desktop, connected, busy, onDecide }: {
  company: NewCompany; linked: Status["company"]; desktop: boolean; connected: boolean; busy: string | null; onDecide: (action: "new_links" | "same_company" | "cancel") => void;
}) {
  const names = companyNames(company, linked, desktop);
  return (
    <div className="mb-4 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-[13px] text-amber-900" role="alert">
      <p className="flex items-center gap-2 font-medium"><AlertTriangle className="size-4 shrink-0" />
        {!linked ? `Is ${names.waiting} the company your links and mappings belong to?`
          : !desktop ? `${names.waiting} is not ${names.linked}, the company your links and mappings belong to`
            : names.sameName ? `QuickBooks has ${company.name} open by another path` : "QuickBooks has another company file open"}
      </p>
      {desktop && linked && (
        <dl className="mt-1.5 grid gap-x-3 gap-y-0.5 sm:grid-cols-[auto_minmax(0,1fr)]">
          <dt>Open now</dt><dd className="font-medium break-all">{names.waiting}</dd>
          <dt>Your links and mappings belong to</dt><dd className="font-medium break-all">{names.linked}</dd>
        </dl>
      )}
      <p className="mt-1.5">
        {linked ? "" : "The earlier company was disconnected before its ID was kept. "}
        Customers and accounts have other IDs in another company, so nothing is sent to {desktop ? "this file" : names.waiting} until you decide.
        {!desktop ? (linked && connected ? ` ${names.linked} stays connected until then.` : "")
          : names.sameName ? " If it is the same file, reached by a mapped drive, a share, or from another PC, keep the links. If it is a copy, open the original again."
            : " To go on with the file your links belong to, open it in QuickBooks again. If this is the same company and the file was moved or renamed, keep the links."}
      </p>
      <div className="mt-2.5 flex flex-wrap gap-2">
        {company.can_keep && <Button size="sm" disabled={!!busy} loading={busy === "same_company"} onClick={() => onDecide("same_company")}>It is the same company, keep the links</Button>}
        <Button size="sm" disabled={!!busy} loading={busy === "new_links"} onClick={() => onDecide("new_links")}>Start with new links</Button>
        <Button size="sm" variant="ghost" disabled={!!busy} loading={busy === "cancel"} onClick={() => onDecide("cancel")}>Cancel</Button>
      </div>
    </div>
  );
}

/** Warns before leaving with unsaved changes. A component, so the hook runs while the page still shows loading states. */
function UnsavedGuard({ dirty }: { dirty: boolean }) {
  useUnsavedGuard(dirty);
  return null;
}

function RuleField({ label, value, onChange, theirs, system }: { label: string; value: "create" | "wait"; onChange: (v: "create" | "wait") => void; theirs: string; system: string }) {
  return (
    <Field label={label} hint={value === "create"
      ? `An exact match (same tax ID or name) is linked by itself; a likely match waits for you under ${theirs === "customer" ? "Customers" : "Vendors"}; anything else becomes a new ${system} ${theirs}.`
      : `Nothing is sent for it until you link it, choose Create new, or skip it.`}>
      <Segmented value={value} onChange={onChange} label={label} options={[{ value: "create", label: "Create unless a match exists" }, { value: "wait", label: "Wait for a link" }]} />
    </Field>
  );
}

function ChecklistCard({ checklist, onOpen }: { checklist: Checklist; onOpen: (tab: string) => void }) {
  return (
    <Card title="Setup checklist" actions={checklist.ready ? <Badge tone="green" dot>Ready to sync</Badge> : <Badge tone="yellow" dot>Syncing paused</Badge>}>
      <ul className="space-y-2.5">
        {checklist.items.map((it) => (
          <li key={it.key} className="flex items-start gap-2.5">
            {it.done ? <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-emerald-600" /> : it.required ? <Circle className="mt-0.5 size-4 shrink-0 text-amber-500" /> : <Circle className="mt-0.5 size-4 shrink-0 text-ink-300" />}
            <div className="min-w-0 flex-1">
              <div className="flex items-start justify-between gap-2">
                <span className={cx("text-[13px]", it.done ? "text-ink-600" : "font-medium text-ink-900")}>{it.label}{!it.required && !it.done && <span className="font-normal text-ink-400"> (recommended)</span>}</span>
                {!it.done && it.tab.startsWith("/") && <Link to={it.tab} className="shrink-0 text-[12px] font-medium text-brand-700 hover:underline">Open</Link>}
                {!it.done && it.tab !== "setup" && !it.tab.startsWith("/") && <button type="button" className="shrink-0 text-[12px] font-medium text-brand-700 hover:underline" onClick={() => onOpen(it.tab)}>Open</button>}
              </div>
              {it.detail && <p className="text-[12px] text-ink-500">{it.detail}</p>}
            </div>
          </li>
        ))}
      </ul>
      {!checklist.ready && <p className="mt-3 border-t border-ink-100 pt-2.5 text-[12px] text-ink-500">Syncing starts once every step not marked recommended is done.</p>}
    </Card>
  );
}

function SyncCard({ data, apiSystem, dirty, busy, onSync }: { data: Status; apiSystem: boolean; dirty: boolean; busy: boolean; onSync: () => void }) {
  return (
    <Card title="Sync" help="Pending: ready to send. Sent: in the accounting system. Waiting: needs a mapping or a customer or vendor link first. Failed: the accounting system refused it; see Records." actions={apiSystem && <Button size="sm" variant="primary" icon={RefreshCcw} disabled={!data.connected || dirty || !data.checklist.ready} loading={busy} onClick={onSync}>Sync now</Button>}>
      <div className="grid grid-cols-4 gap-2 text-center">
        {([["Pending", data.pending, "gray"], ["Sent", (data.counts.synced ?? 0) + (data.counts.voided ?? 0), "gray"], ["Waiting", data.counts.waiting ?? 0, "yellow"], ["Failed", data.counts.failed ?? 0, "red"]] as const).map(([label, n, tone]) => (
          <div key={label} className="rounded-lg border border-ink-200 px-2 py-2">
            <div className={cx("text-lg font-semibold tabular-nums", n > 0 && tone === "red" ? "text-red-700" : n > 0 && tone === "yellow" ? "text-amber-700" : "text-ink-900")}>{n}</div>
            <div className="text-[12px] text-ink-500">{label}</div>
          </div>
        ))}
      </div>
      {data.connection.last_pass_at && <p className="mt-2 text-[12px] text-ink-500">Last pass {fmtDateTime(data.connection.last_pass_at)}</p>}
    </Card>
  );
}

export default function Accounting() {
  return <AdminOnly><Page /></AdminOnly>;
}
