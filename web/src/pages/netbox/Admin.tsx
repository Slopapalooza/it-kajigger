// Page: NetBox integration settings at /admin/netbox (administrators). Connection, tenant mapping, and tenant sync.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, AppWindow, ArrowDownToLine, ArrowUpFromLine, CheckCircle2, ExternalLink, Link2, Link2Off, Plug, Plus, RefreshCw, ShieldAlert, XCircle } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { SearchInput } from "@/components/table";
import { Badge, Button, Card, EmptyState, ErrorNote, Field, Input, Loading, Modal, PageHeader, Spinner, Switch, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { useIsAdmin, useInvalidate, useMode, type Client } from "@/lib/scope";
import { Picker, TenantSelect, type Option, type RelationValue } from "./RelationSelect";
import { useLinkRefresh, useNbConfig, useTenants, type NbConfig, type Tenant } from "./registry";
import { useUnlink } from "./TenantLinker";

type TestResult = { ok: boolean; netbox_version?: string; error?: string; warning?: string };
type SyncItem = { client_id?: number; client_name?: string; tenant_id?: number; tenant_name?: string };
type SyncResult = {
  linked: SyncItem[]; clients_created: SyncItem[]; tenants_created: SyncItem[]; refreshed: number; stale_links: SyncItem[]; errors: string[];
  unlinked_clients: number; unlinked_tenants: number;
};

// ---------------------------------------------------------------- connection

/** Scheme, host, and port of an address, with the default port filled in; "" when it does not parse. */
function origin(address: string): string {
  try {
    const u = new URL(address);
    return `${u.protocol}//${u.hostname.toLowerCase()}:${u.port || (u.protocol === "https:" ? "443" : "80")}`;
  } catch {
    return "";
  }
}

function ConnectionCard({ config }: { config: NbConfig }) {
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const [url, setUrl] = useState(config.url);
  const [token, setToken] = useState("");
  const [verifyTls, setVerifyTls] = useState(config.verify_tls);
  const [publicUrl, setPublicUrl] = useState(config.public_url);
  const [saving, setSaving] = useState(false);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [test, setTest] = useState<(TestResult & { unsaved: boolean }) | null>(null);
  const [warning, setWarning] = useState(""); // from the last test or save: a NetBox that is too old

  useEffect(() => {
    setUrl(config.url);
    setVerifyTls(config.verify_tls);
    setPublicUrl(config.public_url);
    setToken("");
  }, [config]);

  const dirty = url.trim() !== config.url || token !== "" || verifyTls !== config.verify_tls || publicUrl.trim() !== config.public_url;
  const connectionDirty = url.trim() !== config.url || token !== "" || verifyTls !== config.verify_tls;
  // The saved token is sent only to the address it was saved for: a new scheme, host, or port needs it again.
  const newHost = config.has_token && !!url.trim() && !!config.url && origin(url.trim()) !== origin(config.url);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!url.trim() && config.configured) {
      const ok = await confirm({
        title: "Remove the NetBox connection?",
        message: "Saving an empty address removes the connection and the stored API token. Client tenant links are kept.",
        confirmLabel: "Remove connection",
        danger: true,
      });
      if (!ok) return;
    }
    setSaving(true);
    setError(null);
    try {
      const saved = await api.put<NbConfig & { warning?: string }>("/netbox/config", { url: url.trim(), token: token || undefined, verify_tls: verifyTls, public_url: publicUrl.trim() });
      toast("NetBox settings saved");
      setTest(null);
      setWarning(saved.warning ?? "");
      invalidate("netbox-", "list");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setSaving(false);
    }
  };

  const runTest = async () => {
    setTesting(true);
    setTest(null);
    setWarning("");
    try {
      // Unsaved values are tried as typed; blank ones fall back to what is stored.
      const body = connectionDirty ? { url: url.trim() || undefined, token: token || undefined, verify_tls: verifyTls } : {};
      const res = await api.post<TestResult>("/netbox/test", body);
      setTest({ ...res, unsaved: connectionDirty });
      setWarning(res.warning ?? "");
    } catch (err) {
      setTest({ ok: false, error: errorMessage(err), unsaved: connectionDirty });
    } finally {
      setTesting(false);
    }
  };

  return (
    <Card title="Connection">
      <form onSubmit={save} className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
        <Field label="NetBox address" required hint="As the IT-Kajigger server reaches it." className="sm:col-span-2">
          <Input type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://netbox.example.com" autoComplete="off" />
        </Field>
        <Field
          label="API token"
          className="sm:col-span-2"
          hint={newHost && !token
            ? "The address points at a different server: enter the API token again. The saved token is sent only to the address it was saved for."
            : config.has_token ? "Saved tokens are never shown. Enter a new one only to replace it, or when the address moves to another server." : "A NetBox token with write access to the objects you manage here."}
        >
          <div className="flex items-center gap-2">
            <Input type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="new-password" placeholder={config.has_token ? "•••••••••••• (saved)" : "Paste the token"} />
            {config.has_token && <Badge tone={token ? "yellow" : "green"} dot>{token ? "Will be replaced" : "Saved"}</Badge>}
          </div>
        </Field>
        <Field label="Public address" hint="Empty: the address above." help='For "Open in NetBox" links, when browsers reach NetBox at another address than the IT-Kajigger server does.' className="sm:col-span-2">
          <Input type="url" value={publicUrl} onChange={(e) => setPublicUrl(e.target.value)} placeholder="https://netbox.example.com" autoComplete="off" />
        </Field>
        <div className="sm:col-span-2">
          <Switch checked={verifyTls} onChange={setVerifyTls} label="Verify the TLS certificate" />
          {!verifyTls && <p className="mt-1 text-xs text-amber-700">Certificate checks are off. Use this only for a NetBox with a self-signed certificate on a trusted network.</p>}
        </div>
        <ErrorNote className="sm:col-span-2" error={error} />
        {test && (
          <div className={`flex items-start gap-2 rounded-md border px-3 py-2 text-[13px] sm:col-span-2 ${test.ok ? "border-emerald-200 bg-emerald-50 text-emerald-800" : "border-red-200 bg-red-50 text-red-800"}`} role="status">
            {test.ok ? <CheckCircle2 className="mt-0.5 size-4 shrink-0" /> : <XCircle className="mt-0.5 size-4 shrink-0" />}
            <span>
              {test.ok
                ? <>Connected. NetBox version <strong className="font-semibold">{test.netbox_version || "unknown"}</strong>.</>
                : <>Connection failed: {test.error || "unknown error"}</>}
              {test.unsaved && <span className="block text-[12px] opacity-80">Tested with the values typed above, which are not saved yet.</span>}
            </span>
          </div>
        )}
        {warning && (
          <div className="flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900 sm:col-span-2" role="status">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span>{warning}</span>
          </div>
        )}
        <div className="flex items-center gap-2 sm:col-span-2">
          <Button variant="primary" type="submit" loading={saving} disabled={!dirty}>Save settings</Button>
          <Button icon={RefreshCw} loading={testing} onClick={() => void runTest()} disabled={!config.configured && !url.trim()}>Test connection</Button>
          {dirty && <span className="text-[12.5px] text-ink-500">Unsaved changes</span>}
        </div>
      </form>
    </Card>
  );
}

// ---------------------------------------------------------------- mapping

function useUnlinkedClients(enabled: boolean) {
  return useQuery({
    queryKey: ["netbox-unlinked-clients"],
    queryFn: async () => {
      const res = await api.get<List<Client>>("/clients/", { limit: 1000, sort: "name" });
      return res.items.filter((c) => !c.netbox_tenant_id && !c.archived_at);
    },
    enabled,
    staleTime: 15_000,
  });
}

/** Picks one of the clients that have no tenant yet. */
function ClientPicker({ clients, onPick, busy }: { clients: Client[]; onPick: (c: Client) => void; busy?: boolean }) {
  const [q, setQ] = useState("");
  const options = useMemo<Option[]>(() => {
    const needle = q.trim().toLowerCase();
    return clients.filter((c) => !needle || c.name.toLowerCase().includes(needle)).slice(0, 100).map((c) => ({ id: c.id, display: c.name }));
  }, [clients, q]);
  return (
    <Picker
      compact
      className="w-52"
      label={busy ? "Linking…" : null}
      placeholder={clients.length ? "Link to a client…" : "No clients without a tenant"}
      disabled={busy || clients.length === 0}
      ariaLabel="Link to a client"
      options={options}
      q={q}
      setQ={setQ}
      onPick={(o) => {
        const c = clients.find((x) => x.id === o.id);
        if (c) onPick(c);
      }}
      isSelected={() => false}
    />
  );
}

function UnlinkButton({ tenant }: { tenant: Tenant }) {
  const { unlink, busy } = useUnlink(tenant.client_id!);
  return <Button size="sm" icon={Link2Off} loading={busy} onClick={() => void unlink(tenant.name, tenant.client_name)}>Unlink</Button>;
}

function Mapping({ config }: { config: NbConfig }) {
  const { toast, confirm } = useFeedback();
  // Single company mode has one client, the company, and creates no others: tenants cannot be imported as clients.
  const { single } = useMode();
  const refresh = useLinkRefresh();
  const tenants = useTenants(config.configured);
  const clients = useUnlinkedClients(config.configured);
  const [q, setQ] = useState("");
  const [busyRow, setBusyRow] = useState<string | null>(null);
  const [picks, setPicks] = useState<Record<number, RelationValue | null>>({});
  const [sync, setSync] = useState<"match" | "import" | "export" | null>(null);
  const [syncBusy, setSyncBusy] = useState(false);
  const [result, setResult] = useState<SyncResult | null>(null);
  const [syncError, setSyncError] = useState<unknown>(null);

  const all = tenants.data?.items ?? [];
  const unlinkedClients = clients.data ?? [];
  const unlinkedTenants = all.filter((t) => t.client_id === null);
  const needle = q.trim().toLowerCase();
  const shown = all.filter((t) => !needle || t.name.toLowerCase().includes(needle) || t.slug.includes(needle) || (t.client_name ?? "").toLowerCase().includes(needle));

  // What a sync run would do, worked out from the same data the server uses: names match ignoring case.
  const plan = useMemo(() => {
    const free = new Map(unlinkedTenants.map((t) => [t.name.trim().toLowerCase(), t]));
    const pairs: { client: Client; tenant: Tenant }[] = [];
    const clientsLeft: Client[] = [];
    for (const c of unlinkedClients) {
      const t = free.get(c.name.trim().toLowerCase());
      if (t) {
        pairs.push({ client: c, tenant: t });
        free.delete(c.name.trim().toLowerCase());
      } else clientsLeft.push(c);
    }
    return { pairs, clientsLeft, tenantsLeft: [...free.values()] };
  }, [unlinkedTenants, unlinkedClients]); // eslint-disable-line react-hooks/exhaustive-deps

  const link = async (clientId: number, body: { tenant_id: number } | { create: true }, key: string) => {
    setBusyRow(key);
    try {
      const res = await api.post<{ created: boolean; tenant: { name: string } }>(`/clients/${clientId}/netbox/link`, body);
      toast(res.created ? `Created and linked tenant ${res.tenant.name}` : `Linked to tenant ${res.tenant.name}`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusyRow(null);
    }
  };

  const createTenant = async (c: Client) => {
    const existing = unlinkedTenants.find((t) => t.name.trim().toLowerCase() === c.name.trim().toLowerCase());
    const ok = await confirm({
      title: existing ? `Link ${c.name} to the existing tenant?` : `Create a tenant for ${c.name}?`,
      message: existing
        ? `NetBox already has an unlinked tenant named "${existing.name}". It will be linked to this client; nothing is created.`
        : `One tenant named "${c.name}" will be created in NetBox and linked to this client.`,
      confirmLabel: existing ? "Link tenant" : "Create tenant",
    });
    if (ok) await link(c.id, { create: true }, `c${c.id}`);
  };

  const runSync = async () => {
    setSyncBusy(true);
    setSyncError(null);
    try {
      const res = await api.post<SyncResult>("/netbox/sync-tenants", { import: sync === "import", export: sync === "export" });
      setResult(res);
      setSync(null);
      refresh();
    } catch (e) {
      setSyncError(new Error(errorMessage(e)));
    } finally {
      setSyncBusy(false);
    }
  };

  if (!config.configured) {
    return (
      <Card title="Tenant mapping" help={TENANT_HELP}>
        <EmptyState icon={Plug} title="Connect NetBox first">Save the NetBox address and an API token above. The tenant mapping appears here once the connection works.</EmptyState>
      </Card>
    );
  }

  const creates = sync === "import" ? plan.tenantsLeft.map((t) => t.name) : sync === "export" ? plan.clientsLeft.map((c) => c.name) : [];
  const nothingToDo = sync !== null && plan.pairs.length === 0 && creates.length === 0;

  return (
    <>
      <Card
        title="Tenant mapping"
        help={single ? "Optional with one company: NetBox pages show all of NetBox. A linked tenant's record counts show under Company settings." : TENANT_HELP}
        pad={false}
        actions={
          <>
            <Button size="sm" icon={Link2} onClick={() => setSync("match")}>Match by name</Button>
            {!single && <Button size="sm" icon={ArrowDownToLine} onClick={() => setSync("import")}>Import tenants as clients</Button>}
            {!single && <Button size="sm" icon={ArrowUpFromLine} onClick={() => setSync("export")}>Export clients as tenants</Button>}
          </>
        }
      >
        <div className="flex flex-wrap items-center gap-3 border-b border-ink-100 px-3 py-2.5">
          <SearchInput value={q} onChange={setQ} placeholder={single ? "Search tenants…" : "Search tenants or clients…"} />
          <span className="text-[13px] text-ink-500">
            {all.length} {all.length === 1 ? "tenant" : "tenants"} · {all.length - unlinkedTenants.length} linked · {unlinkedTenants.length} not linked
          </span>
          {(tenants.isFetching || clients.isFetching) && <Spinner className="size-4" />}
        </div>
        {tenants.isLoading ? (
          <Loading />
        ) : tenants.error ? (
          <div className="p-4"><ErrorNote error={tenants.error} /></div>
        ) : shown.length === 0 ? (
          <EmptyState icon={Plug} title={needle ? "No tenants match" : "NetBox has no tenants yet"}>
            {needle ? "Try a different search." : single ? "Create a tenant for the company below." : "Create a tenant for a client below, or export all clients as tenants."}
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                  <th className="px-3 py-2">NetBox tenant</th>
                  <th className="px-3 py-2">Records</th>
                  <th className="px-3 py-2">{single ? "Company" : "Client"}</th>
                  <th className="w-56 px-3 py-2" />
                </tr>
              </thead>
              <tbody>
                {shown.map((t) => (
                  <tr key={t.id} className="border-b border-ink-100 last:border-0">
                    <td className="px-3 py-2.5">
                      <div className="font-medium whitespace-nowrap text-ink-900">
                        {t.name}
                        {t.display_url && <a href={t.display_url} target="_blank" rel="noreferrer" aria-label={`Open ${t.name} in NetBox`} className="ml-1.5 inline-block align-[-2px] text-ink-400 hover:text-brand-700"><ExternalLink className="size-3.5" /></a>}
                      </div>
                      <div className="font-mono text-[12px] text-ink-500">{t.slug}</div>
                    </td>
                    <td className="px-3 py-2.5 text-[12.5px] text-ink-600">
                      {[["site", t.site_count], ["device", t.device_count], ["VM", t.virtualmachine_count], ["prefix", t.prefix_count, "prefixes"], ["IP", t.ipaddress_count]]
                        .filter(([, n]) => typeof n === "number" && n > 0)
                        .map(([word, n, many]) => `${n} ${n === 1 ? word : (many ?? word + "s")}`)
                        .join(" · ") || <span className="text-ink-400">Empty</span>}
                    </td>
                    <td className="px-3 py-2.5">
                      {t.client_id ? (
                        <span className="inline-flex items-center gap-2">
                          <Link to={`/c/${t.client_id}/netbox`} className="font-medium text-ink-900 hover:text-brand-700">{t.client_name}</Link>
                          {t.client_archived && <Badge tone="yellow">Archived</Badge>}
                        </span>
                      ) : (
                        <span className="text-[12.5px] text-ink-400">Not linked</span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 text-right">
                      {t.client_id
                        ? <UnlinkButton tenant={t} />
                        : <ClientPicker clients={unlinkedClients} busy={busyRow === `t${t.id}`} onPick={(c) => void link(c.id, { tenant_id: t.id }, `t${t.id}`)} />}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {!(single && unlinkedClients.length === 0) && <Card title={single ? "Company without a tenant" : "Clients without a tenant"} pad={false} className="mt-4">
        {clients.isLoading ? (
          <Loading />
        ) : clients.error ? (
          <div className="p-4"><ErrorNote error={clients.error} /></div>
        ) : unlinkedClients.length === 0 ? (
          <p className="flex items-center justify-center gap-2 py-8 text-[13px] text-ink-500"><CheckCircle2 className="size-4 text-emerald-500" /> Every active client is linked to a NetBox tenant.</p>
        ) : (
          <ul className="divide-y divide-ink-100">
            {unlinkedClients.map((c) => (
              <li key={c.id} className="flex flex-wrap items-center gap-2 px-3 py-2.5">
                <Link to={`/c/${c.id}`} className="min-w-40 flex-1 text-[13.5px] font-medium text-ink-900 hover:text-brand-700">{c.name}</Link>
                {unlinkedTenants.length > 0 && (
                  <>
                    <TenantSelect
                      compact
                      className="w-56"
                      onlyUnlinked
                      ariaLabel={`Tenant for ${c.name}`}
                      placeholder="Choose an unlinked tenant…"
                      value={picks[c.id] ?? null}
                      onChange={(v) => setPicks((cur) => ({ ...cur, [c.id]: v }))}
                    />
                    <Button size="sm" icon={Link2} disabled={!picks[c.id]} loading={busyRow === `l${c.id}`} onClick={() => void link(c.id, { tenant_id: picks[c.id]!.id }, `l${c.id}`)}>Link</Button>
                  </>
                )}
                <Button size="sm" icon={Plus} loading={busyRow === `c${c.id}`} onClick={() => void createTenant(c)}>Create tenant</Button>
              </li>
            ))}
          </ul>
        )}
      </Card>}

      <Modal
        open={sync !== null}
        onClose={() => setSync(null)}
        size="md"
        title={sync === "match" ? "Match clients and tenants by name" : sync === "import" ? "Import NetBox tenants as clients" : "Export clients as NetBox tenants"}
        footer={
          <>
            <Button onClick={() => setSync(null)}>Cancel</Button>
            <Button variant="primary" loading={syncBusy} disabled={nothingToDo} onClick={() => void runSync()}>
              {sync === "match" || creates.length === 0
                ? `Link ${plan.pairs.length}`
                : `Create ${creates.length} ${sync === "import" ? (creates.length === 1 ? "client" : "clients") : creates.length === 1 ? "tenant" : "tenants"}`}
            </Button>
          </>
        }
      >
        <div className="space-y-3 text-sm text-ink-700">
          {nothingToDo && <p className="rounded-md bg-ink-50 px-3 py-2 text-ink-600">There is nothing to do: no unlinked client and tenant share a name{sync === "import" ? ", and no tenant is left without a client" : sync === "export" ? ", and no client is left without a tenant" : ""}.</p>}
          <PlanList
            title={plan.pairs.length ? `${plan.pairs.length} ${plan.pairs.length === 1 ? "link" : "links"} will be made (same name, ignoring case). Nothing is created for these.` : sync === "match" ? "" : "No names match, so nothing is linked first."}
            items={plan.pairs.map((p) => `${p.client.name}  ↔  tenant ${p.tenant.name}`)}
          />
          {sync === "import" && (
            <PlanList
              title={creates.length ? `${creates.length} new ${creates.length === 1 ? "client" : "clients"} will be created in IT-Kajigger, one for each tenant that is still unlinked:` : "No clients will be created."}
              items={creates}
            />
          )}
          {sync === "export" && (
            <PlanList
              title={creates.length ? `${creates.length} new ${creates.length === 1 ? "tenant" : "tenants"} will be created in NetBox, one for each active client that is still unlinked:` : "No tenants will be created."}
              items={creates}
            />
          )}
          {sync === "match" && !nothingToDo && <p className="text-[13px] text-ink-500">Nothing is created in IT-Kajigger or in NetBox.</p>}
          <ErrorNote error={syncError} />
        </div>
      </Modal>

      <Modal open={!!result} onClose={() => setResult(null)} size="md" title="Sync finished" footer={<Button variant="primary" onClick={() => setResult(null)}>Done</Button>}>
        {result && (
          <div className="space-y-3 text-sm text-ink-700">
            <div className="grid grid-cols-3 gap-2 text-center">
              {([["Linked", result.linked.length], ["Clients created", result.clients_created.length], ["Tenants created", result.tenants_created.length]] as const).map(([label, n]) => (
                <div key={label} className="rounded-lg border border-ink-200 px-2 py-2.5">
                  <div className="text-xl font-semibold text-ink-900 tabular-nums">{n}</div>
                  <div className="text-[12px] text-ink-500">{label}</div>
                </div>
              ))}
            </div>
            <PlanList title={result.linked.length ? "Linked" : ""} items={result.linked.map((i) => `${i.client_name}  ↔  tenant ${i.tenant_name}`)} />
            <PlanList title={result.clients_created.length ? "Clients created" : ""} items={result.clients_created.map((i) => String(i.client_name ?? i.tenant_name))} />
            <PlanList title={result.tenants_created.length ? "Tenants created" : ""} items={result.tenants_created.map((i) => String(i.tenant_name ?? i.client_name))} />
            {result.refreshed > 0 && <p>{result.refreshed} {result.refreshed === 1 ? "link was" : "links were"} updated after a rename in NetBox.</p>}
            {result.stale_links.length > 0 && (
              <div className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
                <p className="flex items-center gap-1.5 font-medium"><ShieldAlert className="size-4" /> These clients point at a tenant that no longer exists in NetBox:</p>
                <ul className="mt-1 list-disc pl-5">{result.stale_links.map((i, n) => <li key={n}>{i.client_name} (tenant {i.tenant_name ?? i.tenant_id})</li>)}</ul>
              </div>
            )}
            {result.errors.length > 0 && <ErrorNote error={new Error(result.errors.join(" "))} />}
            <p className="text-[13px] text-ink-500">
              Still unlinked: {result.unlinked_clients} {result.unlinked_clients === 1 ? "client" : "clients"} and {result.unlinked_tenants} {result.unlinked_tenants === 1 ? "tenant" : "tenants"}.
            </p>
          </div>
        )}
      </Modal>
    </>
  );
}

const TENANT_HELP = "Each client is linked to one NetBox tenant. The client's NetBox pages show the records assigned to that tenant, and records created there are assigned to it.";

function PlanList({ title, items }: { title: ReactNode; items: string[] }) {
  if (!title && !items.length) return null;
  return (
    <div>
      {title && <p className="font-medium text-ink-800">{title}</p>}
      {items.length > 0 && (
        <ul className="mt-1.5 max-h-44 list-disc space-y-0.5 overflow-y-auto rounded-md bg-ink-50 py-2 pr-3 pl-7 text-[13px] text-ink-700">
          {items.map((it, i) => <li key={i}>{it}</li>)}
        </ul>
      )}
    </div>
  );
}

export default function NetBoxAdmin() {
  const isAdmin = useIsAdmin();
  const config = useNbConfig();
  if (!isAdmin) {
    return <EmptyState icon={ShieldAlert} title="Administrators only">The NetBox integration is managed by administrators.</EmptyState>;
  }
  return (
    <>
      <PageHeader
        icon={Plug}
        title="NetBox integration"
        subtitle={config.data && <Badge tone={config.data.configured ? "green" : "gray"} dot>{config.data.configured ? "Configured" : "Not configured"}</Badge>}
        actions={config.data?.configured && <Link to="/netbox"><Button icon={AppWindow}>All NetBox objects</Button></Link>}
      />
      {config.isLoading ? (
        <Loading />
      ) : config.error || !config.data ? (
        <ErrorNote error={config.error ?? new Error("The NetBox settings could not be loaded.")} />
      ) : (
        <div className="space-y-4">
          <div className="max-w-3xl"><ConnectionCard config={config.data} /></div>
          <Mapping config={config.data} />
        </div>
      )}
    </>
  );
}
