// Page: "All NetBox objects" at /netbox. For one client: every type with its record count and a search across the
// tenant. For all clients: the full catalog by group.
import { useQuery } from "@tanstack/react-query";
import { AppWindow, ExternalLink, Plug, Search } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { SearchInput } from "@/components/table";
import { Button, Card, cx, ErrorNote, Loading, MetaList, PageHeader, Spinner, Tooltip, useDebounced } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api } from "@/lib/api";
import { useIsAdmin, useMode, useNetBoxScope, useUser } from "@/lib/scope";
import { nbIcon } from "./icons";
import { nbBase, netboxWebUrl, pagePath, sentenceCase, useNbConfig, useRegistry, useSummary, useTenants, type Registry, type RegistryEntry, type Summary } from "./registry";
import { ChooseClient, NetBoxGate } from "./states";

type Hit = { type: string; endpoint: string; label_singular: string; icon: string; id: number; display: string; description?: string };
type SearchResult = { items: Hit[]; total: number; totals: Record<string, number> };

function TenantSearch({ clientId, registry }: { clientId: number; registry: Registry }) {
  const scope = useNetBoxScope();
  const [q, setQ] = useState("");
  const dq = useDebounced(q.trim(), 250);
  const res = useQuery({
    queryKey: ["netbox-search", clientId, dq],
    queryFn: ({ signal }) => api.get<SearchResult>(`${nbBase(clientId)}/search`, { q: dq }, signal),
    enabled: dq.length >= 2,
    placeholderData: (prev) => prev,
  });
  const groups = new Map<string, Hit[]>();
  for (const h of res.data?.items ?? []) groups.set(h.type, [...(groups.get(h.type) ?? []), h]);
  const active = dq.length >= 2;

  return (
    <Card pad={false} className="mb-4">
      <div className="flex flex-wrap items-center gap-3 px-3 py-2.5">
        <SearchInput value={q} onChange={setQ} placeholder="Search this client's sites, devices, IP addresses, VLANs…" className="w-full max-w-xl" />
        {active && res.isFetching && <Spinner className="size-4" />}
        {active && res.data && <span className="text-[13px] text-ink-500">{res.data.total.toLocaleString()} {res.data.total === 1 ? "match" : "matches"}</span>}
      </div>
      {active && (
        <div className="border-t border-ink-100">
          {res.error ? (
            <div className="p-3"><ErrorNote error={res.error} /></div>
          ) : !res.data ? (
            <Loading label="Searching" />
          ) : res.data.items.length === 0 ? (
            <p className="flex items-center justify-center gap-2 py-8 text-[13px] text-ink-500"><Search className="size-4" /> Nothing in this client's NetBox records matches “{dq}”.</p>
          ) : (
            <div className="grid gap-x-6 gap-y-3 p-4 md:grid-cols-2 xl:grid-cols-3">
              {[...groups.entries()].map(([type, hits]) => {
                const entry = registry.byKey[type];
                const Icon = nbIcon(entry?.icon ?? hits[0]!.icon);
                const total = res.data!.totals[type] ?? hits.length;
                return (
                  <div key={type} className="min-w-0">
                    <div className="mb-1 flex items-center gap-2 text-[11px] font-semibold tracking-wide text-ink-500 uppercase">
                      <Icon className="size-3.5" /> {entry ? sentenceCase(entry.label) : hits[0]!.label_singular}
                      {total > hits.length && entry && (
                        <Link to={scope.to(pagePath(entry.endpoint))} className="ml-auto font-medium tracking-normal text-brand-700 normal-case hover:underline">All {total.toLocaleString()}</Link>
                      )}
                    </div>
                    <ul>
                      {hits.map((h) => (
                        <li key={h.id}>
                          <Link to={scope.to(pagePath(h.endpoint, h.id))} className="-mx-2 flex items-baseline gap-2 rounded-md px-2 py-1 hover:bg-ink-50">
                            <span className="shrink-0 text-sm font-medium text-ink-900">{h.display}</span>
                            {h.description && <span className="truncate text-[12.5px] text-ink-500">{h.description}</span>}
                          </Link>
                        </li>
                      ))}
                    </ul>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

function TypeRow({ entry, summary, clientScoped }: { entry: RegistryEntry; summary?: Summary; clientScoped: boolean }) {
  const scope = useNetBoxScope();
  const Icon = nbIcon(entry.icon);
  const count = summary?.counts[entry.key];
  const hasCount = clientScoped && entry.key in (summary?.counts ?? {});
  return (
    <li>
      <Link to={scope.to(pagePath(entry.endpoint))} className="group flex items-center gap-2.5 px-4 py-[7px] hover:bg-ink-50">
        <Icon className={cx("size-4 shrink-0", hasCount && count ? "text-brand-600" : "text-ink-400")} />
        <span className={cx("min-w-0 flex-1 truncate text-sm", hasCount && !count ? "text-ink-600" : "text-ink-900")}>{sentenceCase(entry.label)}</span>
        {hasCount ? (
          count === null || count === undefined
            ? <Tooltip content="NetBox did not return a count for this type"><span className="text-[13px] text-ink-400">?</span></Tooltip>
            : <span className={cx("text-sm tabular-nums", count ? "font-semibold text-ink-900" : "text-ink-300")}>{count.toLocaleString()}</span>
        ) : clientScoped && entry.scope === "global" ? (
          <Tooltip content="Not owned by a tenant: every client sees the same records."><span className="text-[11.5px] text-ink-400">shared</span></Tooltip>
        ) : entry.read_only ? (
          <Tooltip content="Change these in NetBox itself."><span className="text-[11.5px] text-ink-400">read-only</span></Tooltip>
        ) : null}
      </Link>
    </li>
  );
}

function Catalog({ registry, summary, only }: { registry: Registry; summary?: Summary; only?: (e: RegistryEntry) => boolean }) {
  const clientScoped = !!summary;
  return (
    <div className="columns-1 gap-4 md:columns-2 xl:columns-3">
      {registry.groups.map((g) => {
        // Journal entries and the change log are reached from each record in client scope.
        // Catalog types outside the shared catalog are closed to technicians limited to some clients (global_open).
        const items = g.items.filter((e) => !(clientScoped && e.special === "object_scoped") && !(e.scope === "global" && e.global_open === false) && (!only || only(e)));
        if (!items.length) return null;
        const total = clientScoped ? items.reduce((n, e) => n + (summary!.counts[e.key] ?? 0), 0) : 0;
        return (
          <Card
            key={g.name}
            title={sentenceCase(g.name)}
            pad={false}
            className="mb-4 break-inside-avoid"
            actions={clientScoped && total > 0 ? <span className="text-[12px] text-ink-500 tabular-nums">{total.toLocaleString()} {total === 1 ? "record" : "records"}</span> : undefined}
          >
            <ul className="py-1.5">{items.map((e) => <TypeRow key={e.key} entry={e} summary={summary} clientScoped={clientScoped} />)}</ul>
          </Card>
        );
      })}
    </div>
  );
}

function ClientIndex({ registry }: { registry: Registry }) {
  const scope = useNetBoxScope();
  const summary = useSummary(scope.clientId);
  const s = summary.data;
  return (
    <>
      <PageHeader
        icon={AppWindow}
        title="All NetBox objects"
        subtitle={
          <MetaList>
            {s?.tenant && <span>Tenant <strong className="font-semibold text-ink-700">{s.tenant.name}</strong> <span className="font-mono text-[12px] whitespace-nowrap">({s.tenant.slug})</span></span>}
            <ScopeNote />
          </MetaList>
        }
        actions={s?.tenant?.url ? <a href={s.tenant.url} target="_blank" rel="noreferrer"><Button icon={ExternalLink}>Open tenant in NetBox</Button></a> : undefined}
      />
      <TenantSearch clientId={scope.clientId!} registry={registry} />
      {summary.isLoading ? <Loading /> : summary.error ? <ErrorNote error={summary.error} /> : <Catalog registry={registry} summary={s} />}
    </>
  );
}

function GlobalIndex({ registry }: { registry: Registry }) {
  const config = useNbConfig();
  const user = useUser();
  const limited = !user.all_clients;
  // Single company mode shows all of NetBox, so how many tenants are linked to a client does not matter there.
  const { single } = useMode();
  const tenants = useTenants(!limited && !single);
  const isAdmin = useIsAdmin();
  const web = netboxWebUrl(config.data, "", undefined)?.replace(/\/+$/, "/");
  const linked = tenants.data?.items.filter((t) => t.client_id !== null).length ?? 0;
  return (
    <>
      <PageHeader
        icon={AppWindow}
        title="All NetBox objects"
        subtitle={!limited && !single && tenants.data && <span>{linked} of {tenants.data.total} tenants linked to a client</span>}
        actions={
          <>
            {isAdmin && <Link to="/admin/netbox"><Button icon={Plug}>NetBox integration</Button></Link>}
            {web && <a href={web} target="_blank" rel="noreferrer"><Button icon={ExternalLink}>Open NetBox</Button></a>}
          </>
        }
      />
      {limited ? (
        <>
          <ChooseClient what="sites, devices, IP space, and other client records" />
          <h2 className="mt-6 mb-3 text-[13px] font-semibold tracking-wide text-ink-500 uppercase">Shared catalog</h2>
          <Catalog registry={registry} only={(e) => e.global_open !== false} />
        </>
      ) : (
        <Catalog registry={registry} />
      )}
    </>
  );
}

export default function NetBoxIndex() {
  const scope = useNetBoxScope();
  const { registry, isLoading, error } = useRegistry();
  if (isLoading) return <Loading />;
  if (error || !registry) return <ErrorNote error={error ?? new Error("The NetBox object registry could not be loaded.")} />;
  return <NetBoxGate>{scope.clientId ? <ClientIndex key={scope.clientId} registry={registry} /> : <GlobalIndex registry={registry} />}</NetBoxGate>;
}
