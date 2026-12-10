// First-class screens for the states every NetBox page can be in: not configured, client not linked, tenant gone.
import { useQuery } from "@tanstack/react-query";
import { Building2, Link2Off, PlugZap, SearchX, Unplug } from "lucide-react";
import { Component, type ReactNode } from "react";
import { Link, useLocation } from "react-router";
import { Button, ErrorNote, Loading } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { useCan, useIsAdmin, useNetBoxScope, useUser, type Client } from "@/lib/scope";
import { errorCode, useNbConfig, useSummary, type RegistryEntry } from "./registry";
import { TenantLinker, useUnlink } from "./TenantLinker";

function StateCard({ icon: Icon, title, children, action }: { icon: typeof PlugZap; title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div className="mx-auto mt-6 max-w-xl rounded-xl border border-ink-200 bg-white p-8 text-center shadow-card">
      <span className="mx-auto mb-4 flex size-12 items-center justify-center rounded-full bg-brand-50 text-brand-600">
        <Icon className="size-6" />
      </span>
      <h2 className="text-lg font-semibold text-ink-900">{title}</h2>
      <div className="mx-auto mt-2 max-w-md text-sm leading-relaxed text-ink-600">{children}</div>
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function NotConfigured() {
  const isAdmin = useIsAdmin();
  return (
    <StateCard
      icon={PlugZap}
      title="NetBox is not connected yet"
      action={isAdmin ? <Link to="/admin/netbox"><Button variant="primary">Set up the NetBox integration</Button></Link> : undefined}
    >
      Sites, racks, devices, IP addresses, and circuits are read live from your NetBox. Add the NetBox address and an API token to start
      working with them here.
      {!isAdmin && <span className="mt-2 block text-ink-500">Ask an administrator to set this up under Administration, NetBox integration.</span>}
    </StateCard>
  );
}

export function NotLinked({ clientId, clientName }: { clientId: number; clientName?: string }) {
  const canWrite = useCan("netbox.edit");
  return (
    <StateCard icon={Link2Off} title="This client is not linked to a NetBox tenant">
      <p>
        Each client maps to one tenant in NetBox. Link {clientName ? <strong className="font-semibold text-ink-800">{clientName}</strong> : "this client"} to
        a tenant to see and manage its records here.
      </p>
      {canWrite ? (
        <div className="mx-auto mt-5 max-w-sm">
          <TenantLinker clientId={clientId} clientName={clientName} />
        </div>
      ) : (
        <p className="mt-2 text-ink-500">Ask a technician with write access to link it.</p>
      )}
    </StateCard>
  );
}

export function TenantMissing({ clientId, clientName }: { clientId: number; clientName?: string }) {
  const canWrite = useCan("netbox.edit");
  const { unlink, busy } = useUnlink(clientId);
  return (
    <StateCard
      icon={Unplug}
      title="The linked tenant no longer exists in NetBox"
      action={canWrite ? <Button variant="primary" loading={busy} onClick={() => void unlink(null, clientName)}>Unlink the missing tenant</Button> : undefined}
    >
      This client points at a tenant that was deleted in NetBox. Unlink it, then link the client to another tenant or create a new one.
    </StateCard>
  );
}

/**
 * For a technician who works with selected clients only: records outside the shared catalog are shown one client at
 * a time. Lists the technician's clients, each linking to the same page for that client.
 */
export function ChooseClient({ what }: { what: string }) {
  const location = useLocation();
  const clients = useQuery({
    queryKey: ["clients", "netbox-choose"],
    queryFn: () => api.get<List<Client>>("/clients/", { limit: 200, sort: "name" }),
    staleTime: 60_000,
  });
  const items = (clients.data?.items ?? []).filter((c) => !c.archived_at);
  // Linked clients first: their pages show records; an unlinked one shows how to link it.
  items.sort((a, b) => Number(!a.netbox_tenant_id) - Number(!b.netbox_tenant_id));
  return (
    <StateCard icon={Building2} title="Choose a client">
      <p>You work with selected clients, so {what} are shown for one client at a time.</p>
      {clients.isLoading ? (
        <Loading />
      ) : clients.error ? (
        <ErrorNote error={clients.error} />
      ) : (
        <div className="mt-4 flex flex-wrap justify-center gap-2">
          {items.map((c) => (
            <Link key={c.id} to={`/c/${c.id}${location.pathname}`}>
              <Button size="sm">{c.name}{!c.netbox_tenant_id && <span className="text-ink-400"> · not linked</span>}</Button>
            </Link>
          ))}
        </div>
      )}
    </StateCard>
  );
}

export function NotFoundState({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return <StateCard icon={SearchX} title={title} action={action}>{children}</StateCard>;
}

/** Keeps a rendering error inside one NetBox page from blanking the whole application. */
class PageBoundary extends Component<{ children: ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    if (!this.state.error) return this.props.children;
    return (
      <StateCard icon={SearchX} title="This page could not be shown" action={<Button onClick={() => window.location.reload()}>Reload</Button>}>
        Something went wrong while drawing this NetBox page. Your data in NetBox is not affected.
        <span className="mt-2 block font-mono text-[12px] text-ink-500">{this.state.error.message}</span>
      </StateCard>
    );
  }
}

/** Error boundary for a routed page; it resets when the address changes. */
export function Guarded({ children }: { children: ReactNode }) {
  const location = useLocation();
  return <PageBoundary key={location.pathname}>{children}</PageBoundary>;
}

/** Renders the matching screen for a NetBox state error, or null when the error is something else. */
export function stateScreen(error: unknown, clientId: number | undefined, clientName?: string, what = "these records"): ReactNode | null {
  const code = errorCode(error);
  if (code === "netbox_not_configured") return <NotConfigured />;
  if (code === "netbox_not_linked" && clientId) return <NotLinked clientId={clientId} clientName={clientName} />;
  // A technician limited to some clients, on an all-clients page of client records. A role without NetBox access is
  // refused with the same code but another message, and gets the ordinary error instead of "choose a client".
  if (code === "forbidden" && !clientId && error instanceof Error && /selected clients/i.test(error.message)) return <ChooseClient what={what} />;
  return null;
}

/**
 * Checks the integration state once per page (one cached request) and shows the state screen instead of the page
 * when NetBox is not configured or the selected client has no tenant.
 */
export function NetBoxGate({ children, entry }: { children: ReactNode; entry?: RegistryEntry }) {
  const scope = useNetBoxScope();
  const user = useUser();
  const config = useNbConfig();
  const summary = useSummary(scope.clientId);
  if (scope.clientId) {
    if (summary.isLoading) return <Loading />;
    if (summary.error) return <ErrorNote error={summary.error} />;
    if (summary.data && !summary.data.configured) return <NotConfigured />;
    if (summary.data && !summary.data.linked) return <NotLinked clientId={scope.clientId} clientName={scope.client?.name} />;
    if (summary.data?.tenant_missing) return <TenantMissing clientId={scope.clientId} clientName={scope.client?.name} />;
  } else {
    if (config.isLoading) return <Loading />;
    if (config.data && !config.data.configured) return <NotConfigured />;
    if (entry && entry.global_open === false && !user.all_clients) return <ChooseClient what={entry.label.toLowerCase()} />;
  }
  return <>{children}</>;
}
