// NetBox tenant link card shown on the client settings page.
import { useQuery } from "@tanstack/react-query";
import { AppWindow, ExternalLink, Link2Off, Plug } from "lucide-react";
import { Link } from "react-router";
import { Badge, Button, Card, ErrorNote, Spinner } from "@/components/ui";
import { api } from "@/lib/api";
import { useCan, useIsAdmin, type Client } from "@/lib/scope";
import { pagePath, useSummary } from "./registry";
import { TenantLinker, useUnlink } from "./TenantLinker";

/** The few counts worth showing at a glance, in this order. */
const COUNTS: [key: string, one: string, many: string, endpoint: string][] = [
  ["dcim.sites", "Site", "Sites", "dcim/sites"],
  ["dcim.devices", "Device", "Devices", "dcim/devices"],
  ["virtualization.virtual-machines", "VM", "VMs", "virtualization/virtual-machines"],
  ["ipam.prefixes", "Prefix", "Prefixes", "ipam/prefixes"],
  ["ipam.ip-addresses", "IP address", "IP addresses", "ipam/ip-addresses"],
  ["ipam.vlans", "VLAN", "VLANs", "ipam/vlans"],
];

export function ClientNetBoxCard({ clientId }: { clientId: number }) {
  const canWrite = useCan("netbox.edit");
  const isAdmin = useIsAdmin();
  const summary = useSummary(clientId);
  const client = useQuery({ queryKey: ["client", clientId], queryFn: () => api.get<Client>(`/clients/${clientId}`), staleTime: 30_000 });
  const { unlink, busy } = useUnlink(clientId);
  const s = summary.data;
  const base = `/c/${clientId}`;

  let body;
  if (summary.isLoading) {
    body = <div className="flex justify-center py-6"><Spinner /></div>;
  } else if (summary.error || !s) {
    body = <ErrorNote error={summary.error ?? new Error("The NetBox status could not be loaded.")} />;
  } else if (!s.configured) {
    body = (
      <div className="flex items-start gap-3">
        <span className="flex size-9 shrink-0 items-center justify-center rounded-full bg-ink-100 text-ink-500"><Plug className="size-4" /></span>
        <div className="text-[13px] text-ink-600">
          <p className="font-medium text-ink-800">NetBox is not connected yet</p>
          <p className="mt-0.5">Connect a NetBox to track this client's sites, devices, and IP space.</p>
          {isAdmin
            ? <Link to="/admin/netbox" className="mt-2 inline-block font-semibold text-brand-700 hover:underline">Set up the NetBox integration</Link>
            : <p className="mt-1 text-ink-500">Ask an administrator to set it up.</p>}
        </div>
      </div>
    );
  } else if (!s.linked || !s.tenant) {
    body = (
      <div>
        <p className="mb-3 text-[13px] text-ink-600">
          Not linked to a NetBox tenant, so no infrastructure records are shown.
        </p>
        {canWrite ? <TenantLinker clientId={clientId} clientName={client.data?.name} /> : <p className="text-[13px] text-ink-500">Ask a technician with write access to link it.</p>}
      </div>
    );
  } else {
    const counts = COUNTS.map(([key, one, many, endpoint]) => ({ n: s.counts[key], one, many, endpoint })).filter((c) => typeof c.n === "number");
    body = (
      <div>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="truncate text-[15px] font-semibold text-ink-900">{s.tenant.name}</span>
              {s.tenant_missing ? <Badge tone="red" dot>Missing in NetBox</Badge> : <Badge tone="green" dot>Linked</Badge>}
            </div>
            <div className="mt-0.5 font-mono text-[12px] text-ink-500">{s.tenant.slug}</div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {s.tenant.url && !s.tenant_missing && <a href={s.tenant.url} target="_blank" rel="noreferrer"><Button size="sm" icon={ExternalLink}>Open in NetBox</Button></a>}
            {canWrite && <Button size="sm" icon={Link2Off} loading={busy} onClick={() => void unlink(s.tenant!.name, client.data?.name)}>Unlink</Button>}
          </div>
        </div>
        {s.tenant_missing ? (
          <p className="mt-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            This tenant no longer exists in NetBox. Unlink it, then link the client to another tenant or create a new one.
          </p>
        ) : (
          <>
            <div className="mt-3 grid grid-cols-[repeat(auto-fill,minmax(6.5rem,1fr))] gap-2">
              {counts.map((c) => (
                <Link key={c.endpoint} to={base + pagePath(c.endpoint)} className="rounded-lg border border-ink-200 px-2 py-2 text-center hover:border-ink-300 hover:bg-ink-50">
                  <div className="text-lg leading-tight font-semibold text-ink-900 tabular-nums">{(c.n as number).toLocaleString()}</div>
                  <div className="text-[11.5px] leading-tight text-ink-500">{c.n === 1 ? c.one : c.many}</div>
                </Link>
              ))}
            </div>
            <Link to={`${base}/netbox`} className="mt-3 inline-flex items-center gap-1.5 text-[13px] font-semibold text-brand-700 hover:underline">
              <AppWindow className="size-4" /> Browse all NetBox objects for this client
            </Link>
          </>
        )}
      </div>
    );
  }

  return <Card title="NetBox tenant">{body}</Card>;
}
