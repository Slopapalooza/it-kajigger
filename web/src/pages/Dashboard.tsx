// The home pages: the dashboard of all clients, and the page of one client. What they show is in dashboard/.
import { useQuery } from "@tanstack/react-query";
import { Building2, LayoutDashboard, Monitor, SlidersHorizontal, Ticket } from "lucide-react";
import { Link } from "react-router";
import { Badge, Button, ErrorNote, Loading, PageHeader } from "@/components/ui";
import { api } from "@/lib/api";
import { can, useAuthStatus, useCan, useMode, useScope, useUser } from "@/lib/scope";
import { Board } from "@/pages/dashboard/Board";
import type { Base } from "@/pages/dashboard/cards";
import { useNbConfig } from "@/pages/netbox/registry";
import { useAddDevice } from "@/pages/rmm/AddDevice";

function GlobalDashboard() {
  const { data, error, isLoading } = useQuery({ queryKey: ["dashboard"], queryFn: () => api.get<Base>("/dashboard"), refetchInterval: 30_000 });
  const dev = useCan("devices.view");
  // Single company mode: one company, so its name instead of the number of clients.
  const { single } = useMode();
  const { client } = useScope();
  const companyName = useAuthStatus().data?.company_name;
  if (isLoading) return <Loading />;
  if (error || !data) return <ErrorNote error={error} />;
  const who = single ? (client?.name ?? companyName ?? "") : `${data.counts.clients} clients`;
  return (
    <Board kind="all" base={data} header={(customize) => (
      <PageHeader icon={LayoutDashboard} title="Dashboard" subtitle={<span>{who}{who && dev && " · "}{dev && <>{data.counts.devices} managed devices</>}</span>} actions={customize} />
    )} />
  );
}

function ClientDashboard() {
  const scope = useScope();
  const user = useUser();
  const addDevice = useAddDevice();
  // Read-only technicians see no buttons that would be refused.
  const edit = (perm: string) => user.role !== "readonly" && can(user, perm);
  // "Not linked to NetBox" only means something once a NetBox server is set up.
  const netbox = useNbConfig().data?.configured ?? false;

  const id = scope.clientId!;
  const { data, error, isLoading } = useQuery({ queryKey: ["client-overview", id], queryFn: () => api.get<Base>(`/clients/${id}/overview`), refetchInterval: 30_000 });
  const client = scope.client;
  if (isLoading || !client) return <Loading />;
  if (error || !data) return <ErrorNote error={error} />;
  return (
    <Board kind="client" base={data} header={(customize) => (
      <PageHeader
        icon={Building2}
        title={client.name}
        subtitle={
          <>
            {client.type && <span>{client.type}</span>}
            {client.tags.map((t) => <Badge key={t}>{t}</Badge>)}
            {client.netbox_tenant_id ? <Badge tone="blue" dot>NetBox tenant: {client.netbox_tenant_name ?? client.netbox_tenant_slug}</Badge> : netbox && <Badge tone="yellow" dot>Not linked to NetBox</Badge>}
          </>
        }
        actions={
          <>
            {edit("tickets.edit") && <Link to={scope.to("/tickets?new=1")}><Button variant="primary" icon={Ticket}>New ticket</Button></Link>}
            {edit("devices.manage") && <Button icon={Monitor} onClick={addDevice}>Add device</Button>}
            <Link to={scope.to("/settings")}><Button icon={SlidersHorizontal}>Client settings</Button></Link>
            {customize}
          </>
        }
      />
    )} />
  );
}

export default function Dashboard() {
  const { clientId } = useScope();
  const { single } = useMode();
  // Single company mode is always scoped to the company, but its home is the fleet dashboard, not a client page.
  return clientId && !single ? <ClientDashboard /> : <GlobalDashboard />;
}
