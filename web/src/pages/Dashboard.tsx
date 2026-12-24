import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import {
  AlertOctagon, BellRing, Building2, CalendarClock, ChevronRight, ExternalLink, Globe, LayoutDashboard, Lock, Mail, MapPin, Monitor, Phone, PowerOff,
  RefreshCcw, RotateCw, ShieldAlert, SlidersHorizontal, Ticket, UserCheck, Wrench, type LucideIcon,
} from "lucide-react";
import { Link } from "react-router";
import { useAddDevice } from "@/pages/rmm/AddDevice";
import { ActivityFeed, Expiry, HealthBar, priorityTone, severityTone, Stat, StatusBadge, ticketStatusTone, type ActivityItem } from "@/components/bits";
import { Badge, Button, Card, cx, DL, EmptyState, ErrorNote, Loading, PageHeader } from "@/components/ui";
import { api } from "@/lib/api";
import { timeAgo, titleCase } from "@/lib/format";
import { can, useAuthStatus, useCan, useCanEdit, useMode, useScope, useUser } from "@/lib/scope";
import { CustomFieldsCard } from "@/components/CustomFieldsCard";
import { useNbConfig } from "@/pages/netbox/registry";

type Counts = Record<string, number>;

/** Stat tiles: two per row on narrow screens (an odd last tile takes the whole row), all in one row on wide ones. */
function statGrid(n: number) {
  return cx("grid grid-cols-2 gap-3 max-lg:[&>*:last-child:nth-child(odd)]:col-span-2", n >= 5 ? "lg:grid-cols-5" : n === 4 ? "lg:grid-cols-4" : "lg:grid-cols-3");
}
type DashboardData = {
  counts: Counts;
  clients: { id: number; name: string; devices: number; unhealthy: number; attention: number; unknown?: number; open_alerts: number; open_tickets: number }[];
  alerts: { id: number; title: string; severity: string; status: string; triggered_at: string; device_id: number | null; device_name: string | null; client_id: number | null; client_name: string | null }[];
  activity: ActivityItem[];
};

function IssueRow({ icon: Icon, label, count, to, tone = "red" }: { icon: LucideIcon; label: string; count: number; to: string; tone?: "red" | "yellow" | "blue" }) {
  const active = count > 0;
  const color = { red: "text-red-600 bg-red-50", yellow: "text-amber-700 bg-amber-50", blue: "text-sky-700 bg-sky-50" }[tone];
  return (
    <Link to={to} className="group flex items-center gap-3 rounded-lg px-2 py-2 hover:bg-ink-50">
      <span className={cx("flex size-8 items-center justify-center rounded-lg", active ? color : "bg-ink-100 text-ink-400")}>
        <Icon className="size-4" />
      </span>
      <span className={cx("flex-1 text-sm", active ? "text-ink-900" : "text-ink-500")}>{label}</span>
      <span className={cx("text-sm font-semibold tabular-nums", active ? "text-ink-900" : "text-ink-300")}>{count}</span>
      <ChevronRight className="size-4 text-ink-300 group-hover:text-ink-500" />
    </Link>
  );
}

/** How a device's health is worked out (server: rmm recomputeHealth). */
const HEALTH_HELP = (
  <>
    <b>Unhealthy:</b> an active threat, lockdown, a major or critical alert, or a server offline. <b>Needs attention:</b> a
    minor or moderate alert, a pending restart, a failed patch, real-time antivirus off, or no antivirus report for
    hours. <b>Unknown:</b> a workstation that is offline.
  </>
);

function HealthSummary({ healthy = 0, attention = 0, unhealthy = 0, unknown = 0, children }: {
  healthy?: number; attention?: number; unhealthy?: number; unknown?: number; children?: ReactNode;
}) {
  const rows: [string, number, string][] = [
    ["Healthy", healthy, "bg-emerald-500"], ["Needs attention", attention, "bg-amber-400"],
    ["Unhealthy", unhealthy, "bg-red-500"], ["Unknown", unknown, "bg-ink-200"],
  ];
  return (
    <div>
      <HealthBar healthy={healthy} attention={attention} unhealthy={unhealthy} unknown={unknown} />
      <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1.5 text-[13px]">
        {rows.map(([label, n, dot]) => (
          <div key={label} className="flex items-center gap-2">
            <span className={cx("size-2 rounded-full", dot)} />
            <span className="flex-1 text-ink-600">{label}</span>
            <span className="font-semibold text-ink-900 tabular-nums">{n}</span>
          </div>
        ))}
      </div>
      {children}
    </div>
  );
}

export function GlobalDashboard() {
  const { data, error, isLoading } = useQuery({ queryKey: ["dashboard"], queryFn: () => api.get<DashboardData>("/dashboard"), refetchInterval: 30_000 });
  const dev = useCan("devices.view");
  const tix = useCan("tickets.view");
  const addClient = useCanEdit("clients.edit");
  // Single company mode: one company, so no client list and no client names on alerts and activity.
  const { single } = useMode();
  const { client } = useScope();
  const companyName = useAuthStatus().data?.company_name;
  if (isLoading) return <Loading />;
  if (error || !data) return <ErrorNote error={error} />;
  const c = data.counts;
  const who = single ? (client?.name ?? companyName ?? "") : `${c.clients} clients`;
  return (
    <>
      <PageHeader icon={LayoutDashboard} title="Dashboard" subtitle={<span>{who}{who && dev && " · "}{dev && <>{c.devices} managed devices</>}</span>} />
      <div className={statGrid((dev ? 4 : 0) + (tix ? (dev ? 1 : 4) : 0))}>
        {dev && <>
        <Stat label="Devices online" value={<>{c.devices_online}<span className="text-lg font-medium text-ink-400"> / {c.devices}</span></>} icon={Monitor} to="/devices" sub={c.devices_pending ? `${c.devices_pending} awaiting approval` : undefined} />
        <Stat label="Open alerts" value={c.open_alerts} tone={c.open_alerts ? "red" : "green"} icon={BellRing} to="/alerts" />
        <Stat label="Active threats" value={c.active_threats} tone={c.active_threats ? "red" : "green"} icon={ShieldAlert} to="/antivirus" sub={c.isolated ? `${c.isolated} in lockdown` : undefined} />
        <Stat label="Pending updates" value={(c.os_patches_pending ?? 0) + (c.software_patches_pending ?? 0)} icon={RefreshCcw} to="/patching" sub={`${c.os_patches_pending} Windows · ${c.software_patches_pending} third-party`} />
        </>}
        {tix && !dev && <>
          <Stat label="New tickets" value={c.new_tickets} icon={Ticket} to="/tickets?view=new" tone={c.new_tickets ? "blue" : "gray"} />
          <Stat label="Unassigned" value={c.unassigned_tickets} icon={Ticket} to="/tickets?view=unassigned" tone={c.unassigned_tickets ? "yellow" : "gray"} />
          <Stat label="Overdue" value={c.overdue_tickets} icon={Ticket} to="/tickets?view=overdue" tone={c.overdue_tickets ? "red" : "green"} />
        </>}
        {tix && <Stat label="Open tickets" value={c.open_tickets} icon={Ticket} to="/tickets" sub={`${c.new_tickets} new · ${c.unassigned_tickets} unassigned`} tone={c.overdue_tickets ? "yellow" : "gray"} />}
      </div>
      <div className="mt-4 grid gap-4 xl:grid-cols-3">
        <div className={dev ? "min-w-0 space-y-4 xl:col-span-2" : "min-w-0 space-y-4 xl:col-span-3"}>
          {!single && <Card title="Clients" pad={false} actions={<Link to="/clients" className="text-[13px] font-medium text-brand-700 hover:underline">View all</Link>}>
            {data.clients.length === 0 ? (
              <EmptyState icon={Building2} title="No clients yet" action={addClient && <Link to="/clients?new=1"><Button variant="primary">Add your first client</Button></Link>} />
            ) : (
              <div className="overflow-x-auto">
              <table className="w-full text-left text-[13.5px]">
                <thead>
                  <tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                    <th className="px-4 py-2">Client</th>
                    {dev && <><th className="px-3 py-2">Devices</th><th className="hidden w-48 px-3 py-2 sm:table-cell">Health</th><th className="px-3 py-2">Alerts</th></>}
                    {tix && <th className="px-3 py-2">Tickets</th>}
                  </tr>
                </thead>
                <tbody>
                  {data.clients.slice(0, 12).map((cl) => (
                    <tr key={cl.id} className="border-b border-ink-100 last:border-0 hover:bg-ink-50">
                      <td className="px-4 py-2.5"><Link to={`/c/${cl.id}`} className="font-medium text-ink-900 hover:text-brand-700">{cl.name}</Link></td>
                      {dev && <>
                      <td className="px-3 py-2.5 tabular-nums">{cl.devices}</td>
                      <td className="hidden px-3 py-2.5 sm:table-cell">
                        <HealthBar healthy={cl.devices - cl.unhealthy - cl.attention - (cl.unknown ?? 0)} attention={cl.attention} unhealthy={cl.unhealthy} unknown={cl.unknown} />
                      </td>
                      <td className="px-3 py-2.5">{cl.open_alerts ? <Badge tone="red">{cl.open_alerts}</Badge> : <span className="text-ink-300">0</span>}</td>
                      </>}
                      {tix && <td className="px-3 py-2.5">{cl.open_tickets ? <Badge tone="blue">{cl.open_tickets}</Badge> : <span className="text-ink-300">0</span>}</td>}
                    </tr>
                  ))}
                </tbody>
              </table>
              </div>
            )}
          </Card>}
          {dev && <Card title="Open alerts" pad={false} actions={<Link to="/alerts" className="text-[13px] font-medium text-brand-700 hover:underline">View all</Link>}>
            {data.alerts.length === 0 ? (
              <p className="py-8 text-center text-[13px] text-ink-500">No open alerts.</p>
            ) : (
              <ul className="divide-y divide-ink-100">
                {data.alerts.map((a) => (
                  <li key={a.id} className="flex items-center gap-3 px-4 py-2.5">
                    <span className="w-[4.75rem] shrink-0"><StatusBadge value={a.severity} tones={severityTone} /></span>
                    <div className="min-w-0 flex-1">
                      <p className="truncate text-sm text-ink-900">{a.title}</p>
                      <p className="truncate text-[12px] text-ink-500">
                        {a.device_id && <Link to={`/c/${a.client_id}/devices/${a.device_id}`} className="font-medium text-ink-700 hover:underline">{a.device_name}</Link>}
                        {a.client_name && !single && <> · {a.client_name}</>} · {timeAgo(a.triggered_at)}
                      </p>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>}
        </div>
        {dev && <div className="min-w-0 space-y-4">
          <Card title="Device health" help={HEALTH_HELP}>
            <HealthSummary healthy={c.health_healthy} attention={c.health_attention} unhealthy={c.health_unhealthy} unknown={c.health_unknown} />
          </Card>
          <Card title="Needs attention">
            <div className="-mx-2 -my-1">
              <IssueRow icon={PowerOff} label="Servers offline" count={c.servers_offline ?? 0} to="/devices?role=server&online=false" />
              <IssueRow icon={ShieldAlert} label="Active threats" count={c.active_threats ?? 0} to="/antivirus" />
              <IssueRow icon={Lock} label="Devices in lockdown" count={c.isolated ?? 0} to="/devices?isolated=true" />
              <IssueRow icon={AlertOctagon} label="Failed updates" count={c.patches_failed ?? 0} to="/patching?status=failed" tone="yellow" />
              <IssueRow icon={RotateCw} label="Restart pending" count={c.reboot_pending ?? 0} to="/devices?reboot_pending=true" tone="yellow" />
              <IssueRow icon={UserCheck} label="Awaiting approval" count={c.devices_pending ?? 0} to="/devices?approval=pending" tone="blue" />
              <IssueRow icon={Wrench} label="In maintenance mode" count={c.in_maintenance ?? 0} to="/devices?maintenance=true" tone="blue" />
              <IssueRow icon={CalendarClock} label="Jobs running" count={c.jobs_running ?? 0} to="/jobs?status=active" tone="blue" />
            </div>
          </Card>
          <Card title="Recent activity" actions={<Link to="/activity" className="text-[13px] font-medium text-brand-700 hover:underline">View all</Link>}>
            <ActivityFeed items={data.activity.slice(0, 10)} showClient={!single} />
          </Card>
        </div>}
      </div>
    </>
  );
}

type Overview = {
  counts: Counts;
  expiring: { kind: string; id: number; name: string; expires_at: string }[];
  tickets: { id: number; number: number; subject: string; status: string; priority: string; updated_at: string; assigned_name: string | null }[];
  activity: ActivityItem[];
};

export function ClientDashboard() {
  const scope = useScope();
  const user = useUser();
  const addDevice = useAddDevice();
  const dev = can(user, "devices.view");
  const tix = can(user, "tickets.view");
  const docs = can(user, ["docs.view", "credentials.view"]);
  const renewals = can(user, "docs.view"); // domains, certificates, and software licenses
  // Read-only technicians see no buttons that would be refused.
  const edit = (perm: string) => user.role !== "readonly" && can(user, perm);
  // "Not linked to NetBox" only means something once a NetBox server is set up.
  const netbox = useNbConfig().data?.configured ?? false;

  const id = scope.clientId!;
  const { data, error, isLoading } = useQuery({ queryKey: ["client-overview", id], queryFn: () => api.get<Overview>(`/clients/${id}/overview`), refetchInterval: 30_000 });
  const client = scope.client;
  if (isLoading || !client) return <Loading />;
  if (error || !data) return <ErrorNote error={error} />;
  const c = data.counts;
  // Approved devices are healthy, need attention, unhealthy, or unknown (offline workstations).
  const healthy = Math.max(0, (c.devices ?? 0) - (c.devices_unhealthy ?? 0) - (c.devices_attention ?? 0) - (c.devices_unknown ?? 0));
  const address = [client.address, [client.city, client.state, client.postal_code].filter(Boolean).join(", "), client.country].filter(Boolean).join(" · ");
  return (
    <>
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
          </>
        }
      />
      {(dev || tix) && <div className={statGrid((dev ? 4 : 0) + (tix ? 1 : 0))}>
        {dev && <>
        <Stat label="Devices online" value={<>{c.devices_online}<span className="text-lg font-medium text-ink-400"> / {c.devices}</span></>} icon={Monitor} to={scope.to("/devices")} sub={c.devices_pending ? `${c.devices_pending} awaiting approval` : undefined} />
        <Stat label="Open alerts" value={c.open_alerts} tone={c.open_alerts ? "red" : "green"} icon={BellRing} to={scope.to("/alerts")} />
        <Stat label="Active threats" value={c.active_threats} tone={c.active_threats ? "red" : "green"} icon={ShieldAlert} to={scope.to("/antivirus")} sub={c.devices_isolated ? `${c.devices_isolated} in lockdown` : undefined} />
        <Stat label="Pending updates" value={c.patches_pending} icon={RefreshCcw} to={scope.to("/patching")} sub={c.patches_failed ? `${c.patches_failed} failed` : undefined} tone={c.patches_failed ? "yellow" : "gray"} />
        </>}
        {tix && <Stat label="Open tickets" value={c.open_tickets} icon={Ticket} to={scope.to("/tickets")} sub={c.unassigned_tickets ? `${c.unassigned_tickets} unassigned` : undefined} />}
      </div>}
      <div className={cx("grid gap-4 xl:grid-cols-3", (dev || tix) && "mt-4")}>
        <div className="min-w-0 space-y-4 xl:col-span-2">
          {tix && <Card title="Open tickets" pad={false} actions={<Link to={scope.to("/tickets")} className="text-[13px] font-medium text-brand-700 hover:underline">View all</Link>}>
            {data.tickets.length === 0 ? (
              <p className="py-8 text-center text-[13px] text-ink-500">No open tickets for this client.</p>
            ) : (
              <ul className="divide-y divide-ink-100">
                {data.tickets.map((t) => (
                  <li key={t.id}>
                    <Link to={scope.to(`/tickets/${t.id}`)} className="flex items-center gap-3 px-4 py-2.5 hover:bg-ink-50">
                      <span className="w-12 shrink-0 text-[13px] text-ink-500 tabular-nums sm:w-14">#{t.number}</span>
                      <span className="min-w-0 flex-1 truncate text-sm text-ink-900">{t.subject}</span>
                      <span className="w-16 shrink-0 text-right max-sm:hidden"><StatusBadge value={t.priority} tones={priorityTone} dot={false} /></span>
                      <span className="w-[5.5rem] shrink-0"><StatusBadge value={t.status} tones={ticketStatusTone} /></span>
                      <span className="hidden w-28 truncate text-right text-[12px] text-ink-500 md:block">{t.assigned_name ?? "Unassigned"}</span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Card>}
          <div className="grid gap-4 md:grid-cols-2">
            {dev && <Card title="Device health" help={HEALTH_HELP} className="min-w-0">
              <HealthSummary healthy={healthy} attention={c.devices_attention} unhealthy={c.devices_unhealthy} unknown={c.devices_unknown}>
                <div className="mt-2 flex items-center gap-2 border-t border-ink-100 pt-2 text-[13px]">
                  <RotateCw className="size-3.5 text-ink-400" /><span className="flex-1 text-ink-600">Restart pending</span>
                  <span className="font-semibold text-ink-900 tabular-nums">{c.devices_reboot_pending ?? 0}</span>
                </div>
              </HealthSummary>
            </Card>}
            {renewals && <Card title="Renewals" className={cx("min-w-0", !dev && "md:col-span-2")} actions={<span className="text-[12px] text-ink-400">next 45 days</span>}>
              {data.expiring.length === 0 ? (
                <p className="py-4 text-center text-[13px] text-ink-500">Nothing is expiring soon.</p>
              ) : (
                <ul className="space-y-2 text-[13px]">
                  {data.expiring.slice(0, 7).map((e) => (
                    <li key={e.kind + e.id} className="flex items-center justify-between gap-2">
                      <span className="min-w-0 truncate"><span className="text-ink-500">{titleCase(e.kind)}</span> <span className="font-medium text-ink-900">{e.name}</span></span>
                      <Expiry date={e.expires_at} />
                    </li>
                  ))}
                </ul>
              )}
            </Card>}
          </div>
          {docs && <Card title="Documentation">
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
              {([["Customer contacts", c.contacts, "/contacts"], ["Credentials", c.credentials, "/credentials"], ["Knowledge base", c.documents, "/documents"],
                ["Domains", c.domains, "/domains"], ["Certificates", c.certificates, "/certificates"], ["Software and licenses", c.software, "/licenses"]] as const).map(([label, n, path]) => (
                <Link key={label} to={scope.to(path)} className="rounded-lg border border-ink-200 px-3 py-2.5 hover:border-brand-300 hover:bg-brand-50/40">
                  <div className="text-xl font-semibold text-ink-900 tabular-nums">{n ?? 0}</div>
                  <div className="text-[12px] text-ink-500">{label}</div>
                </Link>
              ))}
            </div>
          </Card>}
        </div>
        <div className="min-w-0 space-y-4">
          <Card title="Client details">
            <DL items={[
              [<span className="inline-flex items-center gap-1.5"><Phone className="size-3.5" />Phone</span>, client.phone],
              [<span className="inline-flex items-center gap-1.5"><Mail className="size-3.5" />Email</span>, client.email && <a className="text-brand-700 hover:underline" href={`mailto:${client.email}`}>{client.email}</a>],
              [<span className="inline-flex items-center gap-1.5"><Globe className="size-3.5" />Website</span>, client.website && (
                <a className="inline-flex items-center gap-1 text-brand-700 hover:underline" href={/^https?:\/\//.test(client.website) ? client.website : `https://${client.website}`} target="_blank" rel="noreferrer">
                  {client.website}<ExternalLink className="size-3" />
                </a>
              )],
              [<span className="inline-flex items-center gap-1.5"><MapPin className="size-3.5" />Address</span>, address],
            ]} />
            {client.notes && <p className="mt-3 border-t border-ink-100 pt-3 text-[13px] whitespace-pre-wrap text-ink-600">{client.notes}</p>}
          </Card>
          <CustomFieldsCard path={`/clients/${id}/custom-fields`} canEdit={edit("clients.edit")} canReveal={can(user, "credentials.reveal")}
            manageLink={edit("automation.edit") ? "/custom-fields" : undefined} />
          <Card title="Recent activity" actions={<Link to={scope.to("/activity")} className="text-[13px] font-medium text-brand-700 hover:underline">View all</Link>}>
            <ActivityFeed items={data.activity.slice(0, 10)} />
          </Card>
        </div>
      </div>
    </>
  );
}

export default function Dashboard() {
  const { clientId } = useScope();
  const { single } = useMode();
  // Single company mode is always scoped to the company, but its home is the fleet dashboard, not a client page.
  return clientId && !single ? <ClientDashboard /> : <GlobalDashboard />;
}
