// Every card the dashboard can show: what it is called, what it is for, who may see it, how small it may get, and how
// it draws itself. To add a card, add it here; when it needs data the page does not have yet, give it `loads` and add a
// query of the same name to server/internal/core/dashboard_cards.go. An id is stored in layouts: never rename one.
import { useQuery } from "@tanstack/react-query";
import {
  Activity, AlertOctagon, BellRing, BookOpen, Building2, CalendarClock, ChevronRight, CircleFadingArrowUp, CirclePause, Contact, DatabaseBackup, ExternalLink, Globe, HardDrive,
  HeartPulse, Hourglass, Laptop, ListPlus, Lock, Mail, MapPin, Monitor, Phone, PowerOff, RefreshCcw, RotateCw, ScreenShare, Server, Settings2, ShieldAlert, ShieldUser, Ticket, Timer,
  TrendingUp, UserCheck, UserX, Wrench, type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { ActivityFeed, Expiry, HealthBar, OnlineDot, priorityTone, severityTone, Stat, StatusBadge, ticketStatusTone, type ActivityItem } from "@/components/bits";
import { CustomFieldsCard } from "@/components/CustomFieldsCard";
import { Badge, Button, Card, cx, DL, EmptyState } from "@/components/ui";
import { api } from "@/lib/api";
import type { CardPlace } from "@/lib/dashboardLayout";
import { fmtBytes, fmtDate, fmtMinutes, plural, timeAgo, titleCase } from "@/lib/format";
import { can, type Scope, type User } from "@/lib/scope";
import { BACKUP_PROBLEM_KEY, type BackupProblem } from "@/pages/automation/admin/ServerBackups";
import type { ServerHealth } from "@/pages/automation/admin/ServerHealth";
import { useUpdateStatus } from "@/pages/automation/admin/Updates";
import { HEALTH as BACKUP_HEALTH } from "@/pages/backups/shared";
import { kindLabel } from "@/pages/jit/shared";
import { deviceTypeLabel } from "@/pages/rmm/parts";
import type { DeviceType } from "@/pages/rmm/types";
import { BarList, DayColumns, dots, linkClass, ListCard, Row, TrendChart, type ListData } from "./parts";

/** The dashboard of all clients (and of single company mode), or the one of a client. */
export type Kind = "all" | "client";
type Counts = Record<string, number | undefined>;
type ClientRow = { id: number; name: string; devices: number; unhealthy: number; attention: number; unknown?: number; open_alerts: number; open_tickets: number };
type TicketRow = { id: number; number: number; subject: string; status: string; priority: string; assigned_name: string | null };
/** What every dashboard loads: GET /dashboard, or GET /clients/{id}/overview. */
export type Base = { counts: Counts; clients?: ClientRow[]; tickets?: TicketRow[]; activity: ActivityItem[] };

export type CardContext = { kind: Kind; base: Base; scope: Scope; user: User; single: boolean; /** The card's own answer from GET /dashboard/cards. */ data: any; rows: number; days: number };
type Choice = { choices: number[]; initial: number };
export type CardDef = {
  id: string; title: string; about: string; icon: LucideIcon; group: string;
  on: Kind[]; perm?: string | string[]; /** Left out in single company mode. */ msp?: boolean;
  /** A single number. Numbers share one height, and stand side by side on a phone. */ tile?: boolean;
  /** Width in columns: the smallest, and the one it is added with. */ min: number; w: number;
  loads?: boolean; rows?: Choice; days?: Choice;
  render: (c: CardContext) => ReactNode;
};

const ROWS: Choice = { choices: [5, 8, 12, 20], initial: 5 };
const rowsFrom = (initial: number): Choice => ({ ...ROWS, initial });
export const optionOf = (def: CardDef, place: CardPlace, key: "rows" | "days") => {
  const o = def[key];
  const v = place.opts?.[key];
  return o ? (v !== undefined && o.choices.includes(v) ? v : o.initial) : 0;
};

// ---------------------------------------------------------------- numbers

/** The two dashboards name a few counts differently. */
function counts(c: CardContext) {
  const n = c.base.counts;
  return {
    ...n,
    lockdown: n.isolated ?? n.devices_isolated ?? 0,
    restarts: n.reboot_pending ?? n.devices_reboot_pending ?? 0,
    updates: n.patches_pending ?? (n.os_patches_pending ?? 0) + (n.software_patches_pending ?? 0),
    failed: n.patches_failed ?? 0,
  } as Record<string, number>;
}

type Tone = "red" | "yellow" | "blue" | "green" | "gray";
/** A number that is good at zero and `tone` above it. */
function tile(id: string, title: string, about: string, icon: LucideIcon, perm: string, to: string, value: (n: Record<string, number>) => number, tone: Tone, calm: Tone = "gray",
  sub?: (n: Record<string, number>, c: CardContext) => string | undefined | false): CardDef {
  return {
    id, title, about, icon, perm, group: "Numbers", on: ["all", "client"], tile: true, min: 3, w: 3,
    render: (c) => {
      const n = counts(c);
      const v = value(n) ?? 0;
      return <Stat label={title} value={v.toLocaleString()} tone={v ? tone : calm} icon={icon} to={c.scope.to(to)} sub={(sub && sub(n, c)) || undefined} />;
    },
  };
}

const tiles: CardDef[] = [
  {
    id: "num_devices_online", title: "Devices online", about: "How many managed devices are online now.", icon: Monitor, perm: "devices.view", group: "Numbers", on: ["all", "client"], tile: true, min: 3, w: 3,
    render: ({ base: { counts: n }, scope }) => (
      <Stat label="Devices online" value={<>{n.devices_online}<span className="text-lg font-medium text-ink-400"> / {n.devices}</span></>} icon={Monitor} to={scope.to("/devices")}
        sub={n.devices_pending ? `${n.devices_pending} awaiting approval` : undefined} />
    ),
  },
  tile("num_alerts", "Open alerts", "Alerts nobody has resolved.", BellRing, "devices.view", "/alerts", (n) => n.open_alerts!, "red", "green"),
  tile("num_threats", "Active threats", "Threats antivirus found and has not dealt with.", ShieldAlert, "devices.view", "/antivirus", (n) => n.active_threats!, "red", "green", (n) => n.lockdown! > 0 && `${n.lockdown} in lockdown`),
  tile("num_updates", "Pending updates", "Windows and third-party updates not installed yet.", RefreshCcw, "devices.view", "/patching", (n) => n.updates!, "gray", "gray",
    (n, c) => (c.kind === "all" ? `${n.os_patches_pending ?? 0} Windows · ${n.software_patches_pending ?? 0} third-party` : n.failed! > 0 && `${n.failed} failed`)),
  {
    ...tile("num_open_tickets", "Open tickets", "Every ticket that is not resolved.", Ticket, "tickets.view", "/tickets", (n) => n.open_tickets!, "gray"),
    render: ({ kind, base: { counts: n }, scope }) => (
      <Stat label="Open tickets" value={n.open_tickets} icon={Ticket} to={scope.to("/tickets")} tone={kind === "all" && n.overdue_tickets ? "yellow" : "gray"}
        sub={kind === "all" ? `${n.new_tickets} new · ${n.unassigned_tickets} unassigned` : n.unassigned_tickets ? `${n.unassigned_tickets} unassigned` : undefined} />
    ),
  },
  tile("num_new_tickets", "New tickets", "Tickets nobody has started on.", Ticket, "tickets.view", "/tickets?view=new", (n) => n.new_tickets!, "blue"),
  tile("num_unassigned_tickets", "Unassigned", "Open tickets without a technician.", Ticket, "tickets.view", "/tickets?view=unassigned", (n) => n.unassigned_tickets!, "yellow"),
  tile("num_overdue_tickets", "Overdue", "Open tickets past their due date.", Ticket, "tickets.view", "/tickets?view=overdue", (n) => n.overdue_tickets!, "red", "green"),
  tile("num_servers_offline", "Servers offline", "Servers that are not connected now.", PowerOff, "devices.view", "/devices?role=server&online=false", (n) => n.servers_offline!, "red", "green"),
  tile("num_failed_updates", "Failed updates", "Updates that did not install.", AlertOctagon, "devices.view", "/patching?status=failed", (n) => n.failed!, "yellow", "green"),
  tile("num_restarts", "Restart pending", "Devices that need a restart.", RotateCw, "devices.view", "/devices?reboot_pending=true", (n) => n.restarts!, "yellow", "green"),
  tile("num_lockdown", "In lockdown", "Devices cut off from the network.", Lock, "devices.view", "/devices?isolated=true", (n) => n.lockdown!, "red", "green"),
];

// ---------------------------------------------------------------- pieces of the cards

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

function HealthCard({ kind, base: { counts: n } }: CardContext) {
  // Approved devices are healthy, need attention, unhealthy, or unknown (offline workstations).
  const [attention = 0, unhealthy = 0, unknown = 0] = kind === "all" ? [n.health_attention, n.health_unhealthy, n.health_unknown] : [n.devices_attention, n.devices_unhealthy, n.devices_unknown];
  const healthy = kind === "all" ? n.health_healthy ?? 0 : Math.max(0, (n.devices ?? 0) - unhealthy - attention - unknown);
  const rows: [string, number, string][] = [
    ["Healthy", healthy, "bg-emerald-500"], ["Needs attention", attention, "bg-amber-400"], ["Unhealthy", unhealthy, "bg-red-500"], ["Unknown", unknown, "bg-ink-200"],
  ];
  return (
    <Card title="Device health" help={HEALTH_HELP}>
      <HealthBar healthy={healthy} attention={attention} unhealthy={unhealthy} unknown={unknown} />
      <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-1.5 text-[13px]">
        {rows.map(([label, count, dot]) => (
          <div key={label} className="flex items-center gap-2">
            <span className={cx("size-2 shrink-0 rounded-full", dot)} />
            <span className="flex-1 text-ink-600">{label}</span>
            <span className="font-semibold text-ink-900 tabular-nums">{count}</span>
          </div>
        ))}
      </div>
      {kind === "client" && (
        <div className="mt-2 flex items-center gap-2 border-t border-ink-100 pt-2 text-[13px]">
          <RotateCw className="size-3.5 text-ink-400" /><span className="flex-1 text-ink-600">Restart pending</span>
          <span className="font-semibold text-ink-900 tabular-nums">{n.devices_reboot_pending ?? 0}</span>
        </div>
      )}
    </Card>
  );
}

function ClientsCard({ base, user, rows }: CardContext) {
  const dev = can(user, "devices.view");
  const tix = can(user, "tickets.view");
  const clients = base.clients ?? [];
  return (
    <Card title="Clients" pad={false} actions={<Link to="/clients" className={linkClass}>View all</Link>}>
      {clients.length === 0 ? (
        <EmptyState icon={Building2} title="No clients yet" action={user.role !== "readonly" && can(user, "clients.edit") && <Link to="/clients?new=1"><Button variant="primary">Add your first client</Button></Link>} />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                <th className="px-4 py-2">Client</th>
                {dev && <><th className="px-3 py-2">Devices</th><th className="hidden w-48 px-3 py-2 @lg:table-cell">Health</th><th className="px-3 py-2">Alerts</th></>}
                {tix && <th className="px-3 py-2">Tickets</th>}
              </tr>
            </thead>
            <tbody>
              {clients.slice(0, rows).map((cl) => (
                <tr key={cl.id} className="border-b border-ink-100 last:border-0 hover:bg-ink-50">
                  <td className="px-4 py-2.5"><Link to={`/c/${cl.id}`} className="font-medium text-ink-900 hover:text-brand-700">{cl.name}</Link></td>
                  {dev && <>
                    <td className="px-3 py-2.5 tabular-nums">{cl.devices}</td>
                    <td className="hidden px-3 py-2.5 @lg:table-cell">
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
    </Card>
  );
}

function ClientDetails({ scope }: CardContext) {
  const client = scope.client!;
  const address = [client.address, [client.city, client.state, client.postal_code].filter(Boolean).join(", "), client.country].filter(Boolean).join(" · ");
  const label = (Icon: LucideIcon, text: string) => <span className="inline-flex items-center gap-1.5"><Icon className="size-3.5" />{text}</span>;
  return (
    <Card title="Client details">
      <DL items={[
        [label(Phone, "Phone"), client.phone],
        [label(Mail, "Email"), client.email && <a className="text-brand-700 hover:underline" href={`mailto:${client.email}`}>{client.email}</a>],
        [label(Globe, "Website"), client.website && (
          <a className="inline-flex items-center gap-1 text-brand-700 hover:underline" href={/^https?:\/\//.test(client.website) ? client.website : `https://${client.website}`} target="_blank" rel="noreferrer">
            <span className="min-w-0 wrap-anywhere">{client.website}</span><ExternalLink className="size-3 shrink-0" />
          </a>
        )],
        [label(MapPin, "Address"), address],
      ]} />
      {client.notes && <p className="mt-3 border-t border-ink-100 pt-3 text-[13px] whitespace-pre-wrap text-ink-600">{client.notes}</p>}
    </Card>
  );
}

function Documentation({ base: { counts: n }, scope }: CardContext) {
  const links = [["Customer contacts", n.contacts, "/contacts"], ["Credentials", n.credentials, "/credentials"], ["Knowledge base", n.documents, "/documents"],
    ["Domains", n.domains, "/domains"], ["Certificates", n.certificates, "/certificates"], ["Software and licenses", n.software, "/licenses"]] as const;
  return (
    <Card title="Documentation">
      <div className="grid grid-cols-2 gap-2 @sm:grid-cols-3 @xl:grid-cols-6">
        {links.map(([label, count, path]) => (
          <Link key={label} to={scope.to(path)} className="rounded-lg border border-ink-200 px-3 py-2.5 hover:border-brand-300 hover:bg-brand-50/40">
            <div className="text-xl font-semibold text-ink-900 tabular-nums">{count ?? 0}</div>
            <div className="text-[12px] text-ink-500">{label}</div>
          </Link>
        ))}
      </div>
    </Card>
  );
}

type CardTicket = { id: number; number: number; subject: string; status: string; priority: string; client_id: number | null; client_name: string | null; assigned_name: string | null; created_at: string; updated_at: string; target_at?: string; waiting_since?: string };

/** A list of tickets; `about` is what the list is sorted by, such as when each one is due. */
function ticketCard(id: string, title: string, what: string, icon: LucideIcon, to: string, empty: string, about: (t: CardTicket) => ReactNode, help?: string): CardDef {
  return {
    id, title, about: what, icon, perm: "tickets.view", group: "Tickets and time", on: ["all", "client"], min: 5, w: 10, loads: true, rows: ROWS,
    render: ({ data, rows, scope, kind, single }) => (
      <ListCard<CardTicket> title={title} help={help} to={scope.to(to)} list={data} rows={rows} empty={empty}>
        {(t) => (
          <Row key={t.id} to={scope.forClient(t.client_id, `/tickets/${t.id}`)} lead={<span className="hidden w-14 shrink-0 text-[13px] text-ink-500 tabular-nums @md:block">#{t.number}</span>}
            title={t.subject} sub={dots(kind === "all" && !single && t.client_name, about(t))} side={<StatusBadge value={t.priority} tones={priorityTone} dot={false} />} />
        )}
      </ListCard>
    ),
  };
}

type CardDevice = { device_id: number; device_name: string; client_id: number; client_name: string; online?: boolean };

/** A list of devices; `row` gives each one's line and what stands at the right. */
function deviceCard<T extends CardDevice>(id: string, title: string, what: string, icon: LucideIcon, to: string, empty: string, row: (d: T) => { key?: string; sub?: ReactNode; side?: ReactNode }, help?: string): CardDef {
  return {
    id, title, about: what, icon, perm: "devices.view", group: "Devices", on: ["all", "client"], min: 5, w: 5, loads: true, rows: ROWS,
    render: ({ data, rows, scope, kind, single }) => (
      <ListCard<T> title={title} help={help} to={scope.to(to)} list={data} rows={rows} empty={empty}>
        {(d) => {
          const { key, sub, side } = row(d);
          return <Row key={key ?? d.device_id} to={scope.forClient(d.client_id, `/devices/${d.device_id}`)} lead={d.online !== undefined && <OnlineDot online={d.online} />}
            title={d.device_name} sub={dots(sub, kind === "all" && !single && d.client_name)} side={side} />;
        }}
      </ListCard>
    ),
  };
}

type AgentVersions = {
  versions: { version: string; devices: number }[];
  latest: { version: string; rollout_state: "active" | "paused" | "halted" | null; rollout_stage: "pilot" | "all" | null; halted_reason: string | null } | null;
};

/** Where the newest agent's rollout stands. A build without one is used for new installs only. */
function rolloutText({ version, rollout_state, rollout_stage }: NonNullable<AgentVersions["latest"]>) {
  if (rollout_state === "halted") return `The rollout of agent ${version} stopped after failures.`;
  if (rollout_state === "paused") return `The rollout of agent ${version} is paused.`;
  if (rollout_state === "active") return rollout_stage === "pilot" ? `Agent ${version} is rolling out to the pilot devices.` : `Agent ${version} is rolling out to all devices.`;
  return `Agent ${version} is the newest build. It has no rollout.`;
}

function AgentVersionsCard({ data, scope, rows }: CardContext) {
  const { versions, latest } = data as AgentVersions;
  return (
    <Card title="Agent versions" actions={<Link to={scope.to("/admin/agent-updates")} className={linkClass}>Agent updates</Link>}>
      {latest && <p className={cx("mb-3 text-[13px]", latest.rollout_state === "halted" ? "font-medium text-red-700" : "text-ink-600")} title={latest.halted_reason ?? undefined}>{rolloutText(latest)}</p>}
      {versions.length === 0 ? <p className="py-4 text-center text-[13px] text-ink-500">No devices yet.</p>
        : <BarList items={versions.slice(0, rows).map((v) => ({ key: v.version, label: v.version === "unknown" ? "Unknown" : v.version, count: v.devices, note: v.version === latest?.version && "newest" }))} />}
    </Card>
  );
}

/** The server's own state for administrators: updates, health checks, its backup, and email that did not go out. */
function ServerCard({ data, scope }: CardContext) {
  const update = useUpdateStatus(false).data;
  const backup = useQuery({ queryKey: BACKUP_PROBLEM_KEY, queryFn: () => api.get<{ problem: BackupProblem | null }>("/system/backups/problem"), staleTime: 60_000, retry: false });
  const health = useQuery({ queryKey: ["system-health"], queryFn: () => api.get<ServerHealth>("/system/health"), refetchInterval: 60_000, retry: false });
  const failed = (data.email_failed ?? 0) as number;
  const retrying = (data.email_retrying ?? 0) as number;
  const checks = health.data?.checks.filter((c) => c.status !== "ok") ?? [];
  const wait = "Checking…";
  const lines: [string, string, string, "ok" | "bad" | "new" | "wait"][] = [
    ["Version", !update ? wait : update.available && update.latest ? `${update.version}, ${update.latest.version} is available` : update.version, "/admin/updates", !update ? "wait" : update.available ? "new" : "ok"],
    ["Health", health.isError ? "Could not be read" : !health.data ? wait : checks[0]?.title ?? "No problems", "/admin/server-health", health.isError || checks.length ? "bad" : health.data ? "ok" : "wait"],
    ["Backup", backup.isError ? "Could not be read" : !backup.data ? wait : backup.data.problem?.title ?? "No problems", "/admin/server-backups", backup.isError || backup.data?.problem ? "bad" : backup.data ? "ok" : "wait"],
    ["Email", failed ? `${plural(failed, "message")} failed in 7 days` : retrying ? `${plural(retrying, "message")} waiting for another try` : "No problems", "/admin/settings?tab=email", failed || retrying ? "bad" : "ok"],
  ];
  return (
    <Card title="Server" pad={false}>
      <ul className="divide-y divide-ink-100">
        {lines.map(([label, text, to, state]) => (
          <li key={label}>
            <Link to={scope.to(to)} className="flex items-center gap-3 px-4 py-2.5 text-[13px] hover:bg-ink-50">
              <span className={cx("size-2 shrink-0 rounded-full", { ok: "bg-emerald-500", bad: "bg-red-500", new: "bg-sky-500", wait: "bg-ink-200" }[state])} />
              <span className="w-16 shrink-0 text-ink-600">{label}</span>
              <span className={cx("min-w-0 flex-1", state === "bad" ? "font-medium text-ink-900" : "text-ink-700")}>{text}</span>
            </Link>
          </li>
        ))}
      </ul>
    </Card>
  );
}

const EXPIRY_PAGE: Record<string, string> = { domain: "/domains", certificate: "/certificates", software: "/licenses" };

// ---------------------------------------------------------------- the cards

export const CARDS: CardDef[] = [
  ...tiles,

  // Tickets and time
  {
    id: "open_tickets", title: "Open tickets", about: "The open tickets that changed last.", icon: Ticket, perm: "tickets.view", group: "Tickets and time", on: ["client"], min: 5, w: 10,
    render: ({ base, scope }) => (
      <Card title="Open tickets" pad={false} actions={<Link to={scope.to("/tickets")} className={linkClass}>View all</Link>}>
        {!base.tickets?.length ? (
          <p className="py-8 text-center text-[13px] text-ink-500">No open tickets for this client.</p>
        ) : (
          <ul className="divide-y divide-ink-100">
            {base.tickets.map((t) => (
              <li key={t.id}>
                <Link to={scope.to(`/tickets/${t.id}`)} className="flex items-center gap-3 px-4 py-2.5 hover:bg-ink-50">
                  <span className="w-12 shrink-0 text-[13px] text-ink-500 tabular-nums @md:w-14">#{t.number}</span>
                  <span className="min-w-0 flex-1 truncate text-sm text-ink-900">{t.subject}</span>
                  <span className="hidden w-16 shrink-0 text-right @md:inline"><StatusBadge value={t.priority} tones={priorityTone} dot={false} /></span>
                  <span className="w-[5.5rem] shrink-0"><StatusBadge value={t.status} tones={ticketStatusTone} /></span>
                  <span className="hidden w-28 truncate text-right text-[12px] text-ink-500 @xl:block">{t.assigned_name ?? "Unassigned"}</span>
                </Link>
              </li>
            ))}
          </ul>
        )}
      </Card>
    ),
  },
  ticketCard("my_tickets", "My tickets", "Open tickets assigned to you, most urgent first.", UserCheck, "/tickets?view=mine", "No open tickets are assigned to you.", (t) => dots(titleCase(t.status), `updated ${timeAgo(t.updated_at)}`)),
  ticketCard("unassigned_tickets", "Unassigned tickets", "Open tickets without a technician, oldest first.", UserX, "/tickets?view=unassigned", "Every open ticket has a technician.", (t) => `opened ${timeAgo(t.created_at)}`),
  ticketCard("late_tickets", "Late tickets", "Tickets past their due date or SLA target, or less than two hours from it.", Hourglass, "/tickets?view=sla", "No ticket is late.",
    (t) => <>{t.target_at && <span className={cx(new Date(t.target_at) < new Date() && "font-medium text-red-700")}>due {timeAgo(t.target_at)}</span>} · {t.assigned_name ?? "Unassigned"}</>),
  ticketCard("waiting_tickets", "On hold tickets", "Tickets on hold, the longest without a message first.", CirclePause, "/tickets?view=on_hold", "No ticket is on hold.",
    (t) => dots(`last message ${timeAgo(t.waiting_since)}`, t.assigned_name ?? "Unassigned")),
  {
    id: "ticket_trend", title: "Tickets opened and closed", about: "How many tickets came in and how many were finished, day by day.", icon: TrendingUp, perm: "tickets.view", group: "Tickets and time",
    on: ["all", "client"], min: 5, w: 10, loads: true, days: { choices: [7, 14, 30], initial: 30 },
    render: ({ data, days }) => <Card title="Tickets opened and closed"><TrendChart days={data.days.slice(-days)} /></Card>,
  },
  {
    id: "my_time", title: "My time", about: "The time you logged today and this week, and your running timer.", icon: Timer, perm: "tickets.view", group: "Tickets and time", on: ["all"], min: 5, w: 5, loads: true,
    render: ({ data, scope }) => (
      <Card title="My time" actions={<Link to={scope.to("/time")} className={linkClass}>View all</Link>}>
        <div className="mb-3 flex flex-wrap items-baseline gap-x-5 gap-y-1 text-[13px] text-ink-600">
          <span><span className="text-xl font-semibold text-ink-900 tabular-nums">{fmtMinutes(data.today)}</span> today</span>
          <span><span className="font-semibold text-ink-900 tabular-nums">{fmtMinutes(data.week)}</span> this week</span>
          {data.timer_started_at && <Badge tone="blue" dot>Timer started {timeAgo(data.timer_started_at)}</Badge>}
        </div>
        <DayColumns days={data.days} />
      </Card>
    ),
  },
  {
    id: "unbilled_time", title: "Unbilled time", about: "Billable time that is on no invoice yet, by client.", icon: Timer, perm: "billing.view", msp: true, group: "Tickets and time", on: ["all"], min: 5, w: 5, loads: true, rows: ROWS,
    render: ({ data, rows, scope }) => (
      <ListCard<{ client_id: number; client_name: string; minutes: number; oldest_at: string }> title="Unbilled time" to="/unbilled" list={data} rows={rows} empty="All billable time is on an invoice."
        note={data.minutes > 0 && <p className="border-b border-ink-100 px-4 py-2.5 text-[13px] text-ink-600"><span className="text-xl font-semibold text-ink-900 tabular-nums">{fmtMinutes(data.minutes)}</span> in all</p>}>
        {(u) => <Row key={u.client_id} to={scope.forClient(u.client_id, "/unbilled")} title={u.client_name} sub={`since ${fmtDate(u.oldest_at)}`} side={fmtMinutes(u.minutes)} />}
      </ListCard>
    ),
  },

  // Devices
  {
    id: "health", title: "Device health", about: "How many devices are healthy, need attention, or are unhealthy.", icon: HeartPulse, perm: "devices.view", group: "Devices", on: ["all", "client"], min: 4, w: 5,
    render: (c) => <HealthCard {...c} />,
  },
  {
    id: "attention", title: "Needs attention", about: "Counts of what to fix on devices, each a link to the list.", icon: AlertOctagon, perm: "devices.view", group: "Devices", on: ["all", "client"], min: 4, w: 5,
    render: (c) => {
      const n = counts(c);
      const to = c.scope.to;
      return (
        <Card title="Needs attention">
          <div className="-mx-2 -my-1">
            <IssueRow icon={PowerOff} label="Servers offline" count={n.servers_offline ?? 0} to={to("/devices?role=server&online=false")} />
            <IssueRow icon={ShieldAlert} label="Active threats" count={n.active_threats ?? 0} to={to("/antivirus")} />
            <IssueRow icon={Lock} label="Devices in lockdown" count={n.lockdown!} to={to("/devices?isolated=true")} />
            <IssueRow icon={AlertOctagon} label="Failed updates" count={n.failed!} to={to("/patching?status=failed")} tone="yellow" />
            <IssueRow icon={RotateCw} label="Restart pending" count={n.restarts!} to={to("/devices?reboot_pending=true")} tone="yellow" />
            <IssueRow icon={UserCheck} label="Awaiting approval" count={n.devices_pending ?? 0} to={to("/devices?approval=pending")} tone="blue" />
            {c.kind === "all" && <>
              <IssueRow icon={Wrench} label="In maintenance mode" count={n.in_maintenance ?? 0} to={to("/devices?maintenance=true")} tone="blue" />
              <IssueRow icon={CalendarClock} label="Jobs running" count={n.jobs_running ?? 0} to={to("/jobs?status=active")} tone="blue" />
            </>}
          </div>
        </Card>
      );
    },
  },
  {
    id: "alerts", title: "Open alerts", about: "The newest alerts nobody has resolved.", icon: BellRing, perm: "devices.view", group: "Devices", on: ["all", "client"], min: 5, w: 10, loads: true, rows: rowsFrom(12),
    render: ({ data, rows, scope, kind, single }) => (
      <ListCard<{ id: number; title: string; severity: string; triggered_at: string; device_id: number | null; device_name: string | null; client_id: number | null; client_name: string | null }>
        title="Open alerts" to={scope.to("/alerts")} list={data} rows={rows} empty="No open alerts.">
        {(a) => (
          <li key={a.id} className="flex items-center gap-3 px-4 py-2.5">
            <span className="w-[4.75rem] shrink-0"><StatusBadge value={a.severity} tones={severityTone} /></span>
            <div className="min-w-0 flex-1">
              <p className="truncate text-sm text-ink-900">{a.title}</p>
              <p className="truncate text-[12px] text-ink-500">
                {dots(a.device_id && <Link to={scope.forClient(a.client_id, `/devices/${a.device_id}`)} className="font-medium text-ink-700 hover:underline">{a.device_name}</Link>,
                  kind === "all" && !single && a.client_name, timeAgo(a.triggered_at))}
              </p>
            </div>
          </li>
        )}
      </ListCard>
    ),
  },
  deviceCard<CardDevice & { last_seen_at: string | null; in_maintenance: boolean | null }>("servers_offline", "Servers offline", "Servers that are not connected, the longest offline first.", PowerOff,
    "/devices?role=server&online=false", "Every server is online.", (d) => ({ sub: d.last_seen_at ? `last seen ${timeAgo(d.last_seen_at)}` : "never connected", side: d.in_maintenance && <Badge tone="blue">Maintenance</Badge> })),
  deviceCard<CardDevice & { volume: string; free: number; total: number; used_percent: number }>("full_disks", "Disks almost full", "Volumes with 10% or less free space, fullest first.", HardDrive,
    "/devices", "Every volume has more than 10% free.", (d) => ({ key: `${d.device_id} ${d.volume}`, sub: `${d.volume} ${fmtBytes(d.free)} free of ${fmtBytes(d.total)}`, side: <Badge tone={d.used_percent >= 95 ? "red" : "yellow"}>{Math.floor(d.used_percent)}%</Badge> }),
    "Volumes left out of disk alerts are left out here too."),
  deviceCard<CardDevice & { reboot_pending_since: string | null }>("restarts", "Restart pending", "Devices that need a restart, the longest waiting first.", RotateCw, "/devices?reboot_pending=true", "No device needs a restart.",
    (d) => ({ sub: d.reboot_pending_since && `since ${fmtDate(d.reboot_pending_since)}` })),
  deviceCard<CardDevice & { created_at: string; os_name: string | null }>("new_devices", "Devices to approve", "New devices that wait for a technician to let them in.", UserCheck, "/devices?approval=pending", "No device waits for approval.",
    (d) => ({ sub: dots(d.os_name, `added ${timeAgo(d.created_at)}`) })),
  deviceCard<CardDevice & { last_seen_at: string | null }>("stale_devices", "Not seen for 30 days", "Devices that may be lost, retired, or without a working agent.", Laptop, "/devices?online=false", "Every device connected in the last 30 days.",
    (d) => ({ sub: d.last_seen_at ? `last seen ${timeAgo(d.last_seen_at)}` : "never connected" })),
  {
    id: "device_types", title: "Device types", about: "How many laptops, desktops, tablets, servers, and virtual machines there are, and their Windows versions.", icon: Monitor, perm: "devices.view", group: "Devices",
    on: ["all", "client"], min: 5, w: 5, loads: true,
    render: ({ data }) => {
      const { types, systems } = data as { types: { type: DeviceType; devices: number }[]; systems: { name: string; devices: number }[] };
      return (
        <Card title="Device types">
          {types.length === 0 ? <p className="py-4 text-center text-[13px] text-ink-500">No devices yet.</p> : (
            <div className="grid gap-x-8 gap-y-5 @xl:grid-cols-2">
              <BarList items={types.map((t) => ({ key: t.type, label: deviceTypeLabel(t.type), count: t.devices }))} />
              <BarList items={systems.map((s) => ({ key: s.name, label: s.name, count: s.devices }))} />
            </div>
          )}
        </Card>
      );
    },
  },
  {
    id: "agent_versions", title: "Agent versions", about: "Which agent versions devices run, and how the newest one is rolling out.", icon: CircleFadingArrowUp, perm: "devices.view", group: "Devices",
    on: ["all", "client"], min: 4, w: 5, loads: true, rows: ROWS, render: (c) => <AgentVersionsCard {...c} />,
  },
  {
    id: "remote_sessions", title: "Remote sessions", about: "Who is connected to which device now.", icon: ScreenShare, perm: "devices.view", group: "Devices", on: ["all", "client"], min: 5, w: 5, loads: true, rows: ROWS,
    render: ({ data, rows, scope, kind, single }) => (
      <ListCard<{ id: string; device_id: number | null; device_name: string | null; client_id: number | null; client_name: string | null; user_name: string | null; guest_name: string | null; connected_at: string }>
        title="Remote sessions" to={scope.to("/remote-sessions")} list={data} rows={rows} empty="Nobody is connected to a device.">
        {(s) => <Row key={s.id} to={s.device_id ? scope.forClient(s.client_id, `/devices/${s.device_id}`) : undefined} title={s.device_name ?? "Unknown device"}
          sub={dots(s.guest_name ? `${s.guest_name} (guest)` : s.user_name, kind === "all" && !single && s.client_name)} side={`since ${new Date(s.connected_at).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })}`} />}
      </ListCard>
    ),
  },
  {
    id: "activity", title: "Recent activity", about: "What devices and the server reported last.", icon: Activity, perm: "devices.view", group: "Devices", on: ["all", "client"], min: 4, w: 5, rows: { choices: [5, 10, 15], initial: 10 },
    render: ({ base, rows, scope, kind, single }) => (
      <Card title="Recent activity" actions={<Link to={scope.to("/activity")} className={linkClass}>View all</Link>}>
        <ActivityFeed items={base.activity.slice(0, rows)} showClient={kind === "all" && !single} />
      </Card>
    ),
  },

  // Updates and security
  {
    id: "failed_updates", title: "Failed updates", about: "Updates that did not install, those on the most devices first.", icon: RefreshCcw, perm: "devices.view", group: "Updates and security", on: ["all", "client"], min: 5, w: 5, loads: true, rows: ROWS,
    render: ({ data, rows, scope }) => (
      <ListCard<{ kind: string; update_id: string; title: string; kb: string | null; failure_code: string | null; devices: number; failed_at: string | null; device_name: string | null; device_id: number | null; client_id: number | null }>
        title="Failed updates" to={scope.to("/patching?status=failed")} list={data} rows={rows} empty="No update has failed.">
        {(u) => <Row key={`${u.kind} ${u.update_id}`} to={u.device_id ? scope.forClient(u.client_id, `/devices/${u.device_id}`) : scope.to(`/patching?${u.kind === "software" ? "tab=software&" : ""}status=failed`)} title={u.title}
          sub={dots(u.device_name, u.failure_code, u.failed_at && timeAgo(u.failed_at))} side={u.devices > 1 && plural(u.devices, "device")} />}
      </ListCard>
    ),
  },
  { ...deviceCard<CardDevice & { pending: number }>("most_updates", "Most updates waiting", "Devices with the most updates that are not installed yet.", RefreshCcw, "/patching", "Every device is up to date.", (d) => ({ side: plural(d.pending, "update") })), group: "Updates and security" },
  {
    id: "threats", title: "Threats and lockdown", about: "Active threats, and the devices cut off from the network.", icon: ShieldAlert, perm: "devices.view", group: "Updates and security", on: ["all", "client"], min: 5, w: 5, loads: true, rows: ROWS,
    render: ({ data, rows, scope, kind, single }) => {
      type Threat = CardDevice & { id?: number; name?: string; severity?: string; detected_at?: string; isolation_changed_at?: string | null; isolation_reason?: string | null };
      const { items, total, locked } = data as ListData<Threat> & { locked: ListData<Threat> };
      return (
        <ListCard<Threat> title="Threats and lockdown" to={scope.to("/antivirus")} list={{ items: [...locked.items, ...items], total: total + locked.total }} rows={rows} empty="No active threats, and no device in lockdown.">
          {(t) => (t.id
            ? <Row key={`t${t.id}`} to={scope.forClient(t.client_id, `/devices/${t.device_id}`)} title={t.name} sub={dots(t.device_name, kind === "all" && !single && t.client_name, timeAgo(t.detected_at))} side={<StatusBadge value={t.severity} tones={severityTone} />} />
            : <Row key={`l${t.device_id}`} to={scope.forClient(t.client_id, `/devices/${t.device_id}`)} title={t.device_name} sub={dots(kind === "all" && !single && t.client_name, t.isolation_reason, t.isolation_changed_at && timeAgo(t.isolation_changed_at))} side={<Badge tone="red" dot>Lockdown</Badge>} />)}
        </ListCard>
      );
    },
  },
  {
    id: "backup_problems", title: "Backup problems", about: "Backups that failed, were missed, or ended with a warning.", icon: DatabaseBackup, perm: "devices.view", group: "Updates and security", on: ["all", "client"], min: 5, w: 5, loads: true, rows: ROWS,
    render: ({ data, rows, scope, kind, single }) => (
      <ListCard<{ id: number; name: string; health: keyof typeof BACKUP_HEALTH; health_reason: string; last_success_at: string | null; client_name: string }>
        title="Backup problems" to={scope.to("/backups")} list={data} rows={rows} empty={data.monitors ? `No problems with ${plural(data.monitors, "backup")}.` : "No backups are monitored yet."}>
        {(b) => <Row key={b.id} to={scope.to("/backups")} title={b.name} sub={dots(kind === "all" && !single && b.client_name, b.last_success_at ? `last good ${timeAgo(b.last_success_at)}` : "no good backup yet")}
          side={<Badge tone={BACKUP_HEALTH[b.health]?.tone} dot>{BACKUP_HEALTH[b.health]?.label ?? b.health}</Badge>} />}
      </ListCard>
    ),
  },
  {
    id: "configuration_failures", title: "Configuration failures", about: "Configurations with settings that could not be applied, and on how many devices.", icon: Settings2, perm: "devices.view", group: "Updates and security",
    on: ["all", "client"], min: 5, w: 5, loads: true, rows: ROWS,
    render: ({ data, rows, scope }) => (
      <ListCard<{ id: number; name: string; devices: number; since: string | null }> title="Configuration failures" to={scope.to("/configurations")} list={data} rows={rows} empty="No configuration has failed.">
        {(g) => <Row key={g.id} to={scope.to(`/configurations/${g.id}`)} title={g.name} sub={g.since && `last failure ${timeAgo(g.since)}`} side={plural(g.devices, "device")} />}
      </ListCard>
    ),
  },
  {
    id: "admin_requests", title: "Admin access requests", about: "Requests for administrator rights that wait for an answer.", icon: ShieldUser, perm: "jit.view", group: "Updates and security", on: ["all", "client"], min: 5, w: 5, loads: true, rows: ROWS,
    render: ({ data, rows, scope, kind, single }) => (
      <ListCard<CardDevice & { id: number; kind: string; display_name: string | null; requester_name: string | null; reason: string | null; needs_security: boolean; created_at: string; expires_at: string }>
        title="Admin access requests" to={scope.to("/jit")} list={data} rows={rows} empty="No request is waiting.">
        {(r) => <Row key={r.id} to={scope.to(`/jit/requests/${r.id}`)} title={r.display_name || kindLabel(r.kind)} sub={dots(r.requester_name, r.device_name, kind === "all" && !single && r.client_name)}
          side={<>{r.needs_security && <Badge tone="yellow" className="mr-2">Security</Badge>}{timeAgo(r.created_at)}</>} />}
      </ListCard>
    ),
  },

  // Clients and documentation
  { id: "clients", title: "Clients", about: "Each client's devices, health, alerts, and tickets, those with problems first.", icon: Building2, msp: true, group: "Clients and documentation", on: ["all"], min: 7, w: 10, rows: { choices: [5, 12, 25, 50], initial: 12 }, render: (c) => <ClientsCard {...c} /> },
  { id: "client_details", title: "Client details", about: "Phone, email, website, address, and notes.", icon: Building2, group: "Clients and documentation", on: ["client"], min: 4, w: 5, render: (c) => <ClientDetails {...c} /> },
  {
    id: "custom_fields", title: "Custom fields", about: "The client's custom fields. The card takes no space while no fields are defined.", icon: ListPlus, group: "Clients and documentation", on: ["client"], min: 4, w: 5,
    render: ({ scope, user }) => (
      <CustomFieldsCard path={`/clients/${scope.clientId}/custom-fields`} canEdit={user.role !== "readonly" && can(user, "clients.edit")} canReveal={can(user, "credentials.reveal")}
        manageLink={user.role !== "readonly" && can(user, "automation.edit") ? "/custom-fields" : undefined} />
    ),
  },
  {
    id: "contacts", title: "Contacts", about: "The client's contacts with phone and email, the primary contact first.", icon: Contact, perm: "docs.view", group: "Clients and documentation", on: ["client"], min: 5, w: 5, loads: true, rows: ROWS,
    render: ({ data, rows, scope }) => (
      <ListCard<{ id: number; name: string; title: string | null; email: string | null; phone: string | null; extension: string | null; is_primary: boolean; is_billing: boolean; is_technical: boolean }>
        title="Contacts" to={scope.to("/contacts")} list={data} rows={rows} empty="No contacts yet.">
        {(k) => (
          <li key={k.id} className="px-4 py-2.5 text-[13px]">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="text-sm text-ink-900">{k.name}</span>
              {k.is_primary && <Badge tone="brand">Primary</Badge>}{k.is_billing && <Badge>Billing</Badge>}{k.is_technical && <Badge>Technical</Badge>}
            </div>
            <p className="text-[12px] break-words text-ink-500">
              {dots(k.title, k.phone && <><a href={`tel:${k.phone}`} className="text-brand-700 hover:underline">{k.phone}</a>{k.extension && ` ext. ${k.extension}`}</>, k.email && <a href={`mailto:${k.email}`} className="text-brand-700 hover:underline">{k.email}</a>)}
            </p>
          </li>
        )}
      </ListCard>
    ),
  },
  { id: "documentation", title: "Documentation", about: "How many contacts, credentials, articles, domains, certificates, and licenses are on file.", icon: BookOpen, perm: ["docs.view", "credentials.view"], group: "Clients and documentation", on: ["client"], min: 5, w: 10, render: (c) => <Documentation {...c} /> },
  {
    id: "renewals", title: "Renewals", about: "Domains, certificates, and licenses that expire in the next 45 days.", icon: CalendarClock, perm: "docs.view", group: "Clients and documentation", on: ["all", "client"], min: 5, w: 5, loads: true, rows: rowsFrom(8),
    render: ({ data, rows, scope, kind, single }) => {
      const list = data as ListData<{ kind: string; id: number; name: string; expires_at: string; client_id: number; client_name: string }>;
      const more = list.total - Math.min(rows, list.items.length);
      return (
        <Card title="Renewals" actions={<span className="text-[12px] text-ink-500">next 45 days</span>}>
          {list.items.length === 0 ? <p className="py-4 text-center text-[13px] text-ink-500">Nothing is expiring soon.</p> : (
            <ul className="space-y-2 text-[13px]">
              {list.items.slice(0, rows).map((e) => (
                <li key={e.kind + e.id} className="flex items-center justify-between gap-2">
                  <span className="min-w-0">
                    <span className="block truncate"><span className="text-ink-500">{titleCase(e.kind)}</span> <Link to={scope.forClient(e.client_id, EXPIRY_PAGE[e.kind] ?? "/domains")} className="font-medium text-ink-900 hover:underline">{e.name}</Link></span>
                    {kind === "all" && !single && <span className="block truncate text-[12px] text-ink-500">{e.client_name}</span>}
                  </span>
                  <Expiry date={e.expires_at} />
                </li>
              ))}
              {more > 0 && <li className="text-ink-500">and {more} more</li>}
            </ul>
          )}
        </Card>
      );
    },
  },

  { id: "server", title: "Server", about: "This IT-Kajigger server: its version, health, backup, and email that did not go out.", icon: Server, perm: "admin", group: "Server", on: ["all"], min: 5, w: 5, loads: true, render: (c) => <ServerCard {...c} /> },
];

const byId = new Map(CARDS.map((c) => [c.id, c]));
export const cardDef = (id: string) => byId.get(id);
export const minWidth = (id: string) => byId.get(id)?.min;

/** Whether a card is for this dashboard, this technician, and this operating mode. */
export function allowed(def: CardDef | undefined, kind: Kind, user: User, single: boolean): boolean {
  return !!def && def.on.includes(kind) && !(def.msp && single) && (!def.perm || can(user, def.perm));
}

// ---------------------------------------------------------------- the built-in layouts

const row = (ids: string[]): CardPlace[] => {
  let x = 0;
  return ids.map((id) => {
    const w = ids.length === 5 ? 3 : ids.length === 4 ? (x === 12 ? 3 : 4) : 5;
    const place = { id, x, w };
    x += w;
    return place;
  });
};

/** The layout until a technician or an administrator arranges another. It follows the role: cards a role cannot see leave no holes. */
export function builtIn(kind: Kind, user: User): CardPlace[] {
  const dev = can(user, "devices.view");
  const tix = can(user, "tickets.view");
  const device = ["num_devices_online", "num_alerts", "num_threats", "num_updates"];
  if (kind === "all") {
    return [
      ...row(dev ? [...device, ...(tix ? ["num_open_tickets"] : [])] : tix ? ["num_new_tickets", "num_unassigned_tickets", "num_overdue_tickets", "num_open_tickets"] : []),
      { id: "clients", x: 0, w: dev ? 10 : 15 },
      { id: "alerts", x: 0, w: 10 },
      ...["health", "attention", "activity"].map((id) => ({ id, x: 10, w: 5 })),
    ];
  }
  const renewals = can(user, "docs.view");
  return [
    ...row([...(dev ? device : []), ...(tix ? ["num_open_tickets"] : [])]),
    { id: "open_tickets", x: 0, w: 10 },
    { id: "health", x: 0, w: renewals ? 5 : 10 },
    { id: "renewals", x: dev ? 5 : 0, w: dev ? 5 : 10 },
    { id: "documentation", x: 0, w: 10 },
    ...["client_details", "custom_fields", "activity"].map((id) => ({ id, x: 10, w: 5 })),
  ];
}
