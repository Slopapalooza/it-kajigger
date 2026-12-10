// Alerts: every triggered policy condition, with acknowledge, resolve, and ticket actions inline.
import { useQuery } from "@tanstack/react-query";
import { BellRing, CheckCircle2, DatabaseBackup, Send, SlidersHorizontal } from "lucide-react";
import { Link } from "react-router";
import { severityTone, StatusBadge } from "@/components/bits";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, EmptyState, HelpTip, PageHeader, Select } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, type List } from "@/lib/api";
import { useCan, useIsAdmin, useScope } from "@/lib/scope";
import { AlertActions, AlertTicket } from "./AlertActions";
import { AlertDrawer } from "./AlertDrawer";
import { useParam } from "./lists";
import { Ago, alertStatusTone, clientColumn, ClientLink, dash, DeviceWithClient, TabBar } from "./parts";
import type { Alert } from "./types";

const STATUSES = ["open", "acknowledged", "resolved", "all"];

export default function Alerts() {
  const scope = useScope();
  const canWrite = useCan("devices.manage");
  const isAdmin = useIsAdmin();
  const [statusParam, setStatus] = useParam("status", "open");
  const status = STATUSES.includes(statusParam) ? statusParam : "open";
  const [severity, setSeverity] = useParam("severity");
  const [openParam, setOpen] = useParam("open");
  const openId = Number(openParam) > 0 ? Number(openParam) : null;
  const list = useList<Alert>("/rmm/alerts", { ...scope.query, status, severity }, { refetchInterval: 15_000 });

  const count = (s: string) => ({
    queryKey: ["list", "/rmm/alerts", "count", s, scope.query],
    queryFn: () => api.get<List<Alert>>("/rmm/alerts", { ...scope.query, status: s, limit: 1 }),
    refetchInterval: 15_000,
  });
  const openCount = useQuery(count("open"));
  const ackCount = useQuery(count("acknowledged"));

  const columns: Column<Alert>[] = [
    {
      key: "severity",
      header: <span className="inline-flex items-center gap-1">Severity<HelpTip>Set by the policy condition that raised the alert. Each notification channel can skip alerts below a minimum severity.</HelpTip></span>,
      cell: (a) => (
        <div>
          <StatusBadge value={a.severity} tones={severityTone} />
          {/* The age column is hidden below 1280px so the actions stay in view; the age shows here instead. */}
          <Ago ts={status === "resolved" ? a.resolved_at : a.triggered_at} className="mt-1 block text-[12px] whitespace-nowrap text-ink-500 xl:hidden" />
        </div>
      ),
    },
    {
      key: "title",
      header: (
        <span className="inline-flex items-center gap-1">
          Alert
          <HelpTip>
            One alert per device and condition. If the condition has Resolve automatically on, the alert resolves itself once the condition clears;
            otherwise it stays until someone resolves it. Acknowledged means someone is on it.
          </HelpTip>
        </span>
      ),
      cell: (a) => (
        <div className="max-w-lg min-w-44">
          <div className="font-medium text-ink-900">{a.title}</div>
          {a.message && <div className="text-[12.5px] text-ink-500">{a.message}</div>}
        </div>
      ),
    },
    {
      key: "device_name", header: "Device",
      cell: (a) => (a.kind === "backup" && !a.device_id && a.data?.backup_monitor_id
        ? <Link to={`/c/${a.client_id}/backups?open=${a.data.backup_monitor_id}`} className="inline-flex items-center gap-1.5 font-medium whitespace-nowrap text-ink-900 hover:text-brand-700"><DatabaseBackup className="size-3.5 text-ink-400" />Backup monitor</Link>
        : <DeviceWithClient id={a.device_id} clientId={a.client_id} name={a.device_name} online={a.device_online} clientName={scope.clientId ? null : a.client_name} />),
    },
    ...(scope.clientId ? [] : [{ key: "client_name", header: "Client", className: clientColumn, cell: (a: Alert) => <ClientLink id={a.client_id} name={a.client_name} /> } satisfies Column<Alert>]),
    ...(status === "all" || status === "acknowledged" ? [{
      key: "status", header: "Status",
      cell: (a: Alert) => (
        <div>
          <StatusBadge value={a.status} tones={alertStatusTone} />
          {a.status === "acknowledged" && a.acknowledged_by_name && <div className="mt-0.5 text-[12px] whitespace-nowrap text-ink-500">by {a.acknowledged_by_name}</div>}
        </div>
      ),
    } satisfies Column<Alert>] : []),
    {
      key: "triggered_at", header: status === "resolved" ? "Resolved" : "Age", className: "hidden xl:table-cell",
      cell: (a) => <Ago ts={status === "resolved" ? a.resolved_at : a.triggered_at} className="text-ink-600" />,
    },
    { key: "ticket", header: "Ticket", cell: (a) => (a.status === "resolved" && !a.ticket_id ? dash : <AlertTicket alert={a} />) },
    ...(canWrite && status !== "resolved" ? [{ key: "actions", header: "", className: "text-right", cell: (a: Alert) => <AlertActions alert={a} /> } satisfies Column<Alert>] : []),
  ];

  return (
    <>
      <PageHeader
        icon={BellRing}
        title="Alerts"
        subtitle={<ScopeNote />}
        actions={
          <>
            {/* Alert conditions live in each policy; where alerts are sent is set under Administration > Notifications. */}
            <Link to="/policies"><Button icon={SlidersHorizontal}>Alert conditions</Button></Link>
            {isAdmin && <Link to="/admin/notifications"><Button icon={Send}>Alert notifications</Button></Link>}
          </>
        }
      />
      <TabBar
        value={status}
        onChange={setStatus}
        tabs={[
          { id: "open", label: "Open", count: openCount.data?.total, alert: true },
          { id: "acknowledged", label: "Acknowledged", count: ackCount.data?.total },
          { id: "resolved", label: "Resolved" },
          { id: "all", label: "All" },
        ]}
      />
      <DataTable
        columns={columns}
        list={list}
        onRowClick={(a) => setOpen(String(a.id))}
        searchPlaceholder="Search alerts…"
        toolbar={
          <Select className="w-44" aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Any severity</option>
            <option value="critical">Critical</option>
            <option value="critical,major">Major and above</option>
            <option value="critical,major,moderate">Moderate and above</option>
            <option value="minor,none">Minor and informational</option>
          </Select>
        }
        empty={
          list.q || severity ? <EmptyState icon={BellRing} title="No alerts match" />
            : status === "open" ? <EmptyState icon={CheckCircle2} title="No open alerts" />
            : <EmptyState icon={BellRing} title={status === "all" ? "No alerts yet" : `No ${status} alerts`} />
        }
      />
      <AlertDrawer id={openId} onClose={() => setOpen("")} />
    </>
  );
}
