// Activity feed as a paged table. Used by the Activity page and the device's Activity tab.
import { Activity as ActivityIcon, AlertTriangle, CheckCircle2, Info, XCircle, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { DataTable, type Column, type ListState } from "@/components/table";
import { cx, EmptyState, Select, Tooltip } from "@/components/ui";
import { Link } from "react-router";
import { alertHref } from "./AlertDrawer";
import { Ago, ClientLink, dash, DeviceLink, sentence } from "./parts";
import type { Activity } from "./types";

const icons: Record<string, [LucideIcon, string, string]> = {
  info: [Info, "text-sky-500", "Information"], success: [CheckCircle2, "text-emerald-500", "Success"],
  warning: [AlertTriangle, "text-amber-500", "Warning"], error: [XCircle, "text-red-500", "Error"],
};

/** Kind filters; the server matches each as a prefix of the event kind ("agent" finds "agent.update_offered"). */
export const activityKinds: [string, string][] = [
  ["device", "Devices"], ["agent", "Agent updates"], ["alert", "Alerts"], ["job", "Jobs"], ["patch", "Patching"], ["threat", "Threats"], ["lockdown", "Lockdown"],
  ["backup", "Backups"], ["remote", "Remote control"], ["ghost", "Ghost Shell"], ["ticket", "Tickets"],
];

/** "agent.update_offered" as "Agent update offered"; a repeated first word ("agent.agent_updated") is said once. */
function kindLabel(kind: string): string {
  const [head, rest] = kind.split(/\.(.*)/s);
  return sentence(rest && head && rest.startsWith(`${head}_`) ? rest : kind);
}

export function ActivityFilters({ severity, kind, onSeverity, onKind }: { severity: string; kind: string; onSeverity: (v: string) => void; onKind: (v: string) => void }) {
  return (
    <>
      <Select className="w-40" aria-label="Severity" value={severity} onChange={(e) => onSeverity(e.target.value)}>
        <option value="">Any severity</option>
        <option value="error">Errors</option>
        <option value="warning">Warnings</option>
        <option value="success">Successes</option>
        <option value="info">Information</option>
      </Select>
      <Select className="w-40" aria-label="Kind" value={kind} onChange={(e) => onKind(e.target.value)}>
        <option value="">All activity</option>
        {activityKinds.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </Select>
    </>
  );
}

export function ActivityTable({ list, showDevice, showClient, toolbar, filtered }: { list: ListState<Activity>; showDevice?: boolean; showClient?: boolean; toolbar?: ReactNode; filtered?: boolean }) {
  const columns: Column<Activity>[] = [
    {
      key: "severity", header: "", className: "w-8 pr-0",
      cell: (a) => {
        const [Icon, color, label] = icons[a.severity] ?? icons.info!;
        return <Tooltip content={label}><Icon className={cx("size-4", color)} /></Tooltip>;
      },
    },
    {
      key: "message", header: "Event",
      cell: (a) => {
        const alertID = a.data?.alert_id;
        return typeof alertID === "number"
          ? <Link to={alertHref(alertID, a.client_id)} className="text-ink-900 hover:text-brand-700 hover:underline">{a.message}</Link>
          : <span className="text-ink-900">{a.message}</span>;
      },
    },
    ...(showDevice ? [{ key: "device_name", header: "Device", cell: (a: Activity) => <DeviceLink id={a.device_id} clientId={a.client_id} name={a.device_name} /> } satisfies Column<Activity>] : []),
    ...(showClient ? [{ key: "client_name", header: "Client", wide: true, cell: (a: Activity) => <ClientLink id={a.client_id} name={a.client_name} /> } satisfies Column<Activity>] : []),
    { key: "kind", header: "Kind", className: "hidden xl:table-cell", cell: (a) => <span className="whitespace-nowrap text-ink-600">{kindLabel(a.kind)}</span> },
    { key: "user_name", header: "Technician", className: "hidden xl:table-cell", cell: (a) => a.user_name ?? dash },
    { key: "ts", header: "When", className: "text-right", cell: (a) => <Ago ts={a.ts} className="text-ink-600" /> },
  ];
  return (
    <DataTable
      columns={columns}
      list={list}
      dense
      toolbar={toolbar}
      searchPlaceholder="Search activity…"
      empty={<EmptyState icon={ActivityIcon} title={list.q || filtered ? "No activity matches" : "No activity yet"}>{list.q || filtered ? null : "Device events, alerts, jobs, and technician actions are recorded here."}</EmptyState>}
    />
  );
}
