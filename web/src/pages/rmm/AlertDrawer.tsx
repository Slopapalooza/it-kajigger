// One alert in a drawer: what triggered, where, its state, and the same actions as the list. Opened from the Alerts
// page with ?open=<alert id>, which is also what other pages link to.
import { useQuery } from "@tanstack/react-query";
import { BellRing, DatabaseBackup } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { severityTone, StatusBadge } from "@/components/bits";
import { UpdateIcon } from "@/components/SoftwareIcon";
import { Drawer, EmptyState, ErrorNote, Loading } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useMode, useScope } from "@/lib/scope";
import { AlertActions, AlertTicket } from "./AlertActions";
import { alertStatusTone, ClientLink, DeviceLink, LabelBadge, sentence } from "./parts";
import { patchSeverityTone } from "./patchTerms";
import type { Alert, FailedUpdate } from "./types";

/** Link target that opens one alert. */
export const alertHref = (id: number, clientId?: number | null) => `${clientId ? `/c/${clientId}` : ""}/alerts?status=all&open=${id}`;

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[8.5rem_minmax(0,1fr)] gap-3 py-2 text-[13.5px]">
      <dt className="text-ink-500">{label}</dt>
      <dd className="min-w-0 text-ink-900">{children}</dd>
    </div>
  );
}

/** The failed updates a Patch failed alert lists, with the reason each failed. */
function FailedUpdates({ alert: a, updates }: { alert: Alert; updates: FailedUpdate[] }) {
  const more = /\n- and (\d+) more$/.exec(a.message ?? "")?.[1];
  return (
    <div>
      <div className="mb-1.5 flex items-baseline justify-between gap-3">
        <h3 className="text-[13px] font-semibold text-ink-800">{updates.length === 1 && !more ? "1 update failed to install" : `${updates.length + Number(more ?? 0)} updates failed to install`}</h3>
        {a.device_id && <Link to={`${a.client_id ? `/c/${a.client_id}` : ""}/devices/${a.device_id}?tab=patches&status=failed`} className="text-[12.5px] font-medium text-brand-700 hover:underline">Open on the device</Link>}
      </div>
      <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
        {updates.map((u) => (
          <li key={u.id} className="flex gap-2.5 px-3 py-2">
            <UpdateIcon kind={u.kind} title={u.title} packageId={u.kind === "software" ? u.update_id : null} className="mt-0.5" />
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                <span className="font-medium text-ink-900">{u.title}</span>
                {u.kb && !u.title.toUpperCase().includes(u.kb.toUpperCase()) && <span className="text-[12px] text-ink-500 tabular-nums">{u.kb}</span>}
                <LabelBadge value={u.severity} tones={patchSeverityTone} />
              </div>
              <div className="mt-0.5 text-[12.5px] text-red-800">{u.error || "The installer did not report a reason."}</div>
            </div>
          </li>
        ))}
        {more && <li className="px-3 py-2 text-[12.5px] text-ink-500">and {more} more on the device</li>}
      </ul>
    </div>
  );
}

export function AlertDrawer({ id, onClose }: { id: number | null; onClose: () => void }) {
  const scope = useScope();
  const { single } = useMode();
  const q = useQuery({
    queryKey: ["list", "/rmm/alerts", "one", id],
    queryFn: () => api.get<List<Alert>>("/rmm/alerts", { id: id!, status: "all", limit: 1 }),
    enabled: !!id,
    refetchInterval: 15_000,
  });
  // Only the asked-for alert counts: anything else means it does not exist or belongs to a client out of reach.
  const a = q.data?.items.find((x) => x.id === id);
  const backupMonitor = a?.kind === "backup" && !a.device_id ? a.data?.backup_monitor_id : undefined;

  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      title={a ? a.title : "Alert"}
      subtitle={a && (
        <span className="flex flex-wrap items-center gap-2">
          <StatusBadge value={a.severity} tones={severityTone} />
          <StatusBadge value={a.status} tones={alertStatusTone} />
        </span>
      )}
      footer={a && a.status !== "resolved" && (
        <div className="flex flex-wrap items-center justify-end gap-2">
          {!a.ticket_id && <AlertTicket alert={a} full />}
          <AlertActions alert={a} wrap />
        </div>
      )}
    >
      {q.error ? <ErrorNote error={q.error} /> : q.isLoading ? <Loading /> : !a ? (
        <EmptyState icon={BellRing} title="Alert not found">{single ? "It was deleted with its device." : "It was deleted with its device, or it belongs to a client you do not have access to."}</EmptyState>
      ) : (
        <div className="space-y-4">
          {a.kind === "patch_failed" && a.data?.updates?.length ? <FailedUpdates alert={a} updates={a.data.updates} /> : a.message && (
            <p className="rounded-lg border border-ink-200 bg-ink-50/60 px-3 py-2.5 text-[13.5px] whitespace-pre-wrap text-ink-800">{a.message}</p>
          )}
          <dl className="divide-y divide-ink-100">
            <Row label={backupMonitor ? "Source" : "Device"}>
              {backupMonitor
                ? <Link to={scope.forClient(a.client_id, `/backups?open=${backupMonitor}`)} className="inline-flex items-center gap-1.5 font-medium hover:text-brand-700"><DatabaseBackup className="size-3.5 text-ink-400" />Backup monitor</Link>
                : <DeviceLink id={a.device_id} clientId={a.client_id} name={a.device_name} online={a.device_online} />}
            </Row>
            {a.kind === "lockdown" && a.data?.other_device_id && (
              <Row label="New device"><DeviceLink id={a.data.other_device_id} clientId={a.client_id} name={a.data.other_device_name ?? null} /></Row>
            )}
            {!scope.clientId && <Row label="Client"><ClientLink id={a.client_id} name={a.client_name} /></Row>}
            <Row label="Kind">{sentence(a.kind)}</Row>
            <Row label="Triggered">{fmtDateTime(a.triggered_at)}</Row>
            {a.acknowledged_at && <Row label="Acknowledged">{fmtDateTime(a.acknowledged_at)}{a.acknowledged_by_name ? ` by ${a.acknowledged_by_name}` : ""}</Row>}
            {a.resolved_at && <Row label="Resolved">{fmtDateTime(a.resolved_at)}</Row>}
            {a.ticket_id && <Row label="Ticket"><AlertTicket alert={a} /></Row>}
          </dl>
        </div>
      )}
    </Drawer>
  );
}
