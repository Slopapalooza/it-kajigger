// Threat list with per-threat actions. Used on the device's Antivirus tab and on the fleet Antivirus page.
import { Ban, Lock, MoreHorizontal, ShieldCheck, ShieldOff, Trash2 } from "lucide-react";
import type { ReactNode } from "react";
import { severityTone, StatusBadge } from "@/components/bits";
import { DataTable, type Column, type ListState } from "@/components/table";
import { Button, EmptyState, Menu, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { useCan, useInvalidate } from "@/lib/scope";
import { deviceAction, errorMessage } from "./actions";
import { Ago, clientColumn, ClientLink, DeviceWithClient, LabelBadge, threatStatusTone } from "./parts";
import type { Threat } from "./types";

const actionText: Record<string, { title: string; message: string; confirmLabel: string; danger?: boolean }> = {
  remove: { title: "Remove this threat?", message: "Antivirus deletes the affected files from the device. This cannot be undone.", confirmLabel: "Remove", danger: true },
  quarantine: { title: "Quarantine this threat?", message: "Antivirus moves the affected files to quarantine, where they cannot run. They can be restored later by allowing the threat.", confirmLabel: "Quarantine" },
  allow: { title: "Allow this threat?", message: "Antivirus stops blocking this item and restores it if it was quarantined. Only allow something you are certain is a false positive.", confirmLabel: "Allow", danger: true },
};

export function ThreatsTable({ list, showDevice, showClient, toolbar, onJob, onLockdown, emptyText }: {
  list: ListState<Threat>; showDevice?: boolean; showClient?: boolean; toolbar?: ReactNode;
  /** Called with the job that performs a threat action. */
  onJob: (jobId: number) => void;
  /** When given, each row offers a "Lock down device" shortcut. */
  onLockdown?: (t: Threat) => void;
  emptyText: string;
}) {
  const canWrite = useCan("devices.run");
  // Lockdown is its own permission (devices.isolate), separate from the threat actions (devices.run).
  const canIsolate = useCan("devices.isolate");
  const lockdown = canIsolate ? onLockdown : undefined;
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();

  const run = async (t: Threat, action: "remove" | "quarantine" | "allow") => {
    const text = actionText[action]!;
    if (!(await confirm({ ...text, message: <><p className="mb-2 font-medium break-all text-ink-900">{t.name} on {t.device_name}</p><p>{text.message}</p></> }))) return;
    try {
      const res = await deviceAction(t.device_id, "av_threat_action", { threat_key: t.threat_key, action });
      if (res.job_id) onJob(res.job_id);
      if (!res.online) toast(`${t.device_name} is offline. The action runs when it reconnects.`, "info");
      invalidate("list", "rmm-");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const columns: Column<Threat>[] = [
    {
      key: "name", header: "Threat",
      cell: (t) => {
        const res = t.resources ?? [];
        return (
          <div className="max-w-md min-w-48">
            <div className="font-medium break-all text-ink-900">{t.name}</div>
            <div className="text-[12px] text-ink-500">{[t.category, t.process_name && `via ${t.process_name}`, t.user_name].filter(Boolean).join(" · ")}</div>
            {res.length > 0 && (
              <Tooltip content={<div className="space-y-0.5 break-all">{res.map((r) => <div key={r}>{r}</div>)}</div>}>
                <div className="mt-0.5 w-0 min-w-full truncate font-mono text-[12px] text-ink-700">{res[0]!.replace(/^file:/, "")}{res.length > 1 ? ` (+${res.length - 1} more)` : ""}</div>
              </Tooltip>
            )}
          </div>
        );
      },
    },
    { key: "severity", header: "Severity", cell: (t) => <StatusBadge value={t.severity} tones={severityTone} /> },
    ...(showDevice ? [{ key: "device_name", header: "Device", cell: (t: Threat) => <DeviceWithClient id={t.device_id} clientId={t.client_id} name={t.device_name} online={t.device_online} tab="antivirus" clientName={showClient ? t.client_name : null} /> } satisfies Column<Threat>] : []),
    ...(showClient ? [{ key: "client_name", header: "Client", className: clientColumn, cell: (t: Threat) => <ClientLink id={t.client_id} name={t.client_name} /> } satisfies Column<Threat>] : []),
    { key: "status", header: "Status", cell: (t) => <LabelBadge value={t.status} tones={threatStatusTone} /> },
    { key: "detected_at", header: "Detected", cell: (t) => <Ago ts={t.detected_at} className="text-ink-600" /> },
    ...(canWrite || lockdown ? [{
      key: "actions", header: "", className: "text-right",
      cell: (t: Threat) => {
        const unresolved = canWrite && (t.status === "active" || t.status === "failed");
        const actionable = canWrite && (unresolved || t.status === "quarantined");
        const items: MenuItem[] = [];
        if (actionable) items.push({ label: "Allow", icon: ShieldOff, onSelect: () => void run(t, "allow") });
        if (lockdown && !t.isolation_actual) {
          if (items.length) items.push("separator");
          items.push({ label: "Lock down device…", icon: Lock, danger: true, onSelect: () => lockdown(t) });
        }
        if (!actionable && !items.length) return null;
        return (
          <div className="flex items-center justify-end gap-1.5">
            {unresolved && <Button size="sm" icon={Ban} onClick={() => void run(t, "quarantine")}>Quarantine</Button>}
            {actionable && <Button size="sm" icon={Trash2} onClick={() => void run(t, "remove")}>Remove</Button>}
            {items.length > 0 && <Menu trigger={<Button size="sm" icon={MoreHorizontal} aria-label={`More actions for ${t.name}`} />} items={items} />}
          </div>
        );
      },
    } satisfies Column<Threat>] : []),
  ];

  return (
    <DataTable
      columns={columns}
      list={list}
      toolbar={toolbar}
      searchPlaceholder="Search threats…"
      empty={<EmptyState icon={ShieldCheck} title={list.q ? "No threats match" : emptyText} />}
    />
  );
}
