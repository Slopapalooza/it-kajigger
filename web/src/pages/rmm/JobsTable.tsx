// Job list columns shared by the Jobs page and the device's Jobs tab.
import { ListChecks } from "lucide-react";
import type { ReactNode } from "react";
import { jobStatusTone, StatusBadge } from "@/components/bits";
import type { Job } from "@/components/jobs";
import { DataTable, type Column, type ListState } from "@/components/table";
import { EmptyState } from "@/components/ui";
import { fmtDuration } from "@/lib/format";
import { Ago, ClientLink, dash, DeviceLink, sentence } from "./parts";

export const jobKinds: [string, string][] = [
  ["script", "Script"], ["reboot", "Restart"], ["shutdown", "Shut down"], ["inventory", "Inventory"], ["patch_scan", "Update scan"],
  ["patch_install", "Update install"], ["av_scan", "Antivirus scan"], ["av_update", "Definition update"], ["av_threat_action", "Threat action"], ["av_enable", "Turn on protections"],
  ["software_install", "Software install"], ["software_uninstall", "Software uninstall"], ["software_upgrade", "Software upgrade"],
];
const kindLabel = Object.fromEntries(jobKinds);

function duration(j: Job): ReactNode {
  if (!j.started_at) return dash;
  const end = j.finished_at ? new Date(j.finished_at).getTime() : Date.now();
  const seconds = Math.max(0, (end - new Date(j.started_at).getTime()) / 1000);
  return <span className="tabular-nums">{seconds < 1 ? "<1s" : fmtDuration(seconds)}</span>;
}

export function JobsTable({ list, showDevice, showClient, toolbar, onOpen, filtered }: {
  list: ListState<Job>; showDevice?: boolean; showClient?: boolean; toolbar?: ReactNode; onOpen: (jobId: number) => void; filtered?: boolean;
}) {
  const columns: Column<Job>[] = [
    {
      key: "name", header: "Job",
      cell: (j) => (
        <div className="max-w-md min-w-40">
          <div className="truncate font-medium text-ink-900">{j.name}</div>
          <div className="text-[12px] text-ink-500">{kindLabel[j.kind] ?? sentence(j.kind)}</div>
        </div>
      ),
    },
    ...(showDevice ? [{ key: "device_name", header: "Device", cell: (j: Job) => <DeviceLink id={j.device_id} clientId={j.client_id} name={j.device_name} /> } satisfies Column<Job>] : []),
    ...(showClient ? [{ key: "client_name", header: "Client", className: "hidden xl:table-cell", cell: (j: Job) => <ClientLink id={j.client_id} name={j.client_name} /> } satisfies Column<Job>] : []),
    {
      key: "status", header: "Status",
      cell: (j) => (
        <div>
          <StatusBadge value={j.status} tones={jobStatusTone} />
          {j.status === "failed" && j.exit_code !== null && <span className="ml-2 text-[12px] text-ink-500 tabular-nums">exit {j.exit_code}</span>}
        </div>
      ),
    },
    { key: "source", header: "Source", className: "hidden xl:table-cell", cell: (j) => sentence(j.source) },
    { key: "created_by_name", header: "Started by", className: "hidden xl:table-cell", cell: (j) => j.created_by_name ?? <span className="text-ink-400">Automatic</span> },
    { key: "created_at", header: "Queued", cell: (j) => <Ago ts={j.created_at} className="text-ink-600" /> },
    { key: "duration", header: "Duration", cell: duration },
  ];
  return (
    <DataTable
      columns={columns}
      list={list}
      toolbar={toolbar}
      onRowClick={(j) => onOpen(j.id)}
      searchPlaceholder="Search jobs…"
      empty={<EmptyState icon={ListChecks} title={list.q || filtered ? "No jobs match" : "No jobs yet"}>{list.q || filtered ? "Try a different filter or search." : "Scripts, scans, update installs, and other actions sent to devices are listed here with their output."}</EmptyState>}
    />
  );
}
