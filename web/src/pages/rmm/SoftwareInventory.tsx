// Software inventory: every installed title across the fleet, and which devices have it.
import { PackageSearch } from "lucide-react";
import { useState } from "react";
import { SoftwareIcon, SoftwareName } from "@/components/SoftwareIcon";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Drawer, EmptyState, ErrorNote, HelpTip, Loading, PageHeader } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { fmtDate, plural } from "@/lib/format";
import { useCan, useScope } from "@/lib/scope";
import { useAll } from "./lists";
import { dash, DeviceLink } from "./parts";
import { DuplicateInstalls } from "./ReplaceSoftware";
import { SoftwareFailures } from "./SoftwareFailures";
import { PACKAGE_ID, SOFTWARE_SOURCE_HELP, softwareSourceLabel as sourceLabel } from "./patchTerms";

type Title = { name: string; publisher: string | null; devices: number; versions: number; latest_version: string | null; package_id: string | null; icon_hash: string | null };
type Install = { device_id: number; device_name: string; client_id: number; client_name: string; online: boolean; version: string | null; install_date: string | null; source: string | null; package_id: string | null };

function TitleDrawer({ title, onClose }: { title: Title | null; onClose: () => void }) {
  const scope = useScope();
  const installs = useAll<Install>("rmm-software-devices", "/rmm/software/devices", { ...scope.query, name: title?.name }, { enabled: !!title });
  const rows = installs.data ?? [];
  const byVersion = new Map<string, number>();
  for (const r of rows) byVersion.set(r.version ?? "Unknown", (byVersion.get(r.version ?? "Unknown") ?? 0) + 1);
  const versions = [...byVersion.entries()].sort((a, b) => b[0].localeCompare(a[0], undefined, { numeric: true }));

  return (
    <Drawer
      open={!!title}
      onClose={onClose}
      title={title ? <span className="flex items-center gap-2.5"><SoftwareIcon name={title.name} publisher={title.publisher} packageId={title.package_id} iconHash={title.icon_hash} className="size-5" />{title.name}</span> : ""}
      subtitle={title && <span>{[title.publisher, title.package_id && `${PACKAGE_ID} ${title.package_id}`].filter(Boolean).join(" · ") || "Publisher not reported"}</span>}
    >
      {installs.error ? <ErrorNote error={installs.error} /> : installs.isLoading ? <Loading /> : rows.length === 0 ? (
        <EmptyState icon={PackageSearch} title="No device has this title anymore" />
      ) : (
        <div className="space-y-4">
          <div>
            <h4 className="mb-1.5 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Versions</h4>
            <div className="flex flex-wrap gap-1.5">
              {versions.map(([v, n]) => (
                <Badge key={v} tone={v === title?.latest_version ? "green" : "gray"}><span className="tabular-nums">{v}</span> · {plural(n, "device")}</Badge>
              ))}
            </div>
          </div>
          <div className="overflow-hidden rounded-lg border border-ink-200">
            <table className="w-full text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                  <th className="px-3 py-2">Device</th>
                  <th className="px-3 py-2">Version</th>
                  <th className="px-3 py-2">Installed</th>
                  <th className="px-3 py-2">Source<HelpTip className="ml-1">{SOFTWARE_SOURCE_HELP}</HelpTip></th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={`${r.device_id}|${r.version}|${r.source}`} className="border-b border-ink-100 last:border-0">
                    <td className="px-3 py-2">
                      <DeviceLink id={r.device_id} clientId={r.client_id} name={r.device_name} online={r.online} tab="software" />
                      {!scope.clientId && <div className="pl-[18px] text-[12px] text-ink-500">{r.client_name}</div>}
                    </td>
                    <td className="px-3 py-2 tabular-nums">{r.version ?? dash}</td>
                    <td className="px-3 py-2 whitespace-nowrap tabular-nums">{r.install_date ? fmtDate(r.install_date) : dash}</td>
                    <td className="px-3 py-2">{r.source ? sourceLabel[r.source] ?? r.source : dash}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </Drawer>
  );
}

export default function SoftwareInventory() {
  const scope = useScope();
  // Replacing other installs with the Chocolatey package is a device action, which needs devices.run.
  const canRun = useCan("devices.run");
  const canClear = useCan(["devices.run", "devices.manage"]);
  const list = useList<Title>("/rmm/software", { ...scope.query });
  const [open, setOpen] = useState<Title | null>(null);

  const columns: Column<Title>[] = [
    { key: "name", header: "Name", sort: true, cell: (t) => <SoftwareName name={t.name} publisher={t.publisher} packageId={t.package_id} iconHash={t.icon_hash} className="font-medium text-ink-900" /> },
    { key: "publisher", header: "Publisher", sort: true, cell: (t) => t.publisher ?? dash },
    { key: "devices", header: "Devices", sort: true, className: "text-right", cell: (t) => <span className="font-medium tabular-nums">{t.devices}</span> },
    {
      key: "versions", header: "Versions",
      cell: (t) => (t.versions > 1 ? <Badge tone="yellow">{t.versions} versions</Badge> : <span className="text-ink-500 tabular-nums">1 version</span>),
    },
    { key: "latest_version", header: "Latest installed", help: "The highest version on any device, not the newest version available.", cell: (t) => (t.latest_version ? <span className="tabular-nums">{t.latest_version}</span> : dash) },
    { key: "package_id", header: PACKAGE_ID, className: "hidden xl:table-cell", cell: (t) => (t.package_id ? <code className="text-[12.5px] text-ink-700">{t.package_id}</code> : dash) },
  ];

  return (
    <>
      <PageHeader icon={PackageSearch} title="Software inventory" subtitle={<><span className="tabular-nums">{plural(list.total, "title")}</span><ScopeNote /></>} />
      <SoftwareFailures canRun={canRun} canClear={canClear} />
      {canRun && <DuplicateInstalls />}
      <DataTable
        columns={columns}
        list={list}
        rowKey={(t) => t.name}
        onRowClick={setOpen}
        searchPlaceholder="Search software…"
        empty={<EmptyState icon={PackageSearch} title={list.q ? "No software matches" : "No software reported yet"}>{list.q ? null : "Titles appear here after enrolled devices send their inventory."}</EmptyState>}
      />
      <TitleDrawer title={open} onClose={() => setOpen(null)} />
    </>
  );
}
