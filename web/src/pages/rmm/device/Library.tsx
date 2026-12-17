// The device's IT folder and library files, as its agent last reported them (GET /rmm/devices/{id}/library).
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, FolderLock } from "lucide-react";
import { Link } from "react-router";
import { Badge, Card, ErrorNote, Loading, Tooltip } from "@/components/ui";
import { api } from "@/lib/api";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { LIBRARY_AGENT, type DeviceLibrary } from "@/lib/library";
import { useScope } from "@/lib/scope";
import { DeviceState } from "@/pages/automation/library/parts";
import { dash } from "../parts";
import { useDevice } from "./context";

export function DeviceLibraryCard() {
  const { device } = useDevice();
  const scope = useScope();
  // "rmm-" so the page's refresh reloads it.
  const { data, error, isLoading } = useQuery({
    queryKey: ["rmm-device-library", device.id],
    queryFn: () => api.get<DeviceLibrary>(`/rmm/devices/${device.id}/library`),
    refetchInterval: 60_000,
    enabled: device.os_family === "windows",
  });
  if (device.os_family !== "windows") return null;
  const link = <Link to={scope.forClient(device.client_id, "/file-library")} className="text-[13px] font-medium text-brand-700 hover:underline">Open the file library</Link>;
  const folder = data?.folder;
  const files = data?.files ?? [];
  const foreign = data?.foreign ?? [];
  const others = folder?.writable_by_others ?? [];
  const moving = !!folder && !!data?.configured_folder && folder.configured.toLowerCase() !== data.configured_folder.toLowerCase();
  return (
    <Card title="IT folder and library files" pad={false} actions={link}>
      {error ? <div className="p-4"><ErrorNote error={error} /></div> : isLoading || !data ? <Loading /> : !data.supported ? (
        <p className="px-4 py-3 text-[13px] text-ink-600">This device's agent needs updating to {LIBRARY_AGENT} or later before it keeps library files.</p>
      ) : (
        <>
          <div className="space-y-2 border-b border-ink-100 px-4 py-3 text-[13px]">
            {folder ? (
              <>
                <div className="flex flex-wrap items-center gap-2">
                  <FolderLock className="size-4 shrink-0 text-ink-400" aria-hidden />
                  <code className="font-mono text-[12.5px] break-all text-ink-900">{folder.path || folder.configured}</code>
                  {folder.state === "ok" ? <Badge tone="green" dot>Locked</Badge> : <Badge tone="red" dot>Problem</Badge>}
                  {data.reported_at && <Tooltip content={fmtDateTime(data.reported_at)}><span className="text-[12px] text-ink-400">reported {timeAgo(data.reported_at)}</span></Tooltip>}
                </div>
                {folder.state !== "ok" && (
                  <p className="text-red-700">{folder.detail || "The agent cannot use the folder."} Nothing is placed in it until this is fixed.</p>
                )}
                {moving && <p className="text-ink-600">Moving to <code className="font-mono text-[12.5px]">{data.configured_folder}</code>, the folder set for this client.</p>}
                {others.length > 0 && (
                  <div className="flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900">
                    <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
                    <div className="min-w-0">
                      <p>These items in the IT folder have permissions of their own that let other accounts change them. Remove those permissions on the device.</p>
                      <ul className="mt-1 font-mono text-[12px] break-all">{others.map((o) => <li key={o}>{o}</li>)}</ul>
                    </div>
                  </div>
                )}
              </>
            ) : (
              <p className="text-ink-500">The agent has not reported its IT folder yet.</p>
            )}
          </div>
          {files.length === 0 ? (
            <p className="px-4 py-3 text-[13px] text-ink-500">No library files on this device. A policy's Files section keeps them here, and scripts fetch the ones they use.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
                    <th className="px-4 py-2">File</th><th className="px-3 py-2">Version</th><th className="px-3 py-2">State</th>
                    <th className="px-3 py-2 max-lg:hidden">Path</th><th className="px-3 py-2">Checked</th>
                  </tr>
                </thead>
                <tbody>
                  {files.map((f) => (
                    <tr key={f.file_id} className="border-b border-ink-100 align-top last:border-0">
                      <td className="px-4 py-2">
                        <Link to={scope.forClient(device.client_id, `/file-library/${f.file_id}`)} className="font-medium text-ink-900 hover:text-brand-700">{f.name}</Link>
                        {f.path && <code className="block font-mono text-[12px] break-all text-ink-500 lg:hidden">{f.path}</code>}
                      </td>
                      <td className="px-3 py-2 whitespace-nowrap tabular-nums">
                        {f.version ? <>v{f.version}{f.current === false && <span className="ml-1 text-[12px] text-amber-700">older</span>}</> : dash}
                      </td>
                      <td className="px-3 py-2">
                        <DeviceState state={f.state} />
                        {f.error && <p className="mt-0.5 max-w-sm text-[12.5px] break-words text-red-700">{f.error}</p>}
                      </td>
                      <td className="px-3 py-2 max-lg:hidden">{f.path ? <code className="font-mono text-[12px] break-all text-ink-700">{f.path}</code> : dash}</td>
                      <td className="px-3 py-2 whitespace-nowrap text-ink-600">
                        {f.checked_at ? <Tooltip content={fmtDateTime(f.checked_at)}><span>{timeAgo(f.checked_at)}</span></Tooltip> : <span className="text-ink-300">Never</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {foreign.length > 0 && (
            <div className="border-t border-ink-100 px-4 py-2.5 text-[12.5px] text-ink-600">
              <span className="font-medium text-ink-700">Not from the library</span> (left alone):{" "}
              <span className="font-mono text-[12px] break-all">{foreign.join(", ")}</span>
            </div>
          )}
        </>
      )}
    </Card>
  );
}
