// Disk space without a scan of what was asked for: the device's drives, and the one button that starts one.
import { HardDrive, Info, ScanSearch } from "lucide-react";
import type { ReactNode } from "react";
import { Button, ErrorNote, Loading, Meter } from "@/components/ui";
import { fmtBytes, timeAgo } from "@/lib/format";
import { useGhostRead, type Workspace } from "../api";
import { driveFacts, driveName, type Drives } from "../files/common";
import { driveOf, endedAt, isDrive, type Scan } from "./scan";

export function Start({ ws, path, scan, lost, starting, onScan, onShow }: {
  ws: Workspace; path: string | null; scan: Scan | null;
  /** The folder of a scan the device let go of while it was in view. */
  lost: string | null;
  /** The path whose scan is being started. */
  starting: string | null; onScan: (path: string) => void; onShow: () => void;
}) {
  const q = useGhostRead<Drives>(ws.id, "files.drives");
  const { drives = [], refused = [] } = q.data ?? {};
  const drive = path ? driveOf(path) : null;
  const known = drives.find((d) => d.ready && driveOf(d.path) === drive);
  const no = path && q.data && !known ? refused.find((r) => driveOf(r.name) === drive)?.why ?? "not a drive that can be read" : null;
  const ended = scan ? endedAt(scan) : null;
  return (
    <div>
      {lost && !scan && (
        <Notice>The device no longer has the scan of <b className="font-semibold">{lost}</b>. It keeps one for 30 minutes after someone last looked at it.</Notice>
      )}
      {scan && (
        <Notice action={<Button size="sm" onClick={onShow}>Show it</Button>}>
          {scan.state === "running" ? <>A scan of <b className="font-semibold">{scan.path}</b> is running.</> : <>The device has a scan of <b className="font-semibold">{scan.path}</b>{ended ? ` from ${timeAgo(new Date(ended))}` : ""}.</>} A new scan replaces it.
        </Notice>
      )}
      {path && drive && (
        <div className="border-b border-ink-100 px-4 py-4">
          <h3 className="font-semibold break-all text-ink-900">{path} has not been scanned</h3>
          {no ? <p className="mt-1 text-[13px] text-ink-600">{drive} is {no}, so it cannot be scanned.</p> : (
            <>
              <p className="mt-1 max-w-xl text-[13px] text-ink-600">The device measures it in the background, with short pauses for whoever works there. A whole drive takes a few minutes; you can look around in the results meanwhile.</p>
              <div className="mt-3 flex flex-wrap gap-2">
                <Button variant="primary" icon={ScanSearch} loading={starting === drive} disabled={!known || starting != null} onClick={() => onScan(drive)}>Scan {drive}</Button>
                {!isDrive(path) && <Button variant="ghost" loading={starting === path} disabled={!known || starting != null} onClick={() => onScan(path)}>Scan only this folder</Button>}
              </div>
            </>
          )}
        </div>
      )}
      {q.isLoading ? <Loading label="Reading the device's drives" /> : q.error ? <ErrorNote error={q.error} className="m-3" /> : (
        <ul className="divide-y divide-ink-100">
          {drives.map((d) => {
            const used = d.size ? ((d.size - (d.free ?? 0)) / d.size) * 100 : 0;
            return (
              <li key={d.path} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
                <HardDrive aria-hidden className="size-5 shrink-0 text-ink-500" />
                <div className="min-w-32 flex-1 sm:max-w-56">
                  <div className="truncate font-semibold text-ink-900">{driveName(d)}</div>
                  <div className="text-xs text-ink-500">{driveFacts(d)}</div>
                </div>
                <div className="order-last min-w-48 flex-[1_1_100%] sm:order-none sm:flex-1">
                  {d.ready && d.size ? (
                    <>
                      <Meter value={used} />
                      <div className="mt-1 text-xs text-ink-600 tabular-nums">{fmtBytes(d.size - (d.free ?? 0))} used, {fmtBytes(d.free)} free of {fmtBytes(d.size)}</div>
                    </>
                  ) : <div className="text-xs text-ink-500">{d.error ?? (d.ready ? "" : "Not ready")}</div>}
                </div>
                <Button size="sm" variant={!path && !scan && drives.length === 1 ? "primary" : "secondary"} icon={ScanSearch} aria-label={`Scan ${d.name}`}
                  loading={starting === d.path && path !== d.path} disabled={!d.ready || starting != null} onClick={() => onScan(d.path)}>Scan</Button>
              </li>
            );
          })}
        </ul>
      )}
      <p className="border-t border-ink-100 px-4 py-2.5 text-xs text-ink-500">
        A scan measures what takes up the space, without opening files or following links. To scan a single folder, open it in the Files panel and choose <b className="font-semibold">What uses the space here</b>.
      </p>
    </div>
  );
}

function Notice({ action, children }: { action?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-ink-100 bg-ink-50 px-4 py-2.5 text-[13px] text-ink-700">
      <Info aria-hidden className="size-4 shrink-0 text-ink-500" /><p className="min-w-0 flex-1">{children}</p>{action}
    </div>
  );
}
