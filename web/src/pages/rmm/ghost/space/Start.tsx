// Disk space without a scan of what was asked for: the device's drives, the scans there are of them, and the one button
// that starts a new one.
import { FolderSearch, HardDrive, Info, ScanSearch } from "lucide-react";
import type { ReactNode } from "react";
import { Button, ErrorNote, Loading, Meter } from "@/components/ui";
import { fmtBytes, timeAgo } from "@/lib/format";
import { useGhostRead, type Workspace } from "../api";
import { driveFacts, driveName, type Drives } from "../files/common";
import { covers, driveOf, endedAt, isDrive, finishedScans, madeWhen, same, useNow, type Finished, type Scans } from "./scan";

export function Start({ ws, path, scans, lost, starting, opening, onScan, onShow }: {
  ws: Workspace; path: string | null; scans: Scans;
  /** The folder of a scan the device let go of while it was in view. */
  lost: string | null;
  /** The path whose scan is being started. */
  starting: string | null;
  /** The path whose saved scan is being opened. */
  opening: string | null; onScan: (path: string) => void; onShow: (path: string, from: Finished["from"]) => void;
}) {
  useNow(20_000);
  const { scan, saved } = scans;
  // An agent that saves none has at most the one scan, which the notice below names.
  const finished = saved ? finishedScans(scans) : [];
  const running = scan?.state === "running";
  // Opening a saved scan takes the place of the workspace's own, so a running one has to end first.
  const shows = (k: Finished) => (
    <Button size="sm" loading={opening === k.path} disabled={opening != null || (running && k.from === "saved")} title={running && k.from === "saved" ? `The scan of ${scan.path} is still running` : undefined}
      aria-label={`Show the scan of ${k.path}`} onClick={() => onShow(k.path, k.from)}>Show</Button>
  );
  const q = useGhostRead<Drives>(ws.id, "files.drives");
  const { drives = [], refused = [] } = q.data ?? {};
  const drive = path ? driveOf(path) : null;
  const there = drives.find((d) => d.ready && driveOf(d.path) === drive);
  const no = path && q.data && !there ? refused.find((r) => driveOf(r.name) === drive)?.why ?? "not a drive that can be read" : null;
  const ended = scan ? endedAt(scan) : null;
  return (
    <div>
      {lost && !scan && !saved?.some((s) => covers(s, lost)) && (
        <Notice>The device no longer has the scan of <b className="font-semibold">{lost}</b>. It keeps one for 30 minutes after someone last looked at it.</Notice>
      )}
      {/* A finished scan is among the saved ones, and no other takes its place. */}
      {scan && (scan.state !== "done" || !saved) && (
        <Notice action={<Button size="sm" onClick={() => onShow(scan.path, "scan")}>Show it</Button>}>
          {running ? <>A scan of <b className="font-semibold">{scan.path}</b> is running.</> : <>The device has a scan of <b className="font-semibold">{scan.path}</b>{ended ? ` from ${timeAgo(new Date(ended))}` : ""}.</>} A new scan replaces it.
        </Notice>
      )}
      {path && drive && (
        <div className="border-b border-ink-100 px-4 py-4">
          <h3 className="font-semibold break-all text-ink-900">{path} has not been scanned</h3>
          {no ? <p className="mt-1 text-[13px] text-ink-600">{drive} is {no}, so it cannot be scanned.</p> : (
            <>
              <p className="mt-1 max-w-xl text-[13px] text-ink-600">The device measures it in the background, with short pauses for whoever works there. A whole drive takes a few minutes; you can look around in the results meanwhile.</p>
              <div className="mt-3 flex flex-wrap gap-2">
                <Button variant="primary" icon={ScanSearch} loading={starting === drive} disabled={!there || starting != null} onClick={() => onScan(drive)}>Scan {drive}</Button>
                {!isDrive(path) && <Button variant="ghost" loading={starting === path} disabled={!there || starting != null} onClick={() => onScan(path)}>Scan only this folder</Button>}
              </div>
            </>
          )}
        </div>
      )}
      {q.isLoading ? <Loading label="Reading the device's drives" /> : q.error ? <ErrorNote error={q.error} className="m-3" /> : (
        <ul className="divide-y divide-ink-100">
          {drives.map((d) => {
            const used = d.size ? ((d.size - (d.free ?? 0)) / d.size) * 100 : 0;
            const k = d.ready ? finished.find((s) => same(s.path, d.path)) : undefined;
            return (
              <li key={d.path} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
                <HardDrive aria-hidden className="size-5 shrink-0 text-ink-500" />
                <div className="min-w-32 flex-1 sm:max-w-44">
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
                {k && <When scan={k} />}
                <div className="flex w-full justify-end gap-2 sm:w-[178px]">
                  {k && shows(k)}
                  <Button size="sm" variant={!path && !scan && !finished.length && drives.length === 1 ? "primary" : "secondary"} icon={ScanSearch} aria-label={k ? `Scan ${d.name} again` : `Scan ${d.name}`}
                    loading={starting === d.path && path !== d.path} disabled={!d.ready || starting != null} onClick={() => onScan(d.path)}>{k ? "Scan again" : "Scan"}</Button>
                </div>
              </li>
            );
          })}
          {finished.filter((k) => !isDrive(k.path)).map((k) => (
            <li key={k.path} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <FolderSearch aria-hidden className="size-5 shrink-0 text-ink-500" />
              <div className="min-w-32 flex-1">
                <div className="font-semibold break-all text-ink-900">{k.path}</div>
                <div className="text-xs text-ink-500 tabular-nums">{fmtBytes(k.usage.allocated)} on disk</div>
              </div>
              <When scan={k} />
              <div className="flex w-full justify-end gap-2 sm:w-[178px]">
                {shows(k)}
                <Button size="sm" icon={ScanSearch} aria-label={`Scan ${k.path} again`} loading={starting === k.path && path !== k.path} disabled={starting != null} onClick={() => onScan(k.path)}>Scan again</Button>
              </div>
            </li>
          ))}
        </ul>
      )}
      <p className="border-t border-ink-100 px-4 py-2.5 text-xs text-ink-500">
        A scan measures what takes up the space, without opening files or following links. To scan a single folder, open it in the Files panel and choose <b className="font-semibold">What uses the space here</b>.
      </p>
    </div>
  );
}

const When = ({ scan }: { scan: Finished }) => (
  <span className="text-[12.5px] whitespace-nowrap text-ink-500">{scan.ended == null ? null : madeWhen(scan.ended, scan.nightly)}</span>
);

function Notice({ action, children }: { action?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-2 border-b border-ink-100 bg-ink-50 px-4 py-2.5 text-[13px] text-ink-700">
      <Info aria-hidden className="size-4 shrink-0 text-ink-500" /><p className="min-w-0 flex-1">{children}</p>{action}
    </div>
  );
}
