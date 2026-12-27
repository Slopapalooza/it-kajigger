// One folder of a scan at a time: where it is, what it takes up, and what is in it, as a size map and a table. The
// largest files below it and what can be emptied are two more tabs on the same folder.
import { ChevronRight, FolderUp, HardDrive, ScanSearch, Trash2, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Button, EmptyState, ErrorNote, Loading } from "@/components/ui";
import { fmtBytes } from "@/lib/format";
import { Segmented } from "@/pages/automation/shared";
import type { Workspace } from "../api";
import { counted, within } from "../files/common";
import { DeleteDialog } from "../files/DeleteDialog";
import { JobsStrip, useFileJobs } from "../files/jobs";
import { RemoveProfileDialog } from "../files/profiles";
import { CleanUpTab, useCleanUps } from "./CleanUp";
import { ScanStrip } from "./ScanStrip";
import { MapBar, SizeMap, useMapHidden } from "./SizeMap";
import { SpaceTable, type RowTools, type Selection } from "./SpaceTable";
import {
  adds, endedAt, isDrive, madeWhen, PAGE, REFRESH_MS, useNow, useScanControl, useScanRead, wholeOf, type Largest, type Scan, type Sort, type SpaceFolder, type SpaceItem, type Usage,
} from "./scan";

export type Tab = "folders" | "largest" | "cleanup";
const TABS: { value: Tab; label: string }[] = [{ value: "folders", label: "Folders" }, { value: "largest", label: "Largest files" }, { value: "cleanup", label: "Clean up" }];

/** The scan as it was when a dialog opened, to say how much space the change freed. */
type Before = { scan: Scan; turns: number; alone: boolean };

export function Explorer({ ws, scan, path, tab, starting, onTab, onOpen, onDrives, onFiles, onScan, onBusy }: {
  ws: Workspace; scan: Scan;
  /** The folder in view, which is in the scan. */
  path: string; tab: Tab; starting: boolean;
  onTab: (t: Tab) => void; onOpen: (path: string) => void; onDrives: () => void; onFiles: (path: string) => void; onScan: (path: string) => void;
  /** Whether a dialog, a change, or a result is in view, which has to stay when the device lets go of the scan. */
  onBusy: (busy: boolean) => void;
}) {
  const running = scan.state === "running";
  const canChange = ws.write.includes("files");
  const control = useScanControl(ws.id);
  const [selected, setSelected] = useState<Selection>(new Map());
  const [deleting, setDeleting] = useState<{ items: SpaceItem[]; before: Before } | null>(null);
  const [removing, setRemoving] = useState<{ it: SpaceItem; before: Before; held: (Usage & { partial: boolean }) | null } | null>(null);
  const [working, setWorking] = useState(0);
  // Every start and every end of a change made here, to tell whether one had the drive to itself.
  const turns = useRef(0);
  const onWorking = (on: boolean) => {
    turns.current++;
    setWorking((n) => Math.max(0, n + (on ? 1 : -1)));
  };
  const before = (): Before => ({ scan, turns: turns.current, alone: working === 0 });
  // Items ticked while the scan ran, whose numbers may not be whole.
  const rough = useRef(new WeakSet<SpaceItem>());
  /**
   * The space that deleting `gone` freed, or 0 when another change ran meanwhile: the scan only knows what both freed.
   * Never more than the items took up, as the scan also notices what others deleted beside them.
   */
  const freed = async (b: Before, gone: SpaceItem[]) => {
    if (!b.alone || turns.current !== b.turns + 2) return 0;
    const space = await control.freedSince(b.scan);
    return gone.some((it) => rough.current.has(it)) ? space : Math.min(space, gone.reduce((n, it) => n + adds(it), 0));
  };
  const jobs = useFileJobs(ws.id, working > 0, true);
  const cleanUps = useCleanUps(ws, onWorking);
  const busy = !!deleting || !!removing || working > 0 || Object.keys(cleanUps.all).length > 0;
  useEffect(() => {
    onBusy(busy);
    return () => onBusy(false);
  }, [busy, onBusy]);
  useEffect(() => setSelected(new Map()), [path, tab, scan.scan_id]);

  // The folder's largest items are the start of every tab: its total, the map, and the table as it opens. Nothing is
  // read again behind an open dialog, whose items have to stay the ones the technician saw.
  const every = running && !deleting && !removing ? REFRESH_MS : false;
  const top = useScanRead<SpaceFolder>(ws.id, "files.scan_list", { scan_id: scan.scan_id, path, offset: 0, limit: PAGE, sort: "allocated", desc: true }, { refetchInterval: every });
  const folder = top.data && !top.isPlaceholderData ? top.data : null;
  const atRoot = within(scan.path, path);
  // The scan's status and the list are read at different times: while it runs, the one that got further.
  const total = atRoot && !(running && (folder?.usage?.files ?? 0) > scan.usage.files) ? scan.usage : folder?.usage ?? null;
  const tools: RowTools = {
    selected, onSelected: (s) => { if (running) s.forEach((it) => rough.current.add(it)); setSelected(s); }, canChange, running, onOpen, onFiles, complete: scan.state === "done" && !scan.truncated, onDelete: (items) => setDeleting({ items, before: before() }),
    // Only a finished scan knows all that is in the folder, and only once the rows were read after its end.
    onRemoveProfile: (it) => {
      const measured = scan.state === "done" && !scan.truncated && !scan.settling && !top.isFetching;
      const partial = scan.unreadable_count > scan.unreadable.length || scan.unreadable.some((u) => within(u.path, it.path));
      setRemoving({ it, before: before(), held: measured && it.usage ? { ...it.usage, partial } : null });
    },
    unreadable: useMemo(() => new Map(scan.unreadable.map((u) => [u.path.toLowerCase(), u.why])), [scan.unreadable]),
  };
  // As the list has them now: a folder ticked while the scan ran has grown since.
  const items = [...selected.values()].map((it) => folder?.items.find((now) => now.path === it.path) ?? it);

  return (
    <>
      <PathBar scan={scan} path={folder?.path ?? path} starting={starting} onOpen={onOpen} onDrives={onDrives} onScan={onScan} />
      <ScanStrip scan={scan} onStop={() => control.stop(scan)} />
      {/* While items are selected, their actions take this row's place, so the rows below do not move. */}
      {items.length > 0 ? (
        <div className="flex min-h-[53px] flex-wrap items-center gap-2 border-b border-brand-100 bg-brand-50/60 px-3 py-2.5 text-[13px]">
          <span className="font-medium text-ink-800">{counted(items.length, "item")} selected</span>
          <span className="text-ink-600 tabular-nums">{fmtBytes(items.reduce((n, it) => n + adds(it), 0))}</span>
          <Button size="sm" variant="danger" icon={Trash2} onClick={() => tools.onDelete(items)}>Delete…</Button>
          <Button size="sm" variant="ghost" icon={X} className="ml-auto" onClick={() => setSelected(new Map())}>Clear</Button>
        </div>
      ) : (
        <div className="flex min-h-[53px] flex-wrap items-center gap-x-4 gap-y-2 border-b border-ink-100 px-3 py-2.5">
          <Segmented value={tab} onChange={onTab} options={TABS} label="What to show" />
          {tab !== "cleanup" && <Total usage={total} />}
        </div>
      )}
      {tab === "cleanup" ? <CleanUpTab ws={ws} scan={scan} canChange={canChange} cleanUps={cleanUps} onOpen={onOpen} />
        : top.error && !top.data ? (
          <div className="m-3 space-y-2">
            <ErrorNote error={top.error} />
            <div className="flex gap-2">
              <Button size="sm" onClick={() => void top.refetch()}>Try again</Button>
              {!atRoot && <Button size="sm" onClick={() => onOpen(scan.path)}>Back to {scan.path}</Button>}
            </div>
          </div>
        ) : !top.data ? <Loading label="Reading the scan's results" />
          : tab === "largest" ? <LargestTab ws={ws} scan={scan} path={path} total={folder?.usage?.allocated} every={every} tools={tools} />
            : <FolderTab ws={ws} scan={scan} path={path} top={top.data} busy={top.isPlaceholderData} every={every} tools={tools} />}
      {tab === "folders" && atRoot && <Notes scan={scan} />}
      <JobsStrip workspaceId={ws.id} jobs={jobs.data ?? []} />
      {deleting && (
        <DeleteDialog ws={ws} items={deleting.items} jobs={jobs.data ?? []} onWorking={onWorking} freed={() => freed(deleting.before, deleting.items)}
          onClose={() => { setDeleting(null); setSelected(new Map()); }} />
      )}
      {removing && (
        <RemoveProfileDialog ws={ws} it={removing.it} held={removing.held} jobs={jobs.data ?? []} onWorking={onWorking}
          freed={() => freed(removing.before, [removing.it])} onClose={() => setRemoving(null)} />
      )}
    </>
  );
}

// ---------------------------------------------------------------- where it is, and what it takes up

function PathBar({ scan, path, starting, onOpen, onDrives, onScan }: {
  scan: Scan; path: string; starting: boolean; onOpen: (path: string) => void; onDrives: () => void; onScan: (path: string) => void;
}) {
  const parts = path.replace(/\\$/, "").split("\\");
  const at = (i: number) => (i === 0 ? `${parts[0]}\\` : parts.slice(0, i + 1).join("\\"));
  const up = parts.length > 1 && !within(scan.path, path) ? at(parts.length - 2) : null;
  return (
    <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
      <Button size="sm" variant="ghost" icon={HardDrive} onClick={onDrives} aria-label="All drives" />
      <Button size="sm" variant="ghost" icon={FolderUp} disabled={!up} onClick={() => up && onOpen(up)} aria-label="Up one folder" />
      <nav aria-label="Folder" className="flex min-w-0 flex-wrap items-center gap-0.5 text-[13px] max-sm:order-last max-sm:basis-full sm:flex-1">
        {parts.map((p, i) => {
          const last = i === parts.length - 1;
          const name = i === 0 ? `${p}\\` : p;
          return (
            <span key={at(i)} className="flex min-w-0 items-center gap-0.5">
              {i > 0 && <ChevronRight aria-hidden className="size-3.5 shrink-0 text-ink-400" />}
              {/* The folders above the scan's own were not measured, so they lead nowhere. */}
              {last ? <span aria-current="true" className="px-1.5 py-0.5 font-semibold break-all text-ink-900">{name}</span>
                : within(at(i), scan.path) ? <button type="button" className="max-w-48 truncate rounded px-1.5 py-0.5 text-ink-600 hover:bg-ink-50" onClick={() => onOpen(at(i))}>{name}</button>
                  : <span className="max-w-48 truncate px-1.5 py-0.5 text-ink-500">{name}</span>}
            </span>
          );
        })}
      </nav>
      {scan.state !== "running" && (
        <div className="ml-auto flex items-center gap-2 text-[12.5px] whitespace-nowrap text-ink-500">
          <Age scan={scan} />
          <Button size="sm" icon={ScanSearch} loading={starting} onClick={() => onScan(scan.path)}>Scan again</Button>
        </div>
      )}
    </div>
  );
}

function Age({ scan }: { scan: Scan }) {
  useNow(20_000);
  const ended = endedAt(scan);
  return ended == null ? null : <span>{madeWhen(ended, scan.nightly)}</span>;
}

function Total({ usage }: { usage: Usage | null }) {
  return (
    <span className="ml-auto text-[12.5px] text-ink-600 tabular-nums">
      {usage ? <><b className="text-sm font-semibold text-ink-900">{fmtBytes(usage.allocated)}</b> on disk · {counted(usage.files, "file")} · {counted(usage.folders, "folder")}</> : " "}
    </span>
  );
}

/** What the folders do not add up to, said once and quietly under a scan's own folder. */
function Notes({ scan }: { scan: Scan }) {
  // The drive's used space is what it is now: next to an old scan, the difference is mostly what came since.
  const fresh = Date.now() - (endedAt(scan) ?? 0) < 3600_000;
  const used = scan.drive && isDrive(scan.path) && scan.state === "done" && !scan.truncated && fresh ? scan.drive.size - scan.drive.free : 0;
  const gap = used - scan.usage.allocated;
  const lines: ReactNode[] = [];
  if (gap >= 1024 ** 3 && gap >= used * 0.02) {
    lines.push(<>{fmtBytes(gap)} of the used space is not in these folders: Windows' own records of the drive, restore points, and folders that could not be read.</>);
  }
  if (scan.hard_links.files) lines.push(<>Files with several names are counted once: {counted(scan.hard_links.files, "name")} more would add {fmtBytes(scan.hard_links.allocated)} that the drive does not hold.</>);
  if (scan.cloud_only.files) lines.push(<>{counted(scan.cloud_only.files, "file")} ({fmtBytes(scan.cloud_only.size)}) {scan.cloud_only.files === 1 ? "is" : "are"} only in the cloud and {scan.cloud_only.files === 1 ? "takes" : "take"} up next to nothing here.</>);
  if (scan.cloud_only.folders) lines.push(<>{counted(scan.cloud_only.folders, "folder")} only in the cloud {scan.cloud_only.folders === 1 ? "was" : "were"} not opened, because that would download what {scan.cloud_only.folders === 1 ? "it lists" : "they list"}.</>);
  if (!lines.length && !scan.unreadable_count) return null;
  return (
    <div className="space-y-1 border-t border-ink-100 px-4 py-2.5 text-xs text-ink-500">
      {lines.map((l, i) => <p key={i}>{l}</p>)}
      {scan.unreadable_count > 0 && (
        <details>
          <summary className="cursor-pointer">{counted(scan.unreadable_count, "folder")} could not be read</summary>
          <ul className="mt-1 max-h-48 space-y-0.5 overflow-auto">
            {scan.unreadable.map((u) => <li key={u.path} className="break-all"><span className="font-mono text-ink-700">{u.path}</span> {u.why}</li>)}
            {scan.unreadable_count > scan.unreadable.length && <li>and {(scan.unreadable_count - scan.unreadable.length).toLocaleString()} more</li>}
          </ul>
        </details>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- the folder, and the largest files below it

function FolderTab({ ws, scan, path, top, busy, every, tools }: {
  ws: Workspace; scan: Scan; path: string; top: SpaceFolder; busy: boolean; every: number | false; tools: RowTools;
}) {
  const [by, setBy] = useState<{ sort: Sort; desc: boolean }>({ sort: "allocated", desc: true });
  const [page, setPage] = useState({ path, offset: 0 });
  // Another folder starts at its first page, without first asking for the old page of it. A page that is gone, because
  // what was on it was deleted, gives way to the last one there is.
  const last = Math.floor(Math.max(0, top.total - 1) / PAGE) * PAGE;
  const offset = page.path !== path ? 0 : page.offset < top.total ? page.offset : last;
  const [hidden, setHidden] = useMapHidden();
  const list = useScanRead<SpaceFolder>(ws.id, "files.scan_list", { scan_id: scan.scan_id, path, offset, limit: PAGE, sort: by.sort, desc: by.desc }, { refetchInterval: every });
  const data = list.data ?? top;
  // The device sends fewer items than asked for when their paths are very long: the next page starts after them.
  const end = offset + (list.isPlaceholderData ? PAGE : Math.max(1, data.items.length));
  const onSort = (sort: Sort) => {
    setBy((b) => (b.sort === sort ? { sort, desc: !b.desc } : { sort, desc: sort !== "name" }));
    setPage({ path, offset: 0 });
  };
  if (!busy && data.total === 0) return <EmptyState title="This folder is empty" />;
  return (
    <>
      {top.items.length > 0 && (
        <div className="border-b border-ink-100 px-3 py-2">
          <MapBar hidden={hidden} onHidden={setHidden} />
          {!hidden && <div className="mt-1.5"><SizeMap folder={top} busy={busy} onOpen={tools.onOpen} /></div>}
        </div>
      )}
      {list.error && !list.data ? <ErrorNote error={list.error} className="m-3" /> : (
        <SpaceTable items={data.items} list={`${data.path}|${by.sort}|${by.desc}|${offset}`} whole={wholeOf(data.usage?.allocated, data.items)} sort={{ by: by.sort, desc: by.desc, onSort }}
          busy={list.isPlaceholderData} tools={tools} />
      )}
      {(offset > 0 || end < data.total || data.truncated) && (
        <div className="flex flex-wrap items-center justify-end gap-2 border-t border-ink-100 px-3 py-2 text-[12.5px] text-ink-600">
          <span className="tabular-nums">{(offset + 1).toLocaleString()}–{Math.min(end, data.total).toLocaleString()} of {data.total.toLocaleString()}{data.truncated ? ", the first 100,000 only" : ""}</span>
          <Button size="sm" disabled={offset === 0} onClick={() => setPage({ path, offset: Math.max(0, offset - PAGE) })}>Previous</Button>
          <Button size="sm" disabled={end >= data.total} onClick={() => setPage({ path, offset: end })}>Next</Button>
        </div>
      )}
    </>
  );
}

function LargestTab({ ws, scan, path, total, every, tools }: {
  ws: Workspace; scan: Scan; path: string; total: number | undefined; every: number | false; tools: RowTools;
}) {
  const [limit, setLimit] = useState(100);
  const q = useScanRead<Largest>(ws.id, "files.scan_largest", { scan_id: scan.scan_id, path, limit }, { refetchInterval: every });
  if (q.error && !q.data) return <ErrorNote error={q.error} className="m-3" />;
  if (!q.data) return <Loading label="Reading the scan's results" />;
  const { items } = q.data;
  const again = q.data.truncated && <Button size="sm" loading={q.isFetching} onClick={() => void q.refetch()}>Try again</Button>;
  if (!items.length && !q.isPlaceholderData) {
    return again ? <EmptyState title="The device did not get to these files in time" action={again} />
      : <EmptyState title={scan.state === "running" ? "No files found yet" : "No files here"} />;
  }
  return (
    <>
      <SpaceTable items={items} list={`${q.data.path}|largest`} whole={wholeOf(total, items)} busy={q.isPlaceholderData} folders tools={tools} />
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 px-4 py-2 text-xs text-ink-500">
        <span>{items.length >= limit ? `The ${limit} largest files in ${path} and below.`
          : q.data.truncated ? `The ${counted(items.length, "largest file")} in ${path} and below. The device did not get further in time.` : `${counted(items.length, "file")} in ${path} and below: a scan remembers its 5,000 largest.`}</span>
        {items.length < limit ? again : limit < 500 && <Button size="sm" onClick={() => setLimit(500)}>Show 500</Button>}
      </div>
    </>
  );
}
