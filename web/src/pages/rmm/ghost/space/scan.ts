// What the parts of the Disk space view share: the shapes of a scan (agent protocol 11.4), its reads, and the words for
// what an item is and why it stays.
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { ApiError } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { ghostCall } from "../api";
import { inTurn, patiently, type FileItem } from "../files/common";
import { finishedScans as finished, type Scans } from "./which";

/** `allocated` is the space on the disk, which deleting frees; `size` the length of the files. */
export type Usage = { allocated: number; size: number; files: number; folders: number; links: number };
export type Scan = {
  scan_id: string; path: string; state: "running" | "done" | "canceled" | "failed"; error: string | null;
  started_at: string; finished_at: string | null; seconds: number; current: string | null;
  drive: { size: number; free: number; file_system?: string | null } | null; usage: Usage;
  hard_links: { files: number; allocated: number }; cloud_only: { files: number; folders?: number; size: number };
  unreadable: { path: string; why: string }[]; unreadable_count: number; truncated: string | null;
  /** What changed is still being counted, so the numbers are a little off. */
  settling?: boolean;
  /** Made by the nightly scan. */
  nightly?: boolean;
  /** Only set here, by `letGo`. */
  gone?: boolean;
};
/** A finished scan on the device's disk, which opens at once. Agents before 0.1.49 save none. */
export type SavedScan = { path: string; started_at: string; finished_at: string; nightly: boolean; truncated: string | null; usage: Usage };
export type SpaceItem = FileItem & {
  /** Null for a folder the scan has no numbers for. */
  usage: Usage | null;
  /** Why a folder may not be deleted whole, as in `files.summary`. */
  kept: string | null; system: string | null;
  /** A file with several names whose space another folder counts. Missing from agents that do not say. */
  counted_elsewhere?: boolean;
};
export type SpaceFolder = {
  scan_id: string; path: string; parent: string | null; protected: string | null; kept: string | null; system: string | null;
  usage: Usage | null; items: SpaceItem[]; total: number; offset: number; truncated: boolean;
};
/** `truncated`: the device ran out of time or room before it had looked at as many files as were asked for. */
export type Largest = { scan_id: string; path: string; items: SpaceItem[]; truncated?: boolean };
export type Place = { path: string; kind: "windows_temp" | "user_temp" | "recycle_bin"; user: string | null; usage: Usage; min_hours: number };
export type Places = { scan_id: string; seen_at: string; places: Place[] };
export type Emptied = {
  path: string; place: Place["kind"]; deleted: { files: number; folders: number; links: number; bytes: number }; newer_count: number;
  failed: { path: string; why: string }[]; failed_count: number; left: { path: string; why: string }[]; left_count: number; canceled: boolean;
};
export type Sort = "allocated" | "files" | "modified" | "name";

/** How many items of a folder are listed at once, and how often its numbers are read while the scan runs. */
export const PAGE = 200;
export const REFRESH_MS = 2500;

export const isDrive = (path: string) => /^[a-z]:\\?$/i.test(path);
export const driveOf = (path: string) => `${path.slice(0, 2).toUpperCase()}\\`;
export { covers, same, savedFor } from "./which";
export type { Finished, Scans } from "./which";
export const finishedScans = (scans: Scans) => finished(scans, endedAt);

/** When a scan was made, in words. */
export const madeWhen = (ended: number, nightly?: boolean) => `${nightly ? "Nightly scan," : "Scanned"} ${timeAgo(new Date(ended))}`;

// ---------------------------------------------------------------- reads

const statusKey = (wsId: number) => ["ghost", wsId, "files.scan_status", null];

/** When each scan began on this browser's clock: the device's own may be minutes off. */
const began = new Map<string, number>();
function noted(scan: Scan | null) {
  if (scan?.state === "running") began.set(scan.scan_id, Date.now() - scan.seconds * 1000);
  return scan;
}

/** A scan the device let go of, for a view that still has something to say: nothing moves or can be asked anymore. */
export const letGo = (scan: Scan): Scan => ({ ...scan, state: scan.state === "running" ? "canceled" : scan.state, settling: false, current: null, gone: true });

/** When a scan ended, on this browser's clock if it saw the scan run, else as the device says. */
export function endedAt(scan: Scan): number | null {
  if (!scan.finished_at) return null;
  const end = Date.parse(scan.finished_at);
  const start = began.get(scan.scan_id);
  return Math.min(Date.now(), start != null ? start + (end - Date.parse(scan.started_at)) : end);
}
export const beganAt = (scan: Scan) => began.get(scan.scan_id) ?? Date.now() - scan.seconds * 1000;

async function read<T>(wsId: number, operation: string, params: Record<string, unknown>): Promise<T> {
  const res = await patiently(() => ghostCall<T>(wsId, operation, params));
  if (res.status === "ok") return res.result as T;
  const details = res.result as Record<string, unknown> | null;
  throw new ApiError(409, res.error ?? `The device answered ${res.status}`, res.status, undefined, details ?? undefined);
}

/** The workspace's scan on the device, asked for again every second and a half while its numbers still move. */
export function useScan(wsId: number, enabled: boolean) {
  return useQuery({
    queryKey: statusKey(wsId),
    queryFn: async (): Promise<Scans> => {
      const { scan, saved } = await read<{ scan: Scan | null; saved?: SavedScan[] }>(wsId, "files.scan_status", {});
      return { scan: noted(scan), saved: saved ?? null };
    },
    enabled,
    staleTime: 0,
    refetchInterval: (q) => (q.state.data?.scan?.state === "running" || q.state.data?.scan?.settling ? 1500 : false),
    retry: false,
  });
}

/** Starting and stopping the scan, and how much space went since an earlier look at it. */
export function useScanControl(wsId: number) {
  const qc = useQueryClient();
  const take = async (operation: "files.scan" | "files.scan_open", path: string) => {
    const { scan } = await read<{ scan: Scan }>(wsId, operation, { path });
    await qc.cancelQueries({ queryKey: statusKey(wsId) });
    qc.setQueryData<Scans>(statusKey(wsId), (had) => ({ scan: noted(scan), saved: had?.saved ?? null }));
  };
  return {
    start: (path: string) => take("files.scan", path),
    /** Shows the latest saved scan with `path` in it. */
    open: (path: string) => take("files.scan_open", path),
    stop: async (scan: Scan) => {
      await read(wsId, "files.scan_cancel", { scan_id: scan.scan_id });
      await qc.invalidateQueries({ queryKey: statusKey(wsId) });
    },
    /** While the scan runs or settles its total moves by itself, so there is nothing to compare then. */
    freedSince: async (before: Scan) => {
      if (before.state === "running" || before.settling) return 0;
      const { scan } = await read<{ scan: Scan | null }>(wsId, "files.scan_status", {});
      return scan?.scan_id === before.scan_id && !scan.settling ? Math.max(0, before.usage.allocated - scan.usage.allocated) : 0;
    },
    /** The device no longer holds a scan. Its status says whether another one took its place. */
    gone: () => void qc.invalidateQueries({ queryKey: statusKey(wsId) }),
    /** The numbers of every folder, list, and place are read again, now or when they are next shown. */
    refresh: () => qc.invalidateQueries({ queryKey: ["ghost", wsId], predicate: (q) => /^files\.scan_(list|largest|places)$/.test(String(q.queryKey[2])) }),
  };
}

/**
 * A read of the scan's results. The last answer stays while the next one is on its way (another sort order or page, or
 * another folder).
 */
export function useScanRead<T extends { scan_id: string }>(
  wsId: number, operation: string, params: { scan_id: string } & Record<string, unknown>, opts: { enabled?: boolean; refetchInterval?: number | false } = {},
) {
  const { gone } = useScanControl(wsId);
  return useQuery<T>({
    queryKey: ["ghost", wsId, operation, params],
    queryFn: ({ signal }) => inTurn(`${wsId}-scan`, () => scanRead<T>(wsId, operation, params, gone), signal),
    enabled: opts.enabled ?? true,
    refetchInterval: opts.refetchInterval,
    placeholderData: (last) => (last?.scan_id === params.scan_id ? keepPreviousData(last) : undefined),
    retry: false,
  });
}

export async function scanRead<T>(wsId: number, operation: string, params: { scan_id: string } & Record<string, unknown>, onGone: () => void): Promise<T> {
  try {
    return await read<T>(wsId, operation, params);
  } catch (e) {
    if (e instanceof ApiError && e.body?.gone === true) onGone();
    throw e;
  }
}

// ---------------------------------------------------------------- words

/** Why an item is never deleted here, if it is not. Single files in the Windows folder are left to Windows. */
export function staysBecause(it: SpaceItem): string | null {
  if (it.protected) return `Protected (${it.protected}): never deleted.`;
  if (it.kind !== "folder") return null;
  if (it.profile) return "A user's profile: it goes as a whole, with Remove profile.";
  if (it.kept) return `This is ${it.kept}: never deleted.`;
  if (it.system) return `This is ${it.system}: whole folders there are not deleted.`;
  return null;
}

/** The space an item adds to its folder: nothing for a file that another folder counts. */
export const adds = (it: SpaceItem) => (it.counted_elsewhere ? 0 : it.usage?.allocated ?? 0);

/** What shares are of. While the scan runs, a folder's files are known before its total has them all. */
export const wholeOf = (total: number | undefined, items: SpaceItem[]) => Math.max(total ?? 0, items.reduce((n, it) => n + adds(it), 0));

/** A share of a whole, in words: one decimal while it is small. */
export function percent(part: number, whole: number): string {
  const p = whole > 0 ? (part / whole) * 100 : 0;
  if (p <= 0) return "0%";
  if (p < 0.1) return "<0.1%";
  return `${p < 10 ? p.toFixed(1) : Math.round(p)}%`;
}

/** Whether the files are noticeably longer than the space they take up: compressed, sparse, or only in the cloud. */
export const muchLonger = (it: SpaceItem) =>
  !!it.usage && it.usage.size > it.usage.allocated && (it.cloud_only || (it.usage.size - it.usage.allocated >= 1024 ** 2 && it.usage.allocated < it.usage.size * 0.95));

/** The time, again every `ms` milliseconds. */
export function useNow(ms: number) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}
