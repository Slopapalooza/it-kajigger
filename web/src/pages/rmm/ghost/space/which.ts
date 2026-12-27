// Which disk space scan to show: of a device's saved scans and the workspace's own. It imports nothing that runs, so
// that node can test it as it is.
import type { SavedScan, Scan, Usage } from "./scan";

/** Whether `path` is `folder` or inside it (Windows paths compare without case). */
export const within = (path: string, folder: string) => {
  const p = path.toLowerCase().replace(/\\$/, "");
  const f = folder.toLowerCase().replace(/\\$/, "");
  return p === f || p.startsWith(`${f}\\`);
};
export const covers = (scan: { path: string } | null | undefined, path: string) => !!scan && within(path, scan.path);
/** Whether two paths are the same folder. */
export const same = (a: string, b: string) => within(a, b) && within(b, a);

/** What the device has: the workspace's scan, and the saved ones, the latest first; null from an agent that saves none. */
export type Scans = { scan: Scan | null; saved: SavedScan[] | null };

/** The saved scan to show when the workspace has none of `path`: the latest one of it, or the only one there is. */
export const savedFor = (saved: SavedScan[] | null, path: string | null) =>
  path ? saved?.find((s) => covers(s, path)) : saved?.length === 1 ? saved[0] : undefined;

/** A finished scan that can be shown: the workspace's own, or a saved one. Of the same folder, the later one. */
export type Finished = { path: string; from: "scan" | "saved"; ended: number | null; nightly: boolean; usage: Usage };
export function finishedScans({ scan, saved }: Scans, endedAt: (scan: Scan) => number | null): Finished[] {
  const own = scan?.state === "done" && !saved?.some((s) => same(s.path, scan.path) && Date.parse(s.started_at) > Date.parse(scan.started_at)) ? scan : null;
  return [
    ...(own ? [{ path: own.path, from: "scan" as const, ended: endedAt(own), nightly: !!own.nightly, usage: own.usage }] : []),
    ...(saved ?? []).filter((s) => !own || !same(s.path, own.path))
      .map((s) => ({ path: s.path, from: "saved" as const, ended: Date.parse(s.finished_at), nightly: s.nightly, usage: s.usage })),
  ];
}
