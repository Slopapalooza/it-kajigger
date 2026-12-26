// Clean up: the temporary folders and the recycle bin of a scan, each with a button that empties it (`files.empty`), and
// a few other places that are often large. A clean-up goes on while the technician looks around; its outcome stays here.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { BrushCleaning, Check, FolderClock, Recycle, ShieldCheck, TriangleAlert, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Button, EmptyState, ErrorNote, Loading, Modal, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { fmtBytes, timeAgo } from "@/lib/format";
import type { Workspace } from "../api";
import { outcomeMessage } from "../ChangeDialog";
import { counted, folderOf, inTurn, runChange, within } from "../files/common";
import { HoldButton } from "../files/jobs";
import { looksUnused } from "../files/profiles";
import { driveOf, isDrive, REFRESH_MS, scanRead, useScanControl, useScanRead, type Emptied, type Place, type Places, type Scan, type SpaceFolder } from "./scan";
import { PathText } from "./SpaceTable";

export type CleanUp = { place: Place; running: boolean; result: Emptied | null; note: string | null };

const placeName = (p: Place) =>
  p.kind === "windows_temp" ? "Windows' temporary files" : p.kind === "user_temp" ? `Temporary files of ${p.user}` : `Recycle bin of drive ${p.path[0]}`;

/** The clean-ups of this view, by folder. Kept above the tabs, so one that runs is not lost when the tab changes. */
export function useCleanUps(ws: Workspace, onWorking: (on: boolean) => void) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const [all, setAll] = useState<Record<string, CleanUp>>({});
  const run = async (place: Place, hours: number, seenAt: string) => {
    const set = (c: Omit<CleanUp, "place">) => setAll((m) => ({ ...m, [place.path]: { place, ...c } }));
    const name = placeName(place);
    set({ running: true, result: null, note: null });
    onWorking(true);
    try {
      const res = await runChange(ws.id, "files.empty", { path: place.path, older_than_hours: hours, seen_at: seenAt }, { kind: "folder" });
      const result = (res.result as Emptied | null)?.deleted ? (res.result as Emptied) : null;
      if (result) {
        const none = !result.deleted.files && !result.deleted.folders && !result.deleted.links;
        const stayed = result.failed_count + result.left_count;
        const space = result.deleted.bytes > 0 ? ` ${fmtBytes(result.deleted.bytes)} deleted.` : "";
        toast(result.canceled ? `${name}: stopped.${space}` : !none ? `${name} emptied.${space}`
          : stayed ? `${name}: nothing was deleted. ${counted(stayed, "item")} in use or protected stayed.` : `${name}: there was nothing to delete.`, result.canceled || none ? "info" : "success");
        set({ running: false, result, note: null });
      } else {
        const msg = outcomeMessage(res, `${name} emptied`);
        toast(msg.text, msg.tone);
        set({ running: false, result: null, note: msg.text });
      }
    } catch (e) {
      toast(errorMessage(e), "error");
      set({ running: false, result: null, note: errorMessage(e) });
    } finally {
      onWorking(false);
      void qc.invalidateQueries({ queryKey: ["ghost", ws.id] });
      void qc.invalidateQueries({ queryKey: ["ghost-operations", ws.id] });
    }
  };
  const clear = (path: string) => setAll(({ [path]: _gone, ...rest }) => rest);
  return { all, run, clear };
}

export function CleanUpTab({ ws, scan, canChange, cleanUps, onOpen }: {
  ws: Workspace; scan: Scan; canChange: boolean; cleanUps: ReturnType<typeof useCleanUps>; onOpen: (path: string) => void;
}) {
  const running = scan.state === "running";
  const [asking, setAsking] = useState<Place | null>(null);
  const q = useScanRead<Places>(ws.id, "files.scan_places", { scan_id: scan.scan_id }, { refetchInterval: running && !asking ? REFRESH_MS : false });
  const places = q.data?.places ?? [];
  const outcomes = Object.values(cleanUps.all).filter((c) => !c.running);
  // One at a time, so the space each one freed can be told apart.
  const busy = Object.values(cleanUps.all).some((c) => c.running);
  return (
    <div>
      {outcomes.map((c) => <Outcome key={c.place.path} cleanUp={c} onClose={() => cleanUps.clear(c.place.path)} />)}
      {q.isLoading ? <Loading label="Looking for what can be cleaned up" /> : q.error && !q.data ? <ErrorNote error={q.error} className="m-3" /> : places.length === 0 ? (
        <EmptyState icon={BrushCleaning} title={running ? "Nothing found yet" : "Nothing to empty"}>
          {running ? "Temporary folders and the recycle bin appear here once the scan has read them." : `${isDrive(scan.path) ? "The" : `In ${scan.path}, the`} temporary folders and the recycle bin hold nothing.`}
        </EmptyState>
      ) : (
        <table className="w-full text-[13px]">
          <thead className="bg-ink-50 text-left text-xs font-semibold text-ink-600">
            <tr>
              <th className="w-full px-4 py-2">Place</th><th className="px-3 py-2 text-right whitespace-nowrap">Space on disk</th><th className="hidden px-3 py-2 text-right sm:table-cell">Files</th>
              {canChange && <th className="w-24"><span className="sr-only">Actions</span></th>}
            </tr>
          </thead>
          <tbody>
            {places.map((p) => {
              const Icon = p.kind === "recycle_bin" ? Recycle : FolderClock;
              return (
                <tr key={p.path} className="border-t border-ink-100 align-top">
                  <td className="px-4 py-2">
                    <div className="flex items-start gap-2.5">
                      <Icon aria-hidden className="mt-0.5 size-4 shrink-0 text-ink-500" />
                      <div className="min-w-0">
                        <div className="font-medium text-ink-900">{placeName(p)}</div>
                        <button type="button" className="text-left font-mono text-[11.5px] wrap-anywhere text-ink-500 hover:text-brand-700 hover:underline" onClick={() => onOpen(p.path)}><PathText path={p.path} /></button>
                      </div>
                    </div>
                  </td>
                  <td className="px-3 py-2 text-right whitespace-nowrap text-ink-900 tabular-nums">{fmtBytes(p.usage.allocated)}</td>
                  <td className="hidden px-3 py-2 text-right text-ink-600 tabular-nums sm:table-cell">{p.usage.files.toLocaleString()}</td>
                  {canChange && (
                    <td className="py-1.5 pr-3 text-right">
                      <Button size="sm" icon={BrushCleaning} aria-label={`Empty: ${placeName(p)}`} loading={cleanUps.all[p.path]?.running} disabled={busy} onClick={() => setAsking(p)}>Empty…</Button>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      <WorthALook ws={ws} scan={scan} onOpen={onOpen} />
      {asking && q.data && (
        <EmptyDialog place={asking} onClose={() => setAsking(null)} onRun={(hours) => { setAsking(null); void cleanUps.run(asking, hours, q.data.seen_at); }} />
      )}
    </div>
  );
}

function Outcome({ cleanUp: c, onClose }: { cleanUp: CleanUp; onClose: () => void }) {
  const r = c.result;
  const bin = c.place.kind === "recycle_bin";
  const parts = r ? [r.deleted.files && counted(r.deleted.files, "file"), r.deleted.folders && counted(r.deleted.folders, "folder"), r.deleted.links && counted(r.deleted.links, "link")].filter(Boolean) : [];
  const stayed = r ? [...r.failed, ...r.left] : [];
  const stayedCount = r ? r.failed_count + r.left_count : 0;
  return (
    <div className="flex items-start gap-2.5 border-b border-ink-100 bg-ink-50 px-4 py-2.5 text-[13px] text-ink-700">
      {r && !r.canceled ? <Check aria-hidden className="mt-0.5 size-4 shrink-0 text-emerald-600" /> : <TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0 text-amber-600" />}
      <div className="min-w-0 flex-1">
        <p>
          <b className="font-semibold text-ink-900">{placeName(c.place)}:</b>{" "}
          {!r ? c.note : <>
            {r.canceled && "stopped part-way. "}{parts.length ? `Deleted ${parts.join(", ")} (${fmtBytes(r.deleted.bytes)}).` : "Nothing was deleted."}
            {r.newer_count > 0 && ` ${counted(r.newer_count, "item")} ${r.newer_count === 1 ? "was" : "were"} ${bin ? "deleted more recently" : "newer"} and stayed.`}
          </>}
        </p>
        {stayedCount > 0 && (
          <details className="mt-1">
            <summary className="cursor-pointer text-ink-700">{counted(stayedCount, "item")} {stayedCount === 1 ? "was" : "were"} in use or protected and stayed</summary>
            <ul className="mt-1 max-h-48 space-y-0.5 overflow-auto text-xs">
              {stayed.map((s) => <li key={s.path} className="break-all"><span className="font-mono text-ink-800">{s.path}</span> <span className="text-ink-500">{s.why}</span></li>)}
              {stayedCount > stayed.length && <li className="text-ink-500">and {(stayedCount - stayed.length).toLocaleString()} more</li>}
            </ul>
          </details>
        )}
      </div>
      <Button size="sm" variant="ghost" icon={X} aria-label={`Close the result for ${placeName(c.place)}`} onClick={onClose} />
    </div>
  );
}

// ---------------------------------------------------------------- emptying one

function ageLabel(hours: number, bin: boolean) {
  if (hours === 0) return "Everything";
  const age = hours % 24 ? counted(hours, "hour") : counted(hours / 24, "day");
  return bin ? `Deleted more than ${age} ago` : `Older than ${age}`;
}

function EmptyDialog({ place, onClose, onRun }: { place: Place; onClose: () => void; onRun: (hours: number) => void }) {
  const bin = place.kind === "recycle_bin";
  // Never less than the agent accepts: a program that is installing may still need what it unpacked today.
  const ages = [...new Set([place.min_hours, bin ? 0 : 24, 7 * 24, 30 * 24])].filter((h) => h >= place.min_hours).sort((a, b) => a - b);
  const [hours, setHours] = useState(ages[0]!);
  return (
    <Modal open onClose={onClose} size="md" title={bin ? `Empty the recycle bin of drive ${place.path[0]}?` : `Empty ${place.path}?`}
      description={bin ? "Hold the button for two seconds to empty it." : undefined}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          {bin ? <HoldButton onHeld={() => onRun(hours)}>Empty the recycle bin</HoldButton> : <Button variant="danger" icon={BrushCleaning} onClick={() => onRun(hours)}>Empty</Button>}
        </>
      }>
      <div className="space-y-3 text-[13.5px]">
        {bin ? (
          <Box tone="red" icon={TriangleAlert}>
            <b className="font-semibold">Files that users deleted wait here to be restored.</b> Emptying deletes them for good, for every user of this device. It holds {fmtBytes(place.usage.allocated)} now.
          </Box>
        ) : (
          <Box tone="amber" icon={TriangleAlert}>
            Deletes for good what programs left in {place.kind === "user_temp" ? `the temporary folder of ${place.user}` : "Windows' temporary folder"}. It holds {fmtBytes(place.usage.allocated)} in {counted(place.usage.files, "file")} now. The folder itself stays.
          </Box>
        )}
        <fieldset>
          <legend className="mb-1.5 text-[13px] font-medium text-ink-700">What goes</legend>
          <div className="space-y-1.5">
            {ages.map((h) => (
              <label key={h} className="flex cursor-pointer items-center gap-2 text-ink-900">
                <input type="radio" name="age" className="size-4 accent-brand-600" checked={hours === h} onChange={() => setHours(h)} />{ageLabel(h, bin)}
              </label>
            ))}
          </div>
        </fieldset>
        <Box tone="ink" icon={ShieldCheck}>
          {bin ? "What was deleted after the scan began stays." : "What is in use stays, and so does what is newer or was moved here lately: a program that is installing or updating may still need it."} The change is recorded before it is sent.
        </Box>
      </div>
    </Modal>
  );
}

const boxTones = { red: "border-red-200 bg-red-50 text-red-950", amber: "border-amber-200 bg-amber-50 text-amber-950", ink: "border-ink-100 bg-ink-50 text-ink-800" };
function Box({ tone, icon: Icon, children }: { tone: keyof typeof boxTones; icon: typeof Check; children: ReactNode }) {
  return <div className={`flex gap-2.5 rounded-lg border px-3 py-2.5 ${boxTones[tone]}`}><Icon aria-hidden className="mt-0.5 size-4 shrink-0" /><div>{children}</div></div>;
}

// ---------------------------------------------------------------- worth a look

type Hint = { path: string; label: string; what: string; allocated: number };
const LARGE = 1024 ** 3;

/** Places that are often large and are not emptied here. Read one after another, from what the scan already knows. */
async function findHints(wsId: number, scan: Scan, signal: AbortSignal, onGone: () => void): Promise<Hint[]> {
  const drive = driveOf(scan.path);
  const look = async (path: string, limit = 1) => {
    if (!within(path, scan.path)) return null;
    try {
      return await inTurn(`${wsId}-scan`, () => scanRead<SpaceFolder>(wsId, "files.scan_list", { scan_id: scan.scan_id, path, limit }, onGone), signal);
    } catch (e) {
      if (signal.aborted) throw e;
      return null; // there is no such folder on this device
    }
  };
  const hints: Hint[] = [];
  const add = (path: string, label: string, what: string, allocated: number | undefined) => {
    if ((allocated ?? 0) >= LARGE) hints.push({ path, label, what, allocated: allocated! });
  };
  for (const it of (await look(drive, 50))?.items ?? []) {
    const name = it.name.toLowerCase();
    if (name === "windows.old") add(it.path, "The previous Windows", "Kept after an upgrade so it can be undone. Windows removes it in Settings, under Storage.", it.usage?.allocated);
    if (name === "hiberfil.sys") add(drive, "The hibernation file", "powercfg /h off in the terminal removes it, and turns off hibernation and fast startup.", it.usage?.allocated);
  }
  const updates = await look(`${drive}Windows\\SoftwareDistribution\\Download`);
  if (updates) add(updates.path, "Downloaded Windows updates", "Windows clears them some time after it installed them.", updates.usage?.allocated);
  const users = (await look(`${drive}Users`, 50))?.items.filter((it) => it.kind === "folder" && (it.usage?.allocated ?? 0) >= LARGE) ?? [];
  for (const u of users.slice(0, 8)) {
    if (u.profile && looksUnused(u.profile)) {
      const what = u.profile.leftover ? "No account here uses it." : `Last used ${timeAgo(u.profile.last_used)}.`;
      add(folderOf(u.path), `Profile of ${u.profile.account ?? u.name}`, `${what} Remove profile, in the list of users, frees its space.`, u.usage?.allocated);
      continue;
    }
    const d = await look(`${u.path}\\Downloads`);
    if (d) add(d.path, `Downloads of ${u.name}`, "Often old installers. Ask before you delete anything.", d.usage?.allocated);
  }
  return hints.sort((a, b) => b.allocated - a.allocated);
}

function WorthALook({ ws, scan, onOpen }: { ws: Workspace; scan: Scan; onOpen: (path: string) => void }) {
  const { gone } = useScanControl(ws.id);
  const q = useQuery({
    queryKey: ["ghost", ws.id, "worth-a-look", scan.scan_id],
    queryFn: ({ signal }) => findHints(ws.id, scan, signal, gone),
    enabled: scan.state !== "running",
    staleTime: 5 * 60_000,
    retry: false,
  });
  if (!q.data?.length) return null;
  return (
    <section className="border-t border-ink-100 px-4 py-3">
      <h3 className="mb-1.5 text-[13px] font-semibold text-ink-800">Worth a look</h3>
      <ul className="space-y-2 text-[13px]">
        {q.data.map((h) => (
          <li key={h.label} className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <button type="button" className="text-left font-medium text-brand-700 hover:underline" onClick={() => onOpen(h.path)}>{h.label}</button>
              <div className="text-xs text-ink-500">{h.what}</div>
            </div>
            <span className="whitespace-nowrap text-ink-900 tabular-nums">{fmtBytes(h.allocated)}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}
