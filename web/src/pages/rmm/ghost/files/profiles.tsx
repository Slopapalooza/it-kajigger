// Users' profile folders (agent protocol 11.4, "User profiles"): whose a folder in C:\Users is and when it was last used,
// shown with the folder in Files and in Disk space, and the dialog that removes a profile. The account itself stays.
import { useQueryClient } from "@tanstack/react-query";
import { ShieldCheck, TriangleAlert, UserX } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Button, DL, Field, Input, Loading, Modal, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { fmtBytes, fmtDateTime, timeAgo } from "@/lib/format";
import { useGhostRead, type Workspace } from "../api";
import { counted, runChange, type FileItem, type FileJob, type Profile, type Summary } from "./common";
import { JobProgress } from "./jobs";

/** Used this recently, a profile is probably not an old one. */
const RECENT_DAYS = 30;
const UNUSED_DAYS = 90;
const daysSince = (at: string | null) => (at ? (Date.now() - Date.parse(at)) / 86_400_000 : null);

/** Whether nobody seems to need a profile anymore, so it is worth pointing at. */
export const looksUnused = (p: Profile) => !p.why && (p.leftover || (daysSince(p.last_used) ?? 0) > UNUSED_DAYS);
export const profileOwner = (p: Profile) => (p.leftover ? "No account here uses this folder" : p.account ?? "An account that Windows has no name for");
export const lastUsed = (p: Profile) => (p.last_used ? `last used ${timeAgo(p.last_used)}` : "last use not known");

/** Under a profile folder's name: whose it is, and the button that removes it. */
export function ProfileLine({ it, onRemove }: { it: FileItem; onRemove?: () => void }) {
  const p = it.profile;
  if (!p) return null;
  return (
    <div className="mt-0.5 ml-6 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-ink-500">
      <span className="wrap-anywhere">{profileOwner(p)}{p.why ? ` · ${p.why}` : p.leftover ? "" : ` · ${lastUsed(p)}`}</span>
      {onRemove && <Button size="sm" icon={UserX} disabled={!!p.why} aria-label={`Remove the profile ${it.name}`} onClick={onRemove}><span>Remove<span className="max-sm:hidden"> profile</span>…</span></Button>}
    </div>
  );
}

export function RemoveProfileDialog({ ws, it, held, jobs, onClose, onWorking, freed }: {
  ws: Workspace; it: FileItem;
  /** What a scan found in the folder, `partial` when it could not read all of it. Without it the device counts now. */
  held?: { files: number; allocated: number; partial?: boolean } | null;
  jobs: FileJob[]; onClose: () => void; onWorking: (working: boolean) => void;
  /** The disk space the removal freed, asked for once it is through (the Disk space view knows it from its scan). */
  freed?: () => Promise<number>;
}) {
  const p = it.profile!;
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const [typed, setTyped] = useState("");
  const [phase, setPhase] = useState<"confirm" | "running" | "failed">("confirm");
  const [note, setNote] = useState("");
  const closed = useRef(false);
  useEffect(() => {
    closed.current = false;
    return () => { closed.current = true; };
  }, []);
  // Counted before the button works: Windows does not let go of a folder that is being read.
  const count = useGhostRead<Summary>(ws.id, "files.summary", { path: it.path }, { enabled: !held && phase === "confirm", staleTime: Infinity });
  const counting = !held && count.isFetching;
  const size = held ? `${held.partial ? "At least " : ""}${counted(held.files, "file")}, ${fmtBytes(held.allocated)} on disk${held.partial ? ". Some folders in it could not be read; they are deleted too." : ""}`
    : count.data ? `${count.data.truncated ? "More than " : ""}${counted(count.data.files, "file")}, ${fmtBytes(count.data.bytes)}` : "Could not be counted";
  const days = daysSince(p.last_used);
  const ready = phase === "confirm" && !counting && typed.trim().toLowerCase() === it.name.toLowerCase();
  const job = jobs.find((j) => j.operation === "files.remove_profile" && j.path.toLowerCase() === it.path.toLowerCase());

  const run = async () => {
    if (!ready) return;
    setPhase("running");
    onWorking(true);
    let failure: string | null;
    try {
      const res = await runChange(ws.id, "files.remove_profile", { path: it.path, sid: p.sid, last_used: p.last_used }, { kind: "folder" }, () => closed.current);
      failure = res.status === "ok" ? null
        : res.status === "stale" ? (res.result?.actual?.exists === false ? "The folder is gone already." : "The profile was used or changed after this list was read. Nothing was removed.")
        : res.status === "running" ? "It is still running on the device. Its result appears in Changes and results."
        : sentence(res.error ?? `The device answered ${res.status}`);
    } catch (e) {
      failure = errorMessage(e);
    }
    onWorking(false);
    void qc.invalidateQueries({ queryKey: ["ghost", ws.id] });
    void qc.invalidateQueries({ queryKey: ["ghost-operations", ws.id] });
    if (closed.current) return;
    if (failure) {
      setNote(failure);
      setPhase("failed");
      return;
    }
    const space = (await freed?.().catch(() => 0)) ?? 0;
    toast(`Profile ${it.name} removed.${space > 0 ? ` ${fmtBytes(space)} freed.` : ""}`, "success");
    onClose();
  };

  return (
    <Modal open onClose={phase === "running" ? () => undefined : onClose} size="md" title={p.leftover ? `Remove the leftover profile ${it.name}?` : `Remove the profile of ${p.account ?? it.name}?`}
      footer={phase === "confirm" ? (
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="danger" icon={UserX} disabled={!ready} onClick={() => void run()}>Remove profile</Button>
        </>
      ) : <Button disabled={phase === "running"} onClick={onClose}>{phase === "running" ? "Removing…" : "Close"}</Button>}>
      <div className="space-y-3 text-[13.5px]">
        {phase === "failed" ? (
          <div role="alert" className="flex gap-2.5 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-red-950">
            <TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0" /><div className="min-w-0 wrap-anywhere">{note}</div>
          </div>
        ) : (
          <div className="flex gap-2.5 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-red-950">
            <TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0" />
            <div>
              <b className="font-semibold">Everything in this profile is deleted for good:</b> documents, desktop, downloads, pictures, browser and mail data, saved passwords, and settings.
            </div>
          </div>
        )}
        <DL items={[
          ["Folder", <span className="font-mono text-xs break-all">{it.path}</span>],
          ["Account", p.leftover ? "None: Windows has no record of this profile" : p.account ?? <span className="font-mono text-xs break-all">{p.sid}</span>],
          ...(p.leftover ? [] : [["Last used", p.last_used ? `${fmtDateTime(p.last_used)} (${timeAgo(p.last_used)})` : "Windows did not note it"] as [string, string]]),
          ...(phase === "confirm" && !counting ? [["Holds", size] as [string, string]] : []),
        ]} />
        {phase === "running" && (
          <div>
            {job ? <JobProgress workspaceId={ws.id} job={job} /> : <Loading label="Removing the profile on the device" />}
          </div>
        )}
        {phase === "confirm" && (
          <>
            {counting && <Loading label="Counting what it holds" />}
            {days != null && days < RECENT_DAYS && (
              <div className="flex gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-amber-950">
                <TriangleAlert aria-hidden className="mt-0.5 size-4 shrink-0" /><div>It was used {timeAgo(p.last_used)}. Make sure this person no longer needs what is in it.</div>
              </div>
            )}
            <div className="flex gap-2.5 rounded-lg border border-ink-100 bg-ink-50 px-3 py-2.5 text-ink-800">
              <ShieldCheck aria-hidden className="mt-0.5 size-4 shrink-0" />
              <div>{!p.leftover && "The account itself stays. If this person signs in here again, Windows makes a new, empty profile. "}Nothing is removed while anything in the folder is in use.</div>
            </div>
            <form onSubmit={(e) => { e.preventDefault(); void run(); }}>
              <Field label={<>Type <strong className="font-mono">{it.name}</strong> to confirm</>}>
                <Input value={typed} autoComplete="off" spellCheck={false} onChange={(e) => setTyped(e.target.value)} />
              </Field>
            </form>
          </>
        )}
      </div>
    </Modal>
  );
}

const sentence = (s: string) => `${s.charAt(0).toUpperCase()}${s.slice(1)}${/[.!?]$/.test(s) ? "" : "."}`;
