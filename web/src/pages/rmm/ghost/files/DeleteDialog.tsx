// Deleting folders with what they hold, or several items at once: each folder is counted first (`files.summary`), the
// technician holds the Delete button for two seconds, and the agent deletes a folder only if it still holds exactly
// what was counted. Credential stores and the folders Windows depends on are never deleted.
import { useQueryClient } from "@tanstack/react-query";
import { Check, Cloud, File as FileIcon, Folder, Link2, Lock, RefreshCcw, TriangleAlert, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Badge, Button, Loading, Modal, Spinner, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { fmtBytes } from "@/lib/format";
import { ghostCall, type CallResult, type Workspace } from "../api";
import { counted, expectOf, finalResult, inTurn, patiently, treeExpect, type FileItem, type FileJob, type Summary } from "./common";
import { HoldButton, JobProgress } from "./jobs";

type State = "counting" | "ready" | "blocked" | "deleting" | "done" | "failed" | "stale" | "skipped";
type Plan = {
  it: FileItem; summary: Summary | null; state: State; note: string | null;
  /** The count itself failed, so it can be tried again. */
  uncounted?: boolean;
};

/** Why an item is never deleted, if it is not. */
function blocker(it: FileItem, s: Summary | null): string | null {
  if (it.protected) return `It is protected (${it.protected}).`;
  if (!s) return null;
  if (s.kept) return it.profile ? "It is a user's profile, which goes only with Remove profile." : `It is ${s.kept}, which is never deleted.`;
  if (s.system) return `It is ${s.system}: whole folders there are not deleted.`;
  if (s.protected_count) return `It holds ${counted(s.protected_count, "protected item")}, such as ${s.protected[0]?.path} (${s.protected[0]?.why}).`;
  if (s.kept_inside_count) return `It holds ${s.kept_inside[0]?.path}, which is ${s.kept_inside[0]?.why} and is never deleted.`;
  if (s.truncated) return `It is too large to delete in one change: ${s.truncated}.`;
  return null;
}

export function DeleteDialog({ ws, items, jobs, onClose, onWorking, freed }: {
  ws: Workspace; items: FileItem[]; jobs: FileJob[]; onClose: () => void; onWorking: (working: boolean) => void;
  /** The disk space the deletion freed, asked for once it is through (the Disk space view knows it from its scan). */
  freed?: () => Promise<number>;
}) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const [plans, setPlans] = useState<Plan[]>(() => items.map((it) => ({ it, summary: null, state: it.kind === "folder" ? "counting" : "ready", note: null })));
  const [phase, setPhase] = useState<"confirm" | "running" | "finished">("confirm");
  // Set when the dialog goes away, so work still on its way stops (cleared again on mount: development mode mounts twice).
  const closed = useRef(false);
  const started = useRef(false);
  useEffect(() => {
    closed.current = false;
    return () => { closed.current = true; };
  }, []);
  const update = (i: number, p: Partial<Plan>) => setPlans((all) => all.map((x, j) => (j === i ? { ...x, ...p } : x)));

  const count = async (i: number, it: FileItem) => {
    update(i, { state: "counting", note: null, uncounted: false });
    try {
      const res = await inTurn(`${ws.id}-count`, async () => (closed.current ? null : await patiently(() => ghostCall<Summary>(ws.id, "files.summary", { path: it.path }))));
      if (!res) return;
      if (res.status !== "ok" || !res.result) {
        update(i, { state: "blocked", note: res.error ?? `The device answered ${res.status}.`, uncounted: true });
        return;
      }
      const why = blocker(it, res.result);
      update(i, { summary: res.result, state: why ? "blocked" : "ready", note: why });
    } catch (e) {
      update(i, { state: "blocked", note: errorMessage(e), uncounted: true });
    }
  };
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    items.forEach((it, i) => {
      if (it.protected) update(i, { state: "blocked", note: blocker(it, null) });
      else if (it.kind === "folder") void count(i, it);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const ready = plans.filter((p) => p.state === "ready");
  const counting = plans.some((p) => p.state === "counting");
  const blocked = plans.filter((p) => p.state === "blocked");
  const total = ready.reduce(
    (t, p) => {
      if (p.it.kind === "folder" && p.summary) {
        t.files += p.summary.files; t.folders += p.summary.folders + 1; t.links += p.summary.links; t.bytes += p.summary.bytes; t.cloud += p.summary.cloud_only;
      } else if (p.it.kind === "folder") t.folders += 1;
      else if (p.it.kind === "link") t.links += 1;
      else { t.files += 1; t.bytes += p.it.size ?? 0; if (p.it.cloud_only) t.cloud += 1; }
      return t;
    },
    { files: 0, folders: 0, links: 0, bytes: 0, cloud: 0 },
  );

  const run = async () => {
    setPhase("running");
    onWorking(true);
    let ok = 0;
    let other = 0;
    for (let i = 0; i < plans.length; i++) {
      const p = plans[i]!;
      if (p.state !== "ready" || closed.current) continue;
      update(i, { state: "deleting" });
      const folder = p.it.kind === "folder";
      try {
        const first = await ghostCall(ws.id, "files.delete", folder ? { path: p.it.path, recursive: true } : { path: p.it.path },
          folder && p.summary ? treeExpect(p.summary) : expectOf(p.it));
        const res: CallResult = await finalResult(ws.id, first, () => closed.current);
        if (res.status === "ok") {
          ok++;
          update(i, { state: "done", note: null });
        } else if (res.status === "stale") {
          other++;
          const now = res.result?.actual;
          update(i, {
            state: "stale",
            note: now?.exists === false ? "It is gone already." : folder && now
              ? `It changed since it was counted: it now holds ${counted(now.files, "file")} and ${counted(now.folders, "folder")} (${fmtBytes(now.bytes)}). Nothing was deleted.`
              : "It changed since it was shown. Nothing was deleted.",
          });
        } else if (res.status === "running") {
          other++;
          update(i, { state: "failed", note: "Still running on the device; its result appears in Changes and results." });
        } else {
          other++;
          update(i, { state: "failed", note: res.error ?? `The device answered ${res.status}.` });
        }
      } catch (e) {
        other++;
        update(i, { state: "failed", note: errorMessage(e) });
      }
    }
    onWorking(false);
    setPhase("finished");
    void qc.invalidateQueries({ queryKey: ["ghost", ws.id] });
    void qc.invalidateQueries({ queryKey: ["ghost-operations", ws.id] });
    if (closed.current) return;
    const space = (await freed?.().catch(() => 0)) ?? 0;
    const text = other ? `${ok} deleted, ${other} not` : ok === 1 ? `${plans.find((p) => p.state !== "blocked")?.it.name} deleted` : `${ok} items deleted`;
    toast(space > 0 ? `${text}. ${fmtBytes(space)} freed.` : text, other ? "info" : "success");
  };

  const recount = (i: number) => void count(i, plans[i]!.it);
  const title = items.length === 1 ? `Delete ${items[0]!.name}?` : `Delete ${items.length} items?`;
  const job = (path: string) => jobs.find((j) => j.operation === "files.delete" && j.path.toLowerCase() === path.toLowerCase());

  return (
    <Modal open onClose={phase === "running" ? () => undefined : onClose} size="lg" title={title}
      description={phase === "confirm" ? "Hold the Delete button for two seconds to delete." : undefined}
      footer={phase === "confirm" ? (
        <>
          <Button onClick={onClose}>Cancel</Button>
          <HoldButton disabled={counting || ready.length === 0} onHeld={() => void run()}>
            {ready.length === items.length || ready.length === 0 ? "Delete" : `Delete ${ready.length} of ${items.length}`}
          </HoldButton>
        </>
      ) : <Button disabled={phase === "running"} onClick={onClose}>{phase === "running" ? "Deleting…" : "Close"}</Button>}>
      <div className="space-y-3 text-[13.5px]">
        {phase === "confirm" && (counting ? <Loading label="Counting what the folders hold on the device" /> : ready.length > 0 && (
          <div className="flex gap-2.5 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-red-950">
            <TriangleAlert className="mt-0.5 size-4 shrink-0" />
            <div>
              <b className="font-semibold">There is no recycle bin here.</b> Deletes {[
                total.files && counted(total.files, "file"), total.folders && counted(total.folders, "folder"), total.links && counted(total.links, "link"),
              ].filter(Boolean).join(", ")} ({fmtBytes(total.bytes)}) for good.
              {total.links > 0 && " Links are deleted as links; what they point to is not touched."}
              {" "}A folder is deleted only if it still holds exactly what was counted here.
            </div>
          </div>
        ))}
        {phase === "confirm" && total.cloud > 0 && (
          <div className="flex gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-amber-950">
            <Cloud className="mt-0.5 size-4 shrink-0" />
            <div>{counted(total.cloud, "file")} {total.cloud === 1 ? "is" : "are"} only in the cloud. Deleting {total.cloud === 1 ? "it" : "them"} here deletes {total.cloud === 1 ? "it" : "them"} from the user's cloud storage too.</div>
          </div>
        )}
        {phase === "confirm" && blocked.length > 0 && !counting && (
          <p className="text-ink-700">{counted(blocked.length, "item")} cannot be deleted and {blocked.length === 1 ? "is" : "are"} left out.</p>
        )}
        <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
          {plans.map((p, i) => {
            const Icon = p.it.link ? Link2 : p.it.folder ? Folder : FileIcon;
            const j = p.state === "deleting" ? job(p.it.path) : undefined;
            return (
              <li key={p.it.path} className="flex items-start gap-2.5 px-3 py-2">
                <Icon className="mt-0.5 size-4 shrink-0 text-ink-500" />
                <div className="min-w-0 flex-1">
                  <div className="break-all text-ink-900">{p.it.path}</div>
                  <div className="text-xs text-ink-500">
                    {p.it.kind === "folder"
                      ? p.summary ? `${counted(p.summary.files, "file")}, ${counted(p.summary.folders, "folder")}${p.summary.links ? `, ${counted(p.summary.links, "link")}` : ""} · ${fmtBytes(p.summary.bytes)}` : p.state === "counting" ? "Counting…" : ""
                      : p.it.kind === "link" ? "The link itself" : fmtBytes(p.it.size)}
                  </div>
                  {j && <div className="mt-1"><JobProgress workspaceId={ws.id} job={j} /></div>}
                  {p.note && <div className={p.state === "blocked" || p.state === "failed" ? "mt-0.5 text-xs text-red-700" : "mt-0.5 text-xs text-amber-800"}>{p.note}</div>}
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  {p.state === "counting" || p.state === "deleting" ? <Spinner className="size-4" /> : p.state === "done" ? <Badge tone="green" dot>Deleted</Badge>
                    : p.state === "blocked" ? <Badge tone="red"><Lock className="mr-1 inline size-3" />Not deleted</Badge>
                    : p.state === "failed" ? <Badge tone="red"><X className="mr-1 inline size-3" />Not deleted</Badge>
                    : p.state === "stale" ? <Badge tone="yellow">Changed</Badge> : phase === "confirm" ? <Check className="size-4 text-ink-300" /> : null}
                  {((p.state === "stale" && phase === "finished" && p.it.kind === "folder") || (p.uncounted && phase === "confirm")) && (
                    <Button size="sm" icon={RefreshCcw} onClick={() => { setPhase("confirm"); recount(i); }}>Count again</Button>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
        {phase === "running" && <p className="text-xs text-ink-500">Deleting on the device, one item at a time. A large folder takes a while; Cancel stops it after the current item.</p>}
      </div>
    </Modal>
  );
}
