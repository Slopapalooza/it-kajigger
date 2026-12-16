// Pasting what was copied or cut in the Files panel into a folder on the same device. Nothing is ever replaced: a name
// that is taken gets a free one ("report (2).pdf"), or the item is skipped. The agent copies under a temporary name and
// gives the copy its name only when it is complete.
import { useQueryClient } from "@tanstack/react-query";
import { ClipboardPaste, File as FileIcon, Folder, Link2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Badge, Button, Input, Loading, Modal, Select, Spinner, useFeedback } from "@/components/ui";
import { ApiError, errorMessage } from "@/lib/api";
import { fmtBytes } from "@/lib/format";
import { ghostCall, type Workspace } from "../api";
import { setClip, type Clip } from "./clipboard";
import { counted, expectOf, finalResult, folderOf, joinPath, within, type FileItem, type FileJob } from "./common";
import { JobProgress } from "./jobs";

type State = "checking" | "ready" | "blocked" | "running" | "done" | "failed" | "skipped";
type Plan = { it: FileItem; name: string; taken: boolean; keep: "both" | "skip"; state: State; note: string | null };

const splitName = (name: string, folder: boolean) => {
  const dot = folder ? -1 : name.lastIndexOf(".");
  return dot > 0 ? [name.slice(0, dot), name.slice(dot)] : [name, ""];
};

/** Names to try when `name` is taken: "name - Copy" for a copy in its own folder, "name (2)" otherwise. */
function candidates(name: string, folder: boolean, sameFolder: boolean) {
  const [stem, ext] = splitName(name, folder);
  const out: string[] = [];
  if (sameFolder) {
    out.push(`${stem} - Copy${ext}`);
    for (let n = 2; n <= 20; n++) out.push(`${stem} - Copy (${n})${ext}`);
  } else {
    for (let n = 2; n <= 20; n++) out.push(`${stem} (${n})${ext}`);
  }
  return out;
}

export function PasteDialog({ ws, clip: shown, folder: opened, jobs, onClose, onWorking }: {
  ws: Workspace; clip: Clip; folder: string; jobs: FileJob[]; onClose: () => void; onWorking: (working: boolean) => void;
}) {
  // The folder and the clipboard as they were when the dialog opened: names are checked there, and that is where
  // everything goes, even if the page moves to another folder meanwhile.
  const [folder] = useState(opened);
  const [clip] = useState(shown);
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const move = clip.mode === "cut";
  const sameFolder = clip.items.every((it) => folderOf(it.path).toLowerCase() === folder.replace(/\\$/, "").toLowerCase());
  const [plans, setPlans] = useState<Plan[]>(() => clip.items.map((it) => ({ it, name: it.name, taken: false, keep: "both", state: "checking", note: null })));
  const [phase, setPhase] = useState<"confirm" | "running" | "finished">("confirm");
  // Set when the dialog goes away, so work still on its way stops (cleared again on mount: development mode mounts twice).
  const closed = useRef(false);
  const started = useRef(false);
  useEffect(() => {
    closed.current = false;
    return () => { closed.current = true; };
  }, []);
  const update = (i: number, p: Partial<Plan>) => setPlans((all) => all.map((x, j) => (j === i ? { ...x, ...p } : x)));

  /** Whether something has this name in the folder now. */
  const exists = async (name: string) => {
    try {
      const res = await ghostCall(ws.id, "files.properties", { path: joinPath(folder, name) });
      return res.status === "ok";
    } catch (e) {
      if (e instanceof ApiError && /not found$/i.test(e.message)) return false;
      throw e;
    }
  };
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void (async () => {
      for (let i = 0; i < clip.items.length; i++) {
        const it = clip.items[i]!;
        if (closed.current) return;
        if (it.protected) { update(i, { state: "blocked", note: `It is protected (${it.protected}).` }); continue; }
        if (it.folder && !it.link && within(folder, it.path)) { update(i, { state: "blocked", note: "A folder cannot go into itself." }); continue; }
        if (!move && it.link) { update(i, { state: "blocked", note: "Links are not copied; copy what it points to instead." }); continue; }
        if (!move && it.cloud_only) { update(i, { state: "blocked", note: "It is only in the cloud: copying it would download it." }); continue; }
        if (move && sameFolder) { update(i, { state: "skipped", note: "It is in this folder already." }); continue; }
        try {
          let name = it.name;
          let taken = false;
          if (await exists(name)) {
            taken = true;
            name = "";
            for (const c of candidates(it.name, it.folder, sameFolder)) {
              if (!(await exists(c))) { name = c; break; }
            }
          }
          update(i, { name: name || it.name, taken, keep: name ? "both" : "skip", state: name ? "ready" : "blocked", note: name ? null : "No free name was found." });
        } catch (e) {
          update(i, { state: "blocked", note: errorMessage(e) });
        }
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const checking = plans.some((p) => p.state === "checking");
  const todo = plans.filter((p) => p.state === "ready" && !(p.taken && p.keep === "skip"));
  const bytes = todo.reduce((t, p) => t + (p.it.kind === "file" ? (p.it.size ?? 0) : 0), 0);
  const badName = (n: string) => !n.trim() || /[\\/:*?"<>|]/.test(n);

  const run = async () => {
    setPhase("running");
    onWorking(true);
    let ok = 0;
    let other = 0;
    for (let i = 0; i < plans.length; i++) {
      const p = plans[i]!;
      if (closed.current) break;
      if (p.state !== "ready") continue;
      if (p.taken && p.keep === "skip") { update(i, { state: "skipped", note: "Skipped: the name is taken." }); continue; }
      update(i, { state: "running" });
      const expect = p.it.kind === "folder" ? { kind: "folder" } : expectOf(p.it);
      try {
        const first = await ghostCall(ws.id, move ? "files.move" : "files.copy", { path: p.it.path, to: folder, name: p.name.trim() }, expect);
        const res = await finalResult(ws.id, first, () => closed.current);
        if (res.status === "ok") {
          ok++;
          const skipped = res.result?.skipped_count ? ` (${counted(res.result.skipped_count, "item")} not copied: links and cloud-only files)` : "";
          update(i, { state: "done", note: skipped || null });
        } else {
          other++;
          const note = res.status === "stale" ? "It changed since it was copied to the clipboard. Nothing was done."
            : res.status === "running" ? "Still running on the device; its result appears in Changes and results."
            : res.error ?? `The device answered ${res.status}.`;
          update(i, { state: "failed", note });
        }
      } catch (e) {
        other++;
        update(i, { state: "failed", note: errorMessage(e) });
      }
    }
    onWorking(false);
    setPhase("finished");
    if (move && other === 0) setClip(ws.id, null);
    void qc.invalidateQueries({ queryKey: ["ghost", ws.id] });
    void qc.invalidateQueries({ queryKey: ["ghost-operations", ws.id] });
    if (!closed.current) toast(other ? `${ok} ${move ? "moved" : "copied"}, ${other} not` : `${counted(ok, "item")} ${move ? "moved" : "copied"}`, other ? "info" : "success");
  };

  return (
    <Modal open onClose={phase === "running" ? () => undefined : onClose} size="lg" title={`${move ? "Move" : "Copy"} ${counted(clip.items.length, "item")} here`}
      description={<>To <span className="font-mono text-xs">{folder}</span></>}
      footer={phase === "confirm" ? (
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={ClipboardPaste} disabled={checking || todo.length === 0 || todo.some((p) => badName(p.name))} onClick={() => void run()}>
            {move ? "Move" : "Copy"}{todo.length === clip.items.length || todo.length === 0 ? "" : ` ${todo.length} of ${clip.items.length}`}
          </Button>
        </>
      ) : <Button disabled={phase === "running"} onClick={onClose}>{phase === "running" ? "Working…" : "Close"}</Button>}>
      <div className="space-y-3 text-[13.5px]">
        {phase === "confirm" && (checking ? <Loading label="Checking the names in this folder" /> : (
          <p className="text-ink-700">
            {move
              ? "Within a drive, a move only renames. To another drive, the agent copies first and then deletes only what it copied, if it has not changed meanwhile."
              : "The agent copies each item under a temporary name and gives it its name only when the copy is complete. Links and files that are only in the cloud are not copied."}
            {" "}An item that is already there is never replaced.{bytes > 0 && ` Files: ${fmtBytes(bytes)}.`}
          </p>
        ))}
        <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
          {plans.map((p, i) => {
            const Icon = p.it.link ? Link2 : p.it.folder ? Folder : FileIcon;
            const j = p.state === "running" ? jobs.find((x) => x.path.toLowerCase() === p.it.path.toLowerCase()) : undefined;
            return (
              <li key={p.it.path} className="flex items-start gap-2.5 px-3 py-2">
                <Icon className="mt-0.5 size-4 shrink-0 text-ink-500" />
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="break-all text-ink-900">{p.it.path}</div>
                  {p.taken && p.state === "ready" && phase === "confirm" && (
                    <div className="flex flex-wrap items-center gap-2 text-xs text-ink-600">
                      <span>{p.it.name} is taken here.</span>
                      <Select value={p.keep} onChange={(e) => update(i, { keep: e.target.value as Plan["keep"] })} className="h-7 w-auto text-xs" aria-label={`What to do with ${p.it.name}`}>
                        <option value="both">Keep both, name it</option>
                        <option value="skip">Skip it</option>
                      </Select>
                      {p.keep === "both" && <Input value={p.name} onChange={(e) => update(i, { name: e.target.value })} className="h-7 w-56 text-xs" aria-label="New name" spellCheck={false} />}
                    </div>
                  )}
                  {!p.taken && p.state === "ready" && phase === "confirm" && <div className="text-xs text-ink-500">{p.it.kind === "file" ? fmtBytes(p.it.size) : p.it.kind === "folder" ? "A folder, with what it holds" : "The link itself"}</div>}
                  {j && <JobProgress workspaceId={ws.id} job={j} />}
                  {p.note && <div className={p.state === "failed" || p.state === "blocked" ? "text-xs text-red-700" : "text-xs text-ink-500"}>{p.note}</div>}
                  {p.state === "done" && p.name !== p.it.name && <div className="text-xs text-ink-500">As {p.name}</div>}
                </div>
                <div className="shrink-0">
                  {p.state === "checking" || p.state === "running" ? <Spinner className="size-4" />
                    : p.state === "done" ? <Badge tone="green" dot>{move ? "Moved" : "Copied"}</Badge>
                    : p.state === "failed" || p.state === "blocked" ? <Badge tone="red">Not {move ? "moved" : "copied"}</Badge>
                    : p.state === "skipped" ? <Badge>Skipped</Badge> : null}
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </Modal>
  );
}
