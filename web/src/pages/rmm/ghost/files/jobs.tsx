// Changes that run a while on the device (copying, moving, or deleting whole folders, emptying temporary ones): their progress, read with
// `files.jobs`, and a way to cancel them between two items (`files.cancel`).
import { useQuery } from "@tanstack/react-query";
import { BrushCleaning, CircleStop, Copy, FolderInput, Trash2, UserX } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Button, cx, Meter, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { fmtBytes } from "@/lib/format";
import { ghostCall } from "../api";
import { counted, type FileJob } from "./common";

/** The device's running file jobs of a workspace: read once, then every second and a half while `watching` or any runs. */
export function useFileJobs(workspaceId: number, watching: boolean, enabled = true) {
  return useQuery({
    enabled,
    queryKey: ["ghost-file-jobs", workspaceId],
    queryFn: async () => {
      const res = await ghostCall<{ jobs: FileJob[] }>(workspaceId, "files.jobs");
      return res.status === "ok" ? (res.result?.jobs ?? []) : [];
    },
    refetchInterval: (q) => (watching || (q.state.data?.length ?? 0) > 0 ? 1500 : false),
    retry: false,
  });
}

const verbs: Record<string, [string, typeof Copy]> = {
  "files.copy": ["Copying", Copy],
  "files.move": ["Moving", FolderInput],
  "files.delete": ["Deleting", Trash2],
  "files.empty": ["Emptying", BrushCleaning],
  "files.remove_profile": ["Removing the profile", UserX],
};

/** How far a job is, in words: bytes when it moves content, items otherwise. */
export function jobProgress(j: FileJob): { percent: number; text: string } {
  if (j.phase === "counting") return { percent: 0, text: "Counting what it holds" };
  if (j.phase === "removing the profile") return { percent: 0, text: "Taking it out of Windows" };
  // Nobody counted before: there is no total to compare with.
  if (!j.total_items) return { percent: 0, text: `${counted(j.done_items, "item")} so far` };
  const byBytes = j.total_bytes > 0 && (j.operation === "files.copy" || j.operation === "files.move");
  const percent = ((byBytes ? j.done_bytes / j.total_bytes : j.done_items / j.total_items)) * 100;
  const items = `${j.done_items.toLocaleString()} of ${counted(j.total_items, "item")}`;
  return { percent: Math.min(100, percent), text: byBytes ? `${fmtBytes(j.done_bytes)} of ${fmtBytes(j.total_bytes)} · ${items}` : items };
}

/** Asks the device to stop a job between two items. */
export function CancelJob({ workspaceId, job }: { workspaceId: number; job: FileJob }) {
  const { toast } = useFeedback();
  const [stopping, setStopping] = useState(false);
  const cancel = async () => {
    setStopping(true);
    try {
      const res = await ghostCall<{ canceled: boolean }>(workspaceId, "files.cancel", { op_id: job.op_id });
      if (res.status !== "ok" || !res.result?.canceled) toast("It had already finished.", "info");
    } catch (e) {
      toast(errorMessage(e), "error");
      setStopping(false);
    }
  };
  return <Button size="sm" variant="ghost" icon={CircleStop} disabled={stopping || job.canceling} onClick={() => void cancel()}>Cancel</Button>;
}

/** A job's progress bar and its words, with a way to cancel it. */
export function JobProgress({ workspaceId, job }: { workspaceId: number; job: FileJob }) {
  const p = jobProgress(job);
  return (
    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <Meter value={p.percent} tone="brand" className="max-w-64 min-w-24 flex-1" />
      <span className="text-xs text-ink-500 tabular-nums">{job.canceling ? "Stopping after the current item" : p.text}</span>
      <CancelJob workspaceId={workspaceId} job={job} />
    </div>
  );
}

export function JobLine({ workspaceId, job }: { workspaceId: number; job: FileJob }) {
  const [verb, Icon] = verbs[job.operation] ?? ["Working on", Copy];
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12.5px]">
      <Icon className="size-3.5 shrink-0 text-ink-500" />
      <span className="w-64 min-w-0 truncate text-ink-800" title={job.path}>{verb} {job.path}</span>
      <div className="min-w-64 flex-1"><JobProgress workspaceId={workspaceId} job={job} /></div>
    </li>
  );
}

export function JobsStrip({ workspaceId, jobs }: { workspaceId: number; jobs: FileJob[] }) {
  if (!jobs.length) return null;
  return (
    <div className="border-t border-ink-100 bg-brand-50/40 px-3 py-2">
      <div className="mb-1 text-xs font-semibold text-ink-600">Working on the device</div>
      <ul className="space-y-1.5">{jobs.map((j) => <JobLine key={j.op_id} workspaceId={workspaceId} job={j} />)}</ul>
    </div>
  );
}

/**
 * A button that acts only after it is held down for `ms` (two seconds by default): with the mouse, a finger, or the
 * space or Enter key. Letting go early does nothing.
 */
export function HoldButton({ onHeld, disabled, ms = 2000, children, className }: {
  onHeld: () => void; disabled?: boolean; ms?: number; children: ReactNode; className?: string;
}) {
  const [progress, setProgress] = useState(0);
  const started = useRef<number | null>(null);
  const frame = useRef(0);
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const held = useRef(onHeld);
  held.current = onHeld;
  const stop = () => {
    cancelAnimationFrame(frame.current);
    clearTimeout(timer.current);
    started.current = null;
    setProgress(0);
  };
  useEffect(() => () => {
    cancelAnimationFrame(frame.current);
    clearTimeout(timer.current);
  }, []);
  // The fill follows the screen's frames; the timer decides, so a page the browser paints less often still acts.
  const tick = () => {
    if (started.current == null) return;
    setProgress(Math.min(1, (performance.now() - started.current) / ms));
    frame.current = requestAnimationFrame(tick);
  };
  const begin = () => {
    if (disabled || started.current != null) return;
    started.current = performance.now();
    frame.current = requestAnimationFrame(tick);
    timer.current = setTimeout(() => {
      stop();
      held.current();
    }, ms);
  };
  const seconds = Math.round(ms / 100) / 10;
  return (
    <button
      type="button"
      disabled={disabled}
      aria-label={`${typeof children === "string" ? children : "Confirm"}: hold for ${seconds} seconds`}
      onPointerDown={(e) => {
        if (e.button !== 0) return;
        try {
          // Letting go anywhere ends the hold, even off the button.
          e.currentTarget.setPointerCapture(e.pointerId);
        } catch {
          // A pointer that cannot be captured still holds; leaving the button then ends it.
        }
        begin();
      }}
      onPointerUp={stop}
      onPointerCancel={stop}
      onPointerLeave={(e) => {
        if (!e.currentTarget.hasPointerCapture(e.pointerId)) stop();
      }}
      onKeyDown={(e) => {
        if ((e.key === " " || e.key === "Enter") && !e.repeat) {
          e.preventDefault();
          begin();
        }
      }}
      onKeyUp={(e) => {
        if (e.key === " " || e.key === "Enter") stop();
      }}
      onBlur={stop}
      onContextMenu={(e) => e.preventDefault()}
      className={cx(
        "relative inline-flex h-9 shrink-0 touch-none items-center justify-center overflow-hidden rounded-md bg-red-600 px-3.5 text-sm font-medium whitespace-nowrap text-white shadow-sm select-none hover:bg-red-700 disabled:bg-red-300",
        className,
      )}
    >
      <span aria-hidden className="absolute inset-y-0 left-0 bg-red-900/60" style={{ width: `${progress * 100}%` }} />
      <span className="relative">{progress > 0 ? "Keep holding…" : children}</span>
    </button>
  );
}
