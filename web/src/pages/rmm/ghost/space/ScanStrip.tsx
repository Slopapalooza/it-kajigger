// How the scan is doing: what is being read, what it counted, and a way to stop it; or why its numbers are not complete.
import { CircleStop, Info, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { Button, Meter, Spinner, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { fmtBytes } from "@/lib/format";
import { counted } from "../files/common";
import { beganAt, isDrive, useNow, type Scan } from "./scan";

export function ScanStrip({ scan, onStop }: { scan: Scan; onStop: () => Promise<void> }) {
  if (scan.state === "running") return <Running scan={scan} onStop={onStop} />;
  const text = scan.gone ? "The device no longer has this scan. What is shown was read before that; scan again to see what is there now."
    : scan.state === "failed" ? `The scan failed: ${scan.error ?? "the device did not say why"}. What is shown was read before that.`
    : scan.state === "canceled" ? "The scan was stopped. The numbers cover what was read until then."
      : scan.truncated ? `The scan did not get through everything: ${scan.truncated}.` : null;
  if (!text && scan.settling) {
    return (
      <div className="flex items-center gap-2 border-b border-ink-100 px-4 py-2 text-[12.5px] text-ink-600">
        <Spinner className="size-3.5 shrink-0 text-ink-400" />Files with several names are being counted again after a change. The numbers are a little low until then.
      </div>
    );
  }
  if (!text) return null;
  const Icon = scan.gone || scan.state === "canceled" ? Info : TriangleAlert;
  return <div className="flex items-start gap-2 border-b border-amber-100 bg-amber-50 px-4 py-2 text-[13px] text-amber-900"><Icon className="mt-0.5 size-4 shrink-0" />{text}</div>;
}

/** Minutes and seconds, so that the strip moves every second. */
function clock(ms: number) {
  const s = Math.max(0, Math.floor(ms / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

function Running({ scan, onStop }: { scan: Scan; onStop: () => Promise<void> }) {
  const now = useNow(1000);
  const { toast } = useFeedback();
  const [stopping, setStopping] = useState(false);
  const stop = async () => {
    setStopping(true);
    try {
      await onStop();
    } catch (e) {
      toast(errorMessage(e), "error");
      setStopping(false);
    }
  };
  // How much of a folder is still to come is not known, so only a whole drive shows how far it is.
  const used = scan.drive && isDrive(scan.path) ? scan.drive.size - scan.drive.free : 0;
  const far = used > 0 ? Math.min(99, Math.floor((scan.usage.allocated / used) * 100)) : null;
  return (
    <div className="border-b border-brand-100 bg-brand-50/60 px-3 py-2 text-[12.5px] text-ink-700">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Spinner className="size-4 text-brand-600" />
        <span className="font-medium text-ink-900">Scanning {scan.path}</span>
        {far != null && (
          <span className="flex min-w-36 flex-1 items-center gap-2 sm:max-w-72" role="progressbar" aria-label={`Scan of ${scan.path}`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={far}>
            <Meter value={far} tone="brand" /><span className="w-8 tabular-nums">{far}%</span>
          </span>
        )}
        <span className="tabular-nums">{fmtBytes(scan.usage.allocated)} in {counted(scan.usage.files, "file")}</span>
        <span className="text-ink-500 tabular-nums">{clock(now - beganAt(scan))}</span>
        <Button size="sm" icon={CircleStop} className="ml-auto" loading={stopping} onClick={() => void stop()}>Stop</Button>
      </div>
      <div className="mt-0.5 truncate font-mono text-[11.5px] text-ink-500" title={scan.current ?? undefined}>{scan.current ?? " "}</div>
    </div>
  );
}
