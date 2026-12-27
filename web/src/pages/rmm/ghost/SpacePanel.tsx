// Disk space: what takes up the space on a drive or in a folder of the device (agent protocol 11.4). The agent measures
// in the background and saves the result on the device, so this view picks up a scan that is running or done, or else
// opens the last one. It is part of the Files panel's permission and deletes only through that panel's operations.
import { ChartPie } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router";
import { Button, Card, EmptyState, ErrorNote, Loading, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import type { Workspace } from "./api";
import { within } from "./files/common";
import { ReadOnlyBadge } from "./parts";
import { Explorer, type Tab } from "./space/Explorer";
import { covers, letGo, savedFor, useScan, useScanControl } from "./space/scan";
import { Start } from "./space/Start";

/** A path from the address bar as the agent writes it. */
const tidy = (p: string | null) => {
  const t = (p ?? "").trim().replace(/\//g, "\\").replace(/\\+$/, "");
  return !t ? null : /^[a-z]:$/i.test(t) ? `${t.toUpperCase()}\\` : t;
};

export default function SpacePanel({ ws }: { ws: Workspace }) {
  const [sp, setSp] = useSearchParams();
  const path = tidy(sp.get("path"));
  const asked = sp.get("tab");
  const tab: Tab = asked === "largest" || asked === "cleanup" ? asked : "folders";
  // A device without a connection says nothing about its agent, and what is on screen stays through a short gap.
  const supported = ws.files_scan_supported !== false || !ws.online;
  const q = useScan(ws.id, supported);
  const { start, open, refresh } = useScanControl(ws.id);
  const { toast } = useFeedback();
  const [starting, setStarting] = useState<string | null>(null);
  // What is in view stays while it says something: the device may let go of the scan while a change still runs, or
  // before the technician has read what became of it.
  const [busy, setBusy] = useState(false);
  const kept = useRef(q.data?.scan ?? null);
  if (q.data?.scan) kept.current = q.data.scan;
  const scan = q.data?.scan ?? (busy && kept.current ? letGo(kept.current) : null);
  const saved = q.data?.saved ?? null;

  // The last numbers come with the end of the scan, or of settling after a change: what is on screen may be older.
  const state = scan && `${scan.scan_id} ${scan.state} ${!!scan.settling}`;
  const last = useRef(state);
  // Remembered so that a scan the device let go of can be named.
  const [seen, setSeen] = useState<string | null>(null);
  useEffect(() => {
    if (scan) setSeen(scan.path);
    if (state && last.current && state !== last.current && !scan.gone) void refresh();
    last.current = state;
  }, [state]); // eslint-disable-line react-hooks/exhaustive-deps

  const go = (to: string | null, t: Tab | "drives" = "folders") =>
    setSp({ panel: "space", ...(to ? { path: to } : {}), ...(t !== "folders" ? { tab: t } : {}) });
  const begin = async (what: string) => {
    setStarting(what);
    try {
      await start(what);
      // A folder that was asked for stays in view when the new scan has it.
      if (asked === "drives" || (path && !within(path, what))) go(what);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setStarting(null);
    }
  };

  // A saved scan that is being opened, and one that could not be.
  const [opening, setOpening] = useState<string | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const show = async (what: string) => {
    setOpening(what);
    try {
      await open(what);
      setFailed(null);
      return true;
    } catch (e) {
      setFailed(what);
      toast(errorMessage(e), "error");
      return false;
    } finally {
      setOpening(null);
    }
  };
  // Without a scan of what was asked for, the last one opens by itself. A scan that runs is not taken away for it.
  const explore = !!scan && asked !== "drives" && (!path || covers(scan, path));
  const missing = !!ws.online && !explore && !busy && asked !== "drives" && scan?.state !== "running";
  const wanted = missing ? savedFor(saved, path)?.path ?? null : null;
  const opens = wanted != null && wanted !== failed;
  useEffect(() => {
    if (opens) void show(wanted);
  }, [opens, wanted]); // eslint-disable-line react-hooks/exhaustive-deps

  const heading = <h2 className="mb-3.5 flex items-center gap-2 text-xl font-semibold">Disk space{supported && !ws.write.includes("files") && <ReadOnlyBadge />}</h2>;
  if (!supported) {
    return (
      <div>
        {heading}
        <EmptyState icon={ChartPie} title="This device's agent cannot measure disk space yet">Disk space needs agent 0.1.48 or later. It appears here once the device updates.</EmptyState>
      </div>
    );
  }
  return (
    <div>
      {heading}
      <Card pad={false} className="overflow-hidden">
        {q.isLoading ? <Loading label="Asking the device for its scan" /> : q.error && q.data === undefined ? (
          <div className="m-3 space-y-2"><ErrorNote error={q.error} /><Button size="sm" onClick={() => void q.refetch()}>Try again</Button></div>
        ) : explore ? (
          <Explorer ws={ws} scan={scan} path={path ?? scan.path} tab={tab} starting={starting != null} onScan={(p) => void begin(p)}
            onTab={(t) => go(path, t)} onOpen={(p) => go(p)} onDrives={() => go(null, "drives")} onFiles={(p) => setSp({ panel: "files", path: p })} onBusy={setBusy} />
        ) : opens ? <Loading label="Opening the last scan" /> : (
          <Start ws={ws} path={asked === "drives" ? null : path} scans={{ scan, saved }} lost={seen} starting={starting} opening={opening} onScan={(p) => void begin(p)}
            onShow={async (p, from) => { if (from === "scan" || (await show(p))) go(p); }} />
        )}
      </Card>
    </div>
  );
}
