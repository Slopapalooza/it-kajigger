// The Volumes card on the device page: free space per volume, and the control that takes one volume out of disk space
// monitoring on this device (a USB backup disk, an archive volume that is full by design) or puts it back.
import { Bell, BellOff, ChartPie } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { Button, Card, cx, ErrorNote, Field, Meter, Modal, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtBytes, plural } from "@/lib/format";
import { useCan, useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { useEligibility } from "../ghost/api";
import { ghostView, OpenGhostDialog } from "../ghost/OpenGhost";
import { Ago } from "../parts";
import { deviceName, sameVolume, type Volume, type VolumeExclusion } from "../types";
import { useDevice } from "./context";

type Row = { name: string; label: string | null; volume: Volume | null; exclusion: VolumeExclusion | null };

/** Asks why a volume should not be monitored, then takes it out. */
export function StopMonitoringDialog({ volume, label, onClose }: { volume: string | null; label?: string | null; onClose: () => void }) {
  const { device, refresh } = useDevice();
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (volume) { setReason(""); setError(null); }
  }, [volume]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!volume) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ volume: string; resolved_alerts: number }>(`/rmm/devices/${device.id}/volume-exclusions`, { volume, reason: reason.trim() });
      toast(`Stopped monitoring ${res.volume}${res.resolved_alerts ? `; resolved ${plural(res.resolved_alerts, "alert")}` : ""}`);
      invalidate("list", "nav-counts", "dashboard");
      refresh();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={!!volume}
      onClose={onClose}
      size="sm"
      title={`Stop monitoring ${volume ?? ""}${label ? ` (${label})` : ""}?`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={BellOff} type="submit" form="stop-monitoring-form" loading={busy} disabled={!reason.trim()}>Stop monitoring</Button>
        </>
      }
    >
      <form id="stop-monitoring-form" onSubmit={submit} className="space-y-3.5">
        <p className="text-[13px] text-ink-600">
          Low disk space conditions skip this volume on {deviceName(device)}, and its open low disk space alerts are resolved. The device's other volumes are
          still monitored, and you can resume monitoring this one at any time.
        </p>
        <Field label="Reason" required hint="Shown on the volume, and recorded in the activity feed and the audit log.">
          <Textarea rows={2} required autoFocus maxLength={300} value={reason} onChange={(e) => setReason(e.target.value)}
            placeholder="USB backup disk; the backup job removes old copies when it fills" />
        </Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

/**
 * Whether the technician can look into this device's volumes in Ghost Shell, and the way there: the workspace they have
 * open, or the dialog that opens one. Nothing is asked for a device or a technician without Ghost Shell.
 */
function useSpaceView() {
  const { device } = useDevice();
  const scope = useScope();
  const navigate = useNavigate();
  const [asking, setAsking] = useState<string | null>(null);
  const { data } = useEligibility(device.id, useCan("ghost.use") && device.os_family === "windows");
  const open = data?.open;
  const can = open ? open.read.includes("files") && open.files_scan_supported !== false : !!data?.available && data.policy.read.includes("files");
  const view = (path: string) => ({ panel: "space", path });
  return {
    show: can ? (path: string) => (open ? void navigate(scope.forClient(data!.device.client_id, ghostView(device.id, view(path)))) : setAsking(path)) : null,
    dialog: asking && data && <OpenGhostDialog info={data} view={view(asking)} onClose={() => setAsking(null)} />,
  };
}

export default function VolumesCard() {
  const { device, refresh } = useDevice();
  const canManage = useCanEdit("devices.manage");
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [stopping, setStopping] = useState<Row | null>(null);
  const [resuming, setResuming] = useState<string | null>(null);
  const space = useSpaceView();

  const exclusions = device.volume_exclusions ?? [];
  const reported = (device.metrics?.volumes ?? []).filter((v) => v.total > 0);
  const rows: Row[] = reported.map((v) => ({ name: v.name, label: v.label ?? null, volume: v, exclusion: exclusions.find((x) => sameVolume(x.volume, v.name)) ?? null }));
  // A volume that is out of monitoring but missing from the last heartbeat (an unplugged backup disk) is still listed, so it can be put back.
  for (const x of exclusions) {
    if (!rows.some((r) => sameVolume(r.name, x.volume))) rows.push({ name: x.volume, label: x.label, volume: null, exclusion: x });
  }
  if (!rows.length) return null;
  const off = rows.filter((r) => r.exclusion).length;

  const resume = async (name: string) => {
    setResuming(name);
    try {
      await api.del(`/rmm/devices/${device.id}/volume-exclusions`, { volume: name });
      toast(`Monitoring ${name} again from the device's next heartbeat`);
      invalidate("list", "nav-counts", "dashboard");
      refresh();
    } catch (err) {
      toast(errorMessage(err), "error");
    } finally {
      setResuming(null);
    }
  };

  return (
    <Card title="Volumes" actions={off > 0 ? <span className="text-[12.5px] text-ink-500">{off} not monitored</span> : undefined}>
      <div className="grid gap-x-8 gap-y-4 sm:grid-cols-2">
        {rows.map((r) => {
          const v = r.volume;
          const used = v ? ((v.total - v.free) / v.total) * 100 : 0;
          const x = r.exclusion;
          return (
            <div key={r.name}>
              <div className="mb-1 flex items-baseline justify-between gap-2 text-[13px]">
                <span className={cx("truncate font-medium", x ? "text-ink-600" : "text-ink-900")}>{r.name}{r.label ? <span className="font-normal text-ink-500"> {r.label}</span> : null}</span>
                <span className="whitespace-nowrap text-ink-600 tabular-nums">{v ? `${fmtBytes(v.free)} free of ${fmtBytes(v.total)}` : "Not in the last heartbeat"}</span>
              </div>
              {/* Gray while not monitored: how full it is no longer counts as a problem. */}
              <Meter value={used} tone={x ? "gray" : undefined} className="h-2" />
              <div className="mt-1 flex min-h-7 flex-wrap items-center justify-between gap-x-2 text-[12px] text-ink-500 tabular-nums">
                <span>{v ? `${used.toFixed(0)}% used${v.fs ? ` · ${v.fs}` : ""}` : null}</span>
                <span className="-ml-2.5 flex flex-wrap items-center">
                  {space.show && v && /^[a-z]:\\?$/i.test(r.name) && (
                    <Button size="sm" variant="ghost" icon={ChartPie} onClick={() => space.show!(`${r.name.slice(0, 2).toUpperCase()}\\`)}>What uses the space?</Button>
                  )}
                  {canManage && (x ? (
                    <Button size="sm" variant="ghost" icon={Bell} loading={resuming === r.name} onClick={() => void resume(r.name)}>Resume monitoring</Button>
                  ) : (
                    <Button size="sm" variant="ghost" icon={BellOff} onClick={() => setStopping(r)}>Stop monitoring</Button>
                  ))}
                </span>
              </div>
              {x && (
                <div className="mt-1 flex items-start gap-2 rounded-md bg-ink-50 px-2.5 py-1.5 text-[12.5px] text-ink-600">
                  <BellOff className="mt-0.5 size-3.5 shrink-0 text-ink-500" aria-hidden />
                  <p className="min-w-0 break-words">
                    <span className="font-medium text-ink-800">Not monitored:</span> {x.reason}
                    <span className="text-ink-500"> · {x.excluded_by_name ?? "System"}, <Ago ts={x.excluded_at} /></span>
                  </p>
                </div>
              )}
            </div>
          );
        })}
      </div>
      {space.dialog}
      <StopMonitoringDialog volume={stopping?.name ?? null} label={stopping?.label} onClose={() => setStopping(null)} />
    </Card>
  );
}
