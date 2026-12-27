// Desktop preview card on the device Overview tab (docs/agent-protocol.md section 13). Shown only to technicians whose
// role has "See desktop previews", and only while the device's policy takes previews. Loading a picture is audited by
// the server (once per technician and device each quarter hour).
import { useQuery } from "@tanstack/react-query";
import { Camera, Clock, Lock, Maximize2, MonitorOff, TriangleAlert, UserX } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Button, Card, cx, ErrorNote, Loading, Modal, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtDateTime, fmtIdle, plural, timeAgo } from "@/lib/format";
import { useCan, useCanWrite, useScope } from "@/lib/scope";
import { Ago } from "../parts";
import { useDevice } from "./context";
import { policySection, sectionPolicy, useDevicePolicy } from "./policy";

type PreviewItem = { id: number; captured_at: string; received_at: string; width: number; height: number; user: string; requested_by_name: string | null };
type PreviewStatus = "ok" | "no_user" | "locked" | "disabled" | "failed";
type PreviewInfo = {
  enabled: boolean; interval_minutes: number; notify_user: boolean; keep: number; retention_hours?: number;
  online: boolean; supported: boolean | null; agent_version: string | null;
  state: { status: PreviewStatus; message: string; user: string; reported_at: string } | null;
  items: PreviewItem[];
  pending_since: string | null;
};

const imageUrl = (deviceId: number, previewId: number) => `/api/v1/rmm/devices/${deviceId}/desktop-preview/${previewId}/image`;

/** Why there is no current picture, from the agent's last report. */
function statusLine(state: PreviewInfo["state"]): { icon: typeof Lock; text: ReactNode } | null {
  if (!state || state.status === "ok") return null;
  switch (state.status) {
    case "locked":
      return { icon: Lock, text: <>The session is locked{state.user ? <> ({state.user})</> : null}, so no preview is taken.</> };
    case "no_user":
      return { icon: UserX, text: "Nobody is signed in at the console." };
    case "disabled":
      return { icon: MonitorOff, text: "The agent has not received the policy that turns previews on yet." };
    default:
      return { icon: TriangleAlert, text: <>The last preview failed{state.message ? <>: {state.message}</> : "."}</> };
  }
}

/** Stands in for the picture while nobody is signed in: a white Windows logo on blue. */
function NobodySignedIn() {
  return (
    <div className="flex aspect-video w-full items-center justify-center rounded-lg bg-[#0067b8]" role="img" aria-label="Nobody is signed in">
      <svg viewBox="0 0 23 23" className="w-1/6 min-w-10 fill-white" aria-hidden>
        <path d="M0 0h11v11H0zM12 0h11v11H12zM0 12h11v11H0zM12 12h11v11H12z" />
      </svg>
    </div>
  );
}

export function DesktopPreviewCard() {
  const allowed = useCan("desktop_preview.view");
  if (!allowed) return null;
  return <PreviewCard />;
}

function TimeChip({ on, onClick, title, children }: { on: boolean; onClick: () => void; title?: string; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      aria-pressed={on}
      className={cx(
        "shrink-0 rounded border px-1.5 py-0.5 text-[11.5px] tabular-nums",
        on ? "border-brand-400 bg-brand-50 font-medium text-brand-800" : "border-ink-200 text-ink-600 hover:bg-ink-50",
      )}
    >
      {children}
    </button>
  );
}

function PreviewCard() {
  const { device } = useDevice();
  const scope = useScope();
  const previewPolicy = sectionPolicy(useDevicePolicy(device.id).data, "desktop_preview");
  // The capture route needs only desktop_preview.view (checked above), and read-only roles cannot post.
  const canCapture = useCanWrite();
  const { toast } = useFeedback();
  const [asking, setAsking] = useState(false);
  const [selected, setSelected] = useState<number | null>(null); // null: how it is now
  const [enlarged, setEnlarged] = useState(false);
  const { data, error, isLoading, refetch } = useQuery({
    queryKey: ["rmm-device-preview", device.id],
    queryFn: () => api.get<PreviewInfo>(`/rmm/devices/${device.id}/desktop-preview`),
    // Faster while a "Capture now" is on its way.
    refetchInterval: (q) => (q.state.data?.pending_since ? 2_000 : 30_000),
  });
  const items = data?.items ?? [];
  // The last report is newer than the newest picture: say why the picture is not current.
  const stale = !!data?.state && data.state.status !== "ok" && (!items[0] || new Date(data.state.reported_at) > new Date(items[0].captured_at));
  // The newest picture would show someone who has signed out since.
  const nobody = stale && data?.state?.status === "no_user";
  const current = items.find((i) => i.id === selected) ?? (nobody ? undefined : items[0]);
  // A newer picture replaces the one being looked at unless an older one was picked on purpose.
  useEffect(() => {
    if (selected !== null && !items.some((i) => i.id === selected)) setSelected(null);
  }, [items, selected]);

  if (error) return <Card title="Desktop preview"><ErrorNote error={error} /></Card>;
  if (isLoading || !data) return <Card title="Desktop preview"><Loading /></Card>;
  if (!data.enabled) return null;

  const capture = async () => {
    setAsking(true);
    try {
      await api.post(`/rmm/devices/${device.id}/desktop-preview/capture`);
      setSelected(null);
      await refetch();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setAsking(false);
    }
  };
  const unsupported = data.online && data.supported === false;
  const pending = !!data.pending_since;
  const status = statusLine(data.state);
  const idle = device.online ? device.metrics?.idle_seconds : null;
  const every = data.interval_minutes === 1 ? "every minute" : `every ${data.interval_minutes} minutes`;

  return (
    <Card
      title="Desktop preview"
      actions={canCapture && (
        <Button size="sm" icon={Camera} loading={asking || pending} disabled={!data.online || unsupported} onClick={() => void capture()}>
          {pending ? "Capturing" : "Capture now"}
        </Button>
      )}
    >
      {unsupported && (
        <p className="mb-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
          The agent on this device ({data.agent_version || "an older version"}) cannot take previews. Update the agent to use them.
        </p>
      )}
      {current ? (
        <>
          <button
            type="button"
            onClick={() => setEnlarged(true)}
            className="group relative block w-full overflow-hidden rounded-lg border border-ink-200 bg-ink-100"
            aria-label="Enlarge the preview"
          >
            <img
              src={imageUrl(device.id, current.id)}
              alt={`Screen of ${device.display_name || device.hostname} at ${fmtDateTime(current.captured_at)}`}
              className="block h-auto w-full"
              width={current.width}
              height={current.height}
              loading="lazy"
            />
            <span className="absolute top-2 right-2 flex size-7 items-center justify-center rounded-md bg-ink-950/60 text-white opacity-0 transition-opacity group-hover:opacity-100 group-focus-visible:opacity-100">
              <Maximize2 className="size-4" />
            </span>
          </button>
          <p className="mt-2 text-[12.5px] text-ink-600">
            Captured <Ago ts={current.captured_at} />
            {current.user && <> · {current.user}</>}
            {current.requested_by_name && <> · asked for by {current.requested_by_name}</>}
          </p>
        </>
      ) : nobody ? <NobodySignedIn /> : (
        <div className="flex items-center gap-3 rounded-lg border border-dashed border-ink-200 px-3 py-5 text-[13px] text-ink-600">
          <Camera className="size-5 shrink-0 text-ink-400" />
          <span>
            {!data.online
              ? "No preview. The device is offline."
              : status
                ? "No preview yet."
                : `Waiting for the first preview. One is taken ${every}.`}
          </span>
        </div>
      )}
      {items.length > (nobody ? 0 : 1) && (
        <div className="mt-2 flex gap-1.5 overflow-x-auto pb-1" role="group" aria-label="Earlier previews">
          {nobody && <TimeChip on={!current} onClick={() => setSelected(null)}>Now</TimeChip>}
          {items.map((i) => (
            <TimeChip key={i.id} on={i.id === current?.id} onClick={() => setSelected(i.id)} title={fmtDateTime(i.captured_at)}>
              {new Date(i.captured_at).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}
            </TimeChip>
          ))}
        </div>
      )}
      {stale && status && (
        <p className="mt-2 flex items-start gap-2 text-[12.5px] text-ink-600">
          <status.icon className="mt-0.5 size-3.5 shrink-0 text-ink-400" />
          <span>{status.text} <span className="text-ink-400">({timeAgo(data.state!.reported_at)})</span></span>
        </p>
      )}
      {typeof idle === "number" && (
        <p className="mt-2 flex items-start gap-2 text-[12.5px] text-ink-600">
          <Clock className="mt-0.5 size-3.5 shrink-0 text-ink-400" />
          <span>Idle for {fmtIdle(idle)} at the last check-in <span className="text-ink-400">(<Ago ts={device.last_seen_at} />)</span></span>
        </p>
      )}
      <p className="mt-3 border-t border-ink-100 pt-2 text-[11.5px] leading-snug text-ink-500">
        Taken {every} by{" "}
        {previewPolicy
          ? <Link className="font-medium text-brand-700 hover:underline" to={scope.to(policySection(previewPolicy.id, "desktop-preview"))}>{previewPolicy.name}</Link>
          : "the device's policy"}
        {data.notify_user ? "; the user is told by the tray icon" : ""}. Viewing is recorded in the audit log.
        {" "}The server keeps {data.keep === 1 ? "only the newest preview" : `the newest ${plural(data.keep, "preview")}`}, for at most {plural(data.retention_hours ?? 24, "hour")}.
      </p>

      <Modal
        open={enlarged && !!current}
        onClose={() => setEnlarged(false)}
        size="xl"
        title={`Desktop preview of ${device.display_name || device.hostname}`}
        description={current ? `${fmtDateTime(current.captured_at)}${current.user ? ` · ${current.user}` : ""} · ${current.width} × ${current.height}` : undefined}
      >
        {current && (
          <img
            src={imageUrl(device.id, current.id)}
            alt={`Screen of ${device.display_name || device.hostname} at ${fmtDateTime(current.captured_at)}`}
            className="mx-auto block h-auto max-w-full rounded border border-ink-200"
          />
        )}
      </Modal>
    </Card>
  );
}
