// Overview card: whether this device can be controlled remotely right now, and its most recent ITKJ Remote sessions.
import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, CircleStop } from "lucide-react";
import { Link } from "react-router";
import { Badge, Button, Card, ErrorNote, Loading, Tooltip } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useCan, useScope } from "@/lib/scope";
import { asSentence, clockTime, isSessionLive, modeLabel, sessionDuration, shortDateTime, type RemoteSession } from "../remote";
import { RemoteBlockerNote } from "../RemoteControlDialog";
import { RemoteChatButton } from "../RemoteChat";
import { TransferFilesButton } from "../RemoteTransfer";
import { NoAnswerNote, SessionStatus, useEndSession } from "../RemoteSessionsTable";
import { useDevice } from "./context";
import { sectionPolicy, useDevicePolicy } from "./policy";

const SHOWN = 5;

export function RemoteSessionsCard() {
  const { device } = useDevice();
  const canEnd = useCan("remote.control");
  const scope = useScope();
  const { data, error, isLoading, refetch } = useQuery({
    queryKey: ["rmm-device-remote-sessions", device.id],
    queryFn: () => api.get<List<RemoteSession>>("/rmm/remote/sessions", { device_id: device.id, limit: SHOWN }),
    refetchInterval: (q) => (q.state.data?.items?.some((s) => isSessionLive(s)) ? 3000 : 30_000),
  });
  const end = useEndSession(() => void refetch());
  const rows = data?.items ?? [];
  const total = data?.total ?? 0;
  const all = scope.forClient(device.client_id, `/remote-sessions?device_id=${device.id}`);
  const remotePolicy = sectionPolicy(useDevicePolicy(device.id).data, "remote");
  const policyHref = remotePolicy ? scope.forClient(device.client_id, `/policies/${remotePolicy.id}?section=remote`) : undefined;
  const stamp = (label: string, ts: string | null, ref: string) => (ts ? <Tooltip content={fmtDateTime(ts)}><span className="whitespace-nowrap">{label} {clockTime(ts, ref)}</span></Tooltip> : null);

  return (
    <Card title="Remote sessions" pad={false} actions={total > 0 ? <Link to={all} className="text-[13px] font-medium text-brand-700 hover:underline">View all</Link> : undefined}>
      <div className="border-b border-ink-100 px-4 py-2.5">
        {device.remote_ready ? (
          <p className="flex items-start gap-2 text-[12.5px] leading-snug text-ink-600">
            <CheckCircle2 className="mt-px size-4 shrink-0 text-emerald-500" />
            <span>Ready for remote control{device.remote?.version ? <>. ITKJ Remote {device.remote.version} is installed.</> : "."}</span>
          </p>
        ) : (
          <RemoteBlockerNote device={device} policyHref={policyHref} />
        )}
      </div>
      {error ? <div className="p-4"><ErrorNote error={error} /></div> : isLoading ? <Loading /> : rows.length === 0 ? (
        <p className="px-4 py-5 text-center text-[13px] text-ink-500">No remote sessions on this device yet.</p>
      ) : (
        <ul className="divide-y divide-ink-100">
          {rows.map((s) => {
            const duration = sessionDuration(s);
            return (
              <li key={s.id} className="px-4 py-2.5">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <span className="min-w-0 flex-1 truncate text-sm font-medium text-ink-900">
                    {s.guest ? <><Badge tone="purple">Guest</Badge> {s.guest.org ? `${s.guest.name} (${s.guest.org})` : s.guest.name}</> : s.user_name ?? "Unknown technician"}
                  </span>
                  <SessionStatus session={s} />
                  <RemoteChatButton session={s} />
                  {!s.guest_link_id && <TransferFilesButton session={s} />}
                  {canEnd && isSessionLive(s) && <Button size="sm" icon={CircleStop} onClick={() => void end(s)}>{s.status === "connected" || s.reconnecting ? "End" : "Cancel"}</Button>}
                </div>
                <p className="mt-0.5 text-[12px] text-ink-500">
                  {modeLabel[s.mode] ?? s.mode} · <Tooltip content={fmtDateTime(s.created_at)}><span className="whitespace-nowrap">Started {shortDateTime(s.created_at)}</span></Tooltip>
                  {s.guest && <> · Invited by {s.guest.invited_by}</>}
                  {s.guest && s.ends_at && isSessionLive(s) && <> · <Tooltip content={fmtDateTime(s.ends_at)}><span className="whitespace-nowrap">Ends {clockTime(s.ends_at)}</span></Tooltip></>}
                </p>
                {(s.connected_at || s.ended_at) && (
                  <p className="flex flex-wrap gap-x-3 text-[12px] text-ink-500 tabular-nums">
                    {stamp("Connected", s.connected_at, s.created_at)}
                    {stamp(s.reconnecting ? "Dropped" : "Ended", s.ended_at, s.created_at)}
                    {duration && <span className="whitespace-nowrap">Lasted {duration}</span>}
                  </p>
                )}
                {(s.peer_ip || s.peer_name) && <p className="text-[12px] text-ink-500">From {[s.peer_name, s.peer_ip].filter(Boolean).join(" · ")}</p>}
                {s.reason && <p className="mt-0.5 truncate text-[12px] text-ink-500">Reason: {s.reason}</p>}
                {s.error && (s.status === "failed" || s.status === "expired") && <p className="mt-0.5 text-[12px] text-red-700">{asSentence(s.error)}</p>}
                <NoAnswerNote session={s} />
              </li>
            );
          })}
        </ul>
      )}
      {total > rows.length && (
        <p className="border-t border-ink-100 px-4 py-2 text-[12.5px] text-ink-500">Showing the latest {rows.length} of {total.toLocaleString()}. <Link to={all} className="font-medium text-brand-700 hover:underline">View all</Link></p>
      )}
    </Card>
  );
}
