// Remote session history as a table, and the pieces the device page's compact list shares with it.
import { CircleStop, Headset, ScreenShare } from "lucide-react";
import type { ReactNode } from "react";
import { DataTable, type Column, type ListState } from "@/components/table";
import { Badge, Button, EmptyState, Tooltip, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useCan, useInvalidate } from "@/lib/scope";
import { clientColumn, ClientLink, dash, DeviceWithClient } from "./parts";
import { RemoteChatButton } from "./RemoteChat";
import { TransferFilesButton } from "./RemoteTransfer";
import {
  asSentence, clockTime, endRemoteSession, isSessionLive, modeLabel, NO_ANSWER_REASONS, NO_ANSWER_TITLE, RECONNECTING_TEXT, sessionDuration, sessionStatusLabel,
  sessionStatusTone, shortDateTime, shownStatus, type RemoteSession,
} from "./remote";

export function SessionStatus({ session }: { session: Pick<RemoteSession, "status" | "error" | "reconnecting"> }) {
  const status = shownStatus(session);
  const badge = <Badge tone={sessionStatusTone[status] ?? "gray"} dot>{sessionStatusLabel[status] ?? status}</Badge>;
  const why = session.reconnecting ? RECONNECTING_TEXT : asSentence(session.error);
  return why ? <Tooltip content={<span className="block max-w-80 py-0.5 leading-snug">{why}</span>}><span>{badge}</span></Tooltip> : badge;
}

/** A launched session the device has not answered for 30 seconds: one line, with the likely reasons in its tooltip. */
export function NoAnswerNote({ session }: { session: Pick<RemoteSession, "status" | "no_answer"> }) {
  if (session.status !== "launched" || !session.no_answer) return null;
  return (
    <Tooltip content={<span className="block max-w-80 py-0.5 leading-snug">No connection has reached the device in 30 seconds. Likely reasons: {NO_ANSWER_REASONS.join(" ")}</span>}>
      <div className="mt-0.5 truncate text-[12px] text-amber-700">{NO_ANSWER_TITLE}</div>
    </Tooltip>
  );
}

/** Returns a function that ends an open session after confirming. Ending disarms the device and closes the record. */
export function useEndSession(onEnded?: () => void) {
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  return async (s: Pick<RemoteSession, "id" | "status" | "device_name" | "support_request_id" | "support">) => {
    const connected = s.status === "connected";
    if (s.support_request_id) {
      const who = s.support?.person_name && s.support.computer_name ? `${s.support.person_name} on ${s.support.computer_name}`
        : s.support?.person_name || s.device_name || "this computer";
      if (!(await confirm({
        title: `End remote support for ${who}?`,
        message: "ITKJ Remote Viewer is disconnected within a few seconds, and the person's support code stops working. To help them again, make a new code.",
        confirmLabel: "End", danger: true,
      }))) return;
      try {
        await endRemoteSession(s.id);
        toast("Remote support ended. The connection closes within a few seconds.");
        invalidate("list", "rmm-support", "rmm-remote-session");
        onEnded?.();
      } catch (e) {
        toast(errorMessage(e), "error");
      }
      return;
    }
    if (!(await confirm({
      title: connected ? `End the remote session on ${s.device_name ?? "this device"}?` : `Cancel the remote control request for ${s.device_name ?? "this device"}?`,
      message: connected
        ? "ITKJ Remote Viewer is disconnected from the device within a few seconds, and the device stops accepting connections for this session."
        : "The device stops waiting for ITKJ Remote Viewer. A new request can be started at any time.",
      confirmLabel: connected ? "End session" : "Cancel request", danger: connected,
    }))) return;
    try {
      await endRemoteSession(s.id);
      toast(connected ? "Remote session ended. The connection closes within a few seconds." : "Remote control request canceled");
      invalidate("list", "rmm-device-remote", "rmm-remote-session");
      onEnded?.();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
}

/** The computer of a remote support session: not a device, so no link; who entered the code, and where. */
function SupportComputer({ session: s }: { session: RemoteSession }) {
  const who = s.support?.person_name;
  const detail = [who && s.support?.computer_name ? s.support.computer_name : null, s.support?.os, s.support?.entered_ip && `from ${s.support.entered_ip}`]
    .filter(Boolean).join(", ");
  return (
    <Tooltip content={`Remote support with a code${s.support?.code_by ? ` made by ${s.support.code_by}` : ""}. ${detail}`}>
      <div className="max-w-56">
        <div className="flex items-center gap-1.5 text-ink-900">
          <Headset className="size-3.5 shrink-0 text-ink-500" aria-hidden />
          <span className="truncate">{who || s.device_name || "Support computer"}</span>
        </div>
        {detail && <div className="truncate text-[12px] text-ink-500">{detail}</div>}
      </div>
    </Tooltip>
  );
}

export function RemoteSessionsTable({ list, showDevice, showClient, toolbar, filtered }: {
  list: ListState<RemoteSession>; showDevice?: boolean; showClient?: boolean; toolbar?: ReactNode; filtered?: boolean;
}) {
  const canWrite = useCan("remote.control");
  const end = useEndSession(list.refetch);
  const time = (ts: string | null, ref: string) => (ts ? <Tooltip content={fmtDateTime(ts)}><span className="whitespace-nowrap text-ink-700 tabular-nums">{clockTime(ts, ref)}</span></Tooltip> : dash);
  const columns: Column<RemoteSession>[] = [
    ...(showDevice ? [{
      key: "device_name", header: "Device",
      cell: (s: RemoteSession) => (s.support || s.device_id == null
        ? <SupportComputer session={s} />
        : <DeviceWithClient id={s.device_id} clientId={s.client_id} name={s.device_name} clientName={showClient ? s.client_name : undefined} />),
    } satisfies Column<RemoteSession>] : []),
    ...(showDevice && showClient ? [{ key: "client_name", header: "Client", className: clientColumn, cell: (s: RemoteSession) => <ClientLink id={s.client_id} name={s.client_name} /> } satisfies Column<RemoteSession>] : []),
    {
      key: "user_name", header: "Technician", className: "hidden xl:table-cell",
      cell: (s) => (s.guest
        ? (
          <Tooltip content={`Guest ${s.guest.org ? `${s.guest.name} (${s.guest.org})` : s.guest.name}, invited by ${s.guest.invited_by}`}>
            <span className="inline-flex max-w-48 items-center gap-1.5 text-ink-900"><Badge tone="purple">Guest</Badge><span className="truncate">{s.guest.name}</span></span>
          </Tooltip>
        )
        : s.user_name ? <span className="whitespace-nowrap text-ink-900">{s.user_name}</span> : dash),
    },
    {
      key: "mode", header: "Mode",
      help: "Unattended connects without asking anyone. Asked the user means the signed-in user had to accept the session on the device first. The device's policy decides which are allowed.",
      cell: (s) => (
        <div className="max-w-40 xl:max-w-56">
          <div className="truncate text-ink-800">{modeLabel[s.mode] ?? s.mode}</div>
          {s.reason && <Tooltip content={s.reason}><div className="truncate text-[12px] text-ink-500">{s.reason}</div></Tooltip>}
        </div>
      ),
    },
    {
      key: "status", header: "Status",
      cell: (s) => (
        <div className="max-w-32 xl:max-w-40">
          <SessionStatus session={s} />
          {s.error && (s.status === "failed" || s.status === "expired") && <div className="mt-0.5 truncate text-[12px] text-ink-500" title={asSentence(s.error)}>{asSentence(s.error)}</div>}
          <NoAnswerNote session={s} />
        </div>
      ),
    },
    { key: "created_at", header: "Started", cell: (s) => <Tooltip content={fmtDateTime(s.created_at)}><span className="whitespace-nowrap text-ink-700 tabular-nums">{shortDateTime(s.created_at)}</span></Tooltip> },
    // Started and Duration tell the story, so the connect and end times give way first on narrower screens.
    { key: "connected_at", header: "Connected", className: "hidden min-[1600px]:table-cell", cell: (s) => time(s.connected_at, s.created_at) },
    { key: "ended_at", header: "Ended", className: "hidden min-[1536px]:table-cell", cell: (s) => time(s.ended_at, s.created_at) },
    { key: "duration", header: "Duration", className: "hidden xl:table-cell", cell: (s) => { const d = sessionDuration(s); return d ? <span className="tabular-nums">{d}</span> : dash; } },
    {
      // From 1600px only: below that it pushed End and Cancel off the right of the list.
      key: "peer_ip", header: "Peer address", className: "hidden min-[1600px]:table-cell",
      help: "Where ITKJ Remote Viewer connected from, as the device saw it.",
      cell: (s) => (s.peer_ip || s.peer_name ? (
        <div className="whitespace-nowrap">
          <div className="font-mono text-[12.5px] text-ink-800">{s.peer_ip ?? dash}</div>
          {s.peer_name && <div className="text-[12px] text-ink-500">{s.peer_name}</div>}
        </div>
      ) : dash),
    },
    // The chat button shares the last column with Transfer files and End, so every action fits at 1024px.
    {
      key: "actions", header: "", className: "w-px pl-0 text-right",
      cell: (s: RemoteSession) => (
        <div className="flex items-center justify-end gap-1.5">
          {!!s.chat_count && <RemoteChatButton session={s} />}
          {canWrite && isSessionLive(s) && (
            <>
              {!s.guest_link_id && !s.support_request_id && <TransferFilesButton session={s} />}
              <Button size="sm" icon={CircleStop} onClick={() => void end(s)}>{s.status === "connected" || s.reconnecting ? "End" : "Cancel"}</Button>
            </>
          )}
        </div>
      ),
    },
  ];
  return (
    <DataTable
      columns={columns}
      list={list}
      toolbar={toolbar}
      searchPlaceholder="Search sessions…"
      empty={
        <EmptyState icon={ScreenShare} title={list.q || filtered ? "No remote sessions match" : "No remote sessions yet"}>
          {list.q || filtered ? null : "Start one with Remote control on a device's page."}
        </EmptyState>
      }
    />
  );
}
