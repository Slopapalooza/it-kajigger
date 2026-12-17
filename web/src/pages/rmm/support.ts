// Remote support with a code: a technician makes a code, the person who needs help runs ITKJ Remote Support on a
// computer IT-Kajigger does not manage and enters it, and their request waits until a technician connects
// (docs/remote-access.md "Remote support", docs/api/rmm.md "Remote support").
import { useQuery } from "@tanstack/react-query";
import type { Tone } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { openLaunchLink, viewerPlatform, type RemoteSession, type RemoteSessionStatus, type RemoteViewer } from "./remote";

export type SupportState = "code" | "waiting" | "connected" | "ended" | "expired" | "canceled";

export type SupportRequest = {
  id: string; state: SupportState; code_digits: 6 | 9; code_expires_at: string; created_by: number | null; created_by_name: string; created_at: string;
  client_id: number | null; client_name: string | null; ticket_id: number | null; ticket_number: number | null; ticket_subject: string | null;
  note: string | null; for_name: string | null; person_name: string | null; computer_name: string | null; windows_user: string | null; os: string | null;
  app_version: string | null; entered_at: string | null; entered_ip: string | null; entered_count: number;
  /** ITKJ Remote Support registered with the rendezvous server: Connect works. */
  app_ready: boolean;
  last_seen_at: string | null; wait_until: string | null; connected_at: string | null; ended_at: string | null; ended_by_name: string | null;
  end_reason: string | null;
  /** Someone entered the code again after it was used. */
  reused_at: string | null; reused_ip: string | null; reused_name: string | null;
  /** The name typed in the app is not the one the code was made for. */
  name_differs: boolean;
  code_expired: boolean;
  live_session: {
    id: string; status: RemoteSessionStatus; user_id: number | null; user_name: string | null; connected_at: string | null; ends_at: string | null;
    peer_ip: string | null; no_answer: boolean; reconnecting: boolean;
  } | null;
  /** Only in the answer that made the code: its digits, which cannot be read again. */
  code?: string;
  code_display?: string;
  code_note?: string;
  page_url?: string;
  email_sent?: boolean;
  email_error?: string;
};

/** The "support" part of the remote access settings. */
export type SupportSettings = {
  enabled: boolean; url: string; effective_url: string; page_url: string; code_minutes: number; max_code_days: number; wait_minutes: number;
  session_minutes: number; clipboard: boolean; file_transfer: boolean; audio: boolean; notify_channels: boolean; ready: boolean;
  not_ready_reason: string | null; warnings: string[]; short_code_minutes: number; six_digit_paused_until: string | null;
};

export type SupportCodeInput = {
  client_id?: number; ticket_id?: number; note?: string; for_name?: string; email?: string; send_email?: boolean; code_minutes?: number;
};

/** Code lifetimes offered (minutes): a short six-digit code to read out on the phone, or a nine-digit one to send ahead. */
export const CODE_CHOICES = [60, 240, 1440, 3 * 1440];

export const supportStateLabel: Record<SupportState, string> = {
  code: "Not entered yet", waiting: "Waiting", connected: "Connected", ended: "Ended", expired: "Expired", canceled: "Canceled",
};
export const supportStateTone: Record<SupportState, Tone> = {
  code: "blue", waiting: "yellow", connected: "green", ended: "gray", expired: "gray", canceled: "gray",
};

/** "Pat Smith on PAT-PC". */
export function supportWho(r: Pick<SupportRequest, "person_name" | "computer_name">): string {
  if (r.person_name && r.computer_name) return `${r.person_name} on ${r.computer_name}`;
  return r.person_name || r.computer_name || "Someone";
}

export const isSupportEntered = (r: Pick<SupportRequest, "state">) => r.state === "waiting" || r.state === "connected";

export function useSupportRequests(query: Record<string, string | number | undefined>, enabled = true) {
  return useQuery({
    queryKey: ["rmm-support", query],
    queryFn: () => api.get<List<SupportRequest>>("/rmm/remote/support", query),
    enabled,
    refetchInterval: (q) => (q.state.data?.items?.some(isSupportEntered) ? 4000 : 15_000),
    retry: false,
  });
}

export function useSupportRequest(id: string | null) {
  return useQuery({
    queryKey: ["rmm-support", id],
    queryFn: () => api.get<SupportRequest>(`/rmm/remote/support/${id}`),
    enabled: !!id,
    refetchInterval: (q) => (q.state.data && (q.state.data.state === "code" || isSupportEntered(q.state.data)) ? 3000 : false),
  });
}

export const createSupportCode = (body: SupportCodeInput) => api.post<SupportRequest>("/rmm/remote/support", body);
export const cancelSupport = (id: string, reason?: string) => api.post<SupportRequest>(`/rmm/remote/support/${id}/cancel`, reason ? { reason } : {});

/**
 * Connect to a waiting request: starts the session, then opens ITKJ Remote Viewer through the hidden frame. The launch
 * link carries the session's password; it is never stored.
 */
export async function connectSupport(id: string, frame: HTMLIFrameElement | null, opts: { view_only?: boolean; client_id?: number }) {
  const session = await api.post<RemoteSession>(`/rmm/remote/support/${id}/connect`, opts);
  const res = await api<{ launch_url: string; viewer?: RemoteViewer }>(`/rmm/remote/support/${id}/launch`, { method: "POST", body: {}, query: viewerPlatform() });
  openLaunchLink(frame, res.launch_url);
  return { session, viewer: res.viewer };
}
