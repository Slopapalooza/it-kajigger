// Guest links: someone outside the company sees or controls one device through ITKJ Remote until the link expires
// (docs/remote-access.md "Guest access", docs/api/rmm.md "Guest links").
import { useQuery } from "@tanstack/react-query";
import type { Tone } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { parseDate } from "@/lib/format";
import type { RemoteSessionStatus } from "./remote";

export type GuestLinkState = "active" | "paused" | "withdrawn" | "expired" | "used";
export type GuestAccess = "prompt" | "unattended";

export type GuestLink = {
  id: string; device_id: number; device_name: string | null; client_id: number | null; client_name: string | null;
  created_by: number | null; created_by_name: string; created_via: "technician" | "tray"; guest_name: string; guest_org: string | null;
  guest_email: string | null; reason: string; message: string | null; device_label: string; access: GuestAccess; control: boolean;
  clipboard: boolean; file_transfer: boolean; audio: boolean; session_minutes: number; max_sessions: number | null; sessions_used: number;
  expires_at: string; withdrawn_at: string | null; withdrawn_by_name: string | null; withdrawn_reason: string | null; opened_count: number;
  first_opened_at: string | null; last_opened_at: string | null; last_opened_ip: string | null; created_at: string; state: GuestLinkState;
  /** The link's session that is going, or may still reconnect. */
  live_session: {
    id: string; status: RemoteSessionStatus; mode: string; connected_at: string | null; ends_at: string | null; peer_ip: string | null; reconnecting: boolean;
  } | null;
  /** Only in the answer that made the link: its address, which cannot be read again. */
  url?: string;
  email_sent?: boolean;
  email_error?: string;
};

/** The "guest" part of the remote access settings. */
export type GuestSettings = {
  enabled: boolean; url: string; effective_url: string; max_link_days: number; notify_channels: boolean; ready: boolean;
  not_ready_reason: string | null; warnings: string[]; default_session_minutes: number; max_session_minutes: number; warn_minutes: number;
};

export type GuestLinkInput = {
  guest_name: string; guest_org?: string; guest_email?: string; reason: string; message?: string; device_label?: string; access: GuestAccess;
  control: boolean; clipboard: boolean; file_transfer: boolean; audio: boolean; session_minutes: number; expires_in_minutes: number;
  single_use: boolean; send_email: boolean;
};

export const GUEST_LINKS_PATH = "/guest-links";

export const guestStateLabel: Record<GuestLinkState, string> = {
  active: "Active", paused: "Paused", withdrawn: "Withdrawn", expired: "Expired", used: "Used",
};
export const guestStateTone: Record<GuestLinkState, Tone> = {
  active: "green", paused: "yellow", withdrawn: "gray", expired: "gray", used: "gray",
};
export const GUEST_STATES: GuestLinkState[] = ["active", "paused", "withdrawn", "expired", "used"];

/** Why a link reads "paused": something outside the link stops it, and it works again once that changes. */
export const PAUSED_TEXT = "Guest access is off for the server, or the device's policy no longer allows guest links. The link works again when that changes, until it expires.";

/** Session lengths offered (minutes). The default is 3 hours, long enough for a training session. */
export const SESSION_CHOICES = [30, 60, 120, 180, 240, 480, 720];
/** How long a new link lasts (minutes), up to the server's longest. */
export const EXPIRY_CHOICES = [60, 240, 1440, 3 * 1440, 7 * 1440, 14 * 1440, 30 * 1440];

export function minutesLabel(m: number): string {
  if (m % 1440 === 0) return m === 1440 ? "1 day" : `${m / 1440} days`;
  if (m % 60 === 0) return m === 60 ? "1 hour" : `${m / 60} hours`;
  return `${m} minutes`;
}

export const guestWho = (l: Pick<GuestLink, "guest_name" | "guest_org">) => (l.guest_org ? `${l.guest_name} (${l.guest_org})` : l.guest_name);

export const isGuestLive = (l: GuestLink) => !!l.live_session;

/** Seconds until a session's time limit, or null. */
export function secondsLeft(endsAt: string | null | undefined, now = Date.now()): number | null {
  const d = parseDate(endsAt);
  return d ? Math.max(0, Math.round((d.getTime() - now) / 1000)) : null;
}

export function useGuestLinks(query: Record<string, string | number | undefined>, enabled = true) {
  return useQuery({
    queryKey: ["rmm-guest-links", query],
    queryFn: () => api.get<List<GuestLink>>("/rmm/remote/guest-links", query),
    enabled,
    refetchInterval: (q) => (q.state.data?.items?.some(isGuestLive) ? 5000 : 30_000),
  });
}

export const createGuestLink = (deviceId: number, body: GuestLinkInput) => api.post<GuestLink>(`/rmm/devices/${deviceId}/guest-links`, body);
export const withdrawGuestLink = (id: string, reason?: string) => api.post<GuestLink>(`/rmm/remote/guest-links/${id}/withdraw`, { reason });
export const extendGuestLink = (id: string, minutes: number) => api.post<GuestLink>(`/rmm/remote/guest-links/${id}/extend`, { expires_in_minutes: minutes });
