// Remote control (ITKJ Remote): shapes from the "Remote access" section of docs/api/rmm.md and the rules the pages share.
import { useQuery } from "@tanstack/react-query";
import type { Tone } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { fmtDateTime, fmtDuration, parseDate } from "@/lib/format";
import type { GuestSettings } from "./guest";
import type { SupportSettings, SupportState } from "./support";
import type { Device, DeviceDetail, RemoteAccess } from "./types";

export type RemoteMode = "unattended" | "prompt";
export type RemoteSessionStatus = "arming" | "armed" | "launched" | "connected" | "ended" | "failed" | "expired";

export type RemoteSession = {
  /** Null for a remote support session (support.ts): its computer is not a device. */
  id: string; device_id: number | null; device_name: string | null; client_id: number | null; client_name: string | null; user_id: number | null;
  user_name: string | null; mode: RemoteMode; reason: string | null; status: RemoteSessionStatus; error: string | null; created_at: string;
  armed_at: string | null; launched_at: string | null; connected_at: string | null; ended_at: string | null; peer_ip: string | null; peer_name: string | null;
  /** Chat messages the device reported for this session. */
  chat_count: number;
  /** Launched more than 30 seconds ago and no connection has reached the device (the viewer never asked, or the device dropped the request). */
  no_answer?: boolean;
  /** Ended because its connection dropped, and the viewer may still reconnect (for 3 minutes after the drop). */
  reconnecting?: boolean;
  /** A guest session (guest.ts): who, through which link, and when it reaches its time limit. */
  guest_link_id?: string | null;
  guest?: { name: string; org: string | null; invited_by: string } | null;
  ends_at?: string | null;
  /** A remote support session (support.ts): the request, and who entered its code on which computer. */
  support_request_id?: string | null;
  support?: {
    person_name: string | null; computer_name: string | null; os: string | null; entered_ip: string | null; code_by: string | null;
    state: SupportState; ticket_id: number | null;
  } | null;
};

/** Why a launched session gets no answer from the device, most likely first (docs/api/rmm.md, `no_answer`). */
export const NO_ANSWER_TITLE = "The device has not answered";
export const NO_ANSWER_REASONS = [
  "ITKJ Remote Viewer did not open on this computer: it is not installed, or the browser's prompt was dismissed.",
  "The device refused the request. The viewer then shows \"Please try later\". This happens when \"Devices check session tokens\" is on and the rendezvous server does not pass tokens to devices, when the device has not taken the current remote access settings yet, or when the device's clock is wrong by minutes.",
  "The device has lost its connection to the rendezvous server.",
];

/** One chat message of a session, as the device's ITKJ Remote module reported it. */
export type RemoteChatMessage = {
  id: number; sender: "technician" | "user"; sender_name: string | null; body: string; sent_at: string; received_at: string;
};

/** The viewer technicians install on their own computer. */
export type RemoteViewer = { published?: boolean; version?: string | null; size?: number | null; download_url?: string | null; scheme?: string | null };

export type RemotePackage = { version: string; sha256: string; size: number; created_at: string };

export type RemoteSettings = {
  enabled: boolean; rendezvous_address: string | null; relay_address: string | null; server_key: string | null; session_ttl_seconds: number; device_token_check: boolean;
  effective_rendezvous: string | null; effective_relay: string | null; effective_key: string | null; key_source: "setting" | "file" | "none";
  api_url: string | null; token_public_key: string | null; ready: boolean; not_ready_reason: string | null;
  /** Approved devices with ITKJ Remote that have not confirmed the current settings, and how many of them are offline. */
  devices_pending?: number; devices_pending_offline?: number; config_changed_at?: string | null;
  packages: { remote: RemotePackage | null; viewer: RemotePackage | null; support?: RemotePackage | null } | null;
  guest?: GuestSettings;
  support?: SupportSettings;
};

export const REMOTE_SETTINGS_PATH = "/admin/remote-access";

/** Instance settings. Any technician can read them; they explain why remote control is unavailable. */
export function useRemoteSettings(enabled = true) {
  return useQuery({ queryKey: ["rmm-remote-settings"], queryFn: () => api.get<RemoteSettings>("/rmm/remote/settings"), enabled, staleTime: 30_000 });
}

export const sessionStatusLabel: Record<string, string> = {
  arming: "Preparing", armed: "Ready", launched: "Waiting for the connection", connected: "Connected", reconnecting: "Reconnecting", ended: "Ended",
  failed: "Failed", expired: "Expired",
};
export const sessionStatusTone: Record<string, Tone> = {
  arming: "blue", armed: "blue", launched: "blue", connected: "green", reconnecting: "yellow", ended: "gray", failed: "red", expired: "yellow",
};

/** The status a session shows: "reconnecting" for an ended session its viewer may still get back into. */
export const shownStatus = (s: Pick<RemoteSession, "status" | "reconnecting">): string => (s.reconnecting ? "reconnecting" : s.status);

/** What a reconnecting session's status explains. */
export const RECONNECTING_TEXT =
  "The connection dropped, often because the device's user signed out or switched users. ITKJ Remote Viewer keeps trying to reconnect for 3 minutes.";
export const SESSION_STATUSES = ["arming", "armed", "launched", "connected", "ended", "failed", "expired"] as const;
/** Value of the status filter that matches every session that has not finished. */
export const OPEN_STATUSES = "arming,armed,launched,connected";

export const modeLabel: Record<string, string> = { unattended: "Unattended", prompt: "Asked the user" };

/** A session that has not finished: the device is being prepared, is waiting for the viewer, or is connected. */
export const isSessionOpen = (status?: string | null) => status === "arming" || status === "armed" || status === "launched" || status === "connected";

/** An open session, or one whose viewer may still reconnect: worth watching, and worth an End button. */
export const isSessionLive = (s?: Pick<RemoteSession, "status" | "reconnecting"> | null) => !!s && (isSessionOpen(s.status) || !!s.reconnecting);

/** How long the viewer was (or has been) connected, or null when it never connected. */
export function sessionDuration(s: Pick<RemoteSession, "connected_at" | "ended_at" | "status">): string | null {
  const from = parseDate(s.connected_at);
  if (!from) return null;
  const to = parseDate(s.ended_at) ?? (s.status === "connected" ? new Date() : null);
  if (!to) return null;
  const seconds = Math.max(0, (to.getTime() - from.getTime()) / 1000);
  return seconds < 1 ? "<1s" : fmtDuration(seconds);
}

/** Date and time without the year while it is the current year: "Nov 27, 7:29 PM". */
export function shortDateTime(ts: string | null | undefined): string {
  const d = parseDate(ts);
  if (!d) return "";
  if (d.getFullYear() !== new Date().getFullYear()) return fmtDateTime(ts);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

/** Time of day when `ts` is on the same day as `ref`, the full date and time otherwise. */
export function clockTime(ts: string | null | undefined, ref?: string | null): string {
  const d = parseDate(ts);
  if (!d) return "";
  const r = parseDate(ref) ?? new Date();
  return d.toDateString() === r.toDateString() ? d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" }) : fmtDateTime(ts);
}

/** What the remote control button and dialog need to know about a device. Device grid rows and the device page both fit. */
export type RemoteTarget = Pick<Device, "id" | "hostname" | "display_name" | "online" | "metrics" | "remote" | "remote_ready"> &
  Partial<Pick<Device, "approval">> & Partial<Pick<DeviceDetail, "effective_policy">>;

export type RemoteBlocker = {
  reason: string;
  /** Where the fix is: the instance settings (administrators) or the device's policy. */
  fix?: "settings" | "policy";
};

/** Why a session cannot be started on this device right now, in plain words. Null when it can. */
export function remoteBlocker(d: RemoteTarget, settings: RemoteSettings | undefined): RemoteBlocker | null {
  if (d.remote_ready) return null;
  if (settings && !settings.ready) {
    if (!settings.enabled) return { reason: "Remote access is turned off for this server.", fix: "settings" };
    const detail = settings.not_ready_reason?.trim().replace(/[.\s]+$/, "");
    return { reason: `Remote access is not set up for this server yet${detail ? `: ${detail}` : ""}.`, fix: "settings" };
  }
  if (d.approval === "pending") return { reason: "This device is waiting for approval. Its agent stays dormant until a technician approves it." };
  const r = d.remote;
  if (!r) {
    return {
      reason: "The device's agent has not reported on ITKJ Remote yet. Check that its policy enables remote control and that the agent is up to date.",
      fix: "policy",
    };
  }
  if (!r.policy_enabled) return { reason: `${d.effective_policy?.name ? `The policy ${d.effective_policy.name}` : "This device's policy"} does not enable remote control for this device.`, fix: "policy" };
  if (!d.online) return { reason: "The device is offline. Remote control is available when it reconnects." };
  if (r.error) return { reason: `ITKJ Remote reported a problem on this device: ${asSentence(r.error)}` };
  if (!r.installed) return { reason: "ITKJ Remote is not installed on this device yet. The agent installs it shortly after the policy enables remote control." };
  if (r.service && r.service !== "running") return { reason: r.service === "missing" ? "The ITKJ Remote service is missing on this device. The agent reinstalls it on its next check." : "The ITKJ Remote service is not running on this device." };
  if (r.configured === false) return { reason: "ITKJ Remote is installed on this device but not configured yet. The agent finishes that shortly." };
  return { reason: "Remote control is not available for this device right now." };
}

export type ModeChoice = {
  access: RemoteAccess | null;
  /** Modes the technician may pick from. More than one means the dialog asks. */
  allowed: RemoteMode[];
  /** What the server picks when no mode is sent. */
  preferred: RemoteMode;
  signedIn: string[];
};

/**
 * Which session modes a device's policy leaves open, as the server decides it. Asking only works while someone is signed in.
 * A policy that asks (always, or because someone is signed in) never allows unattended, so the technician only gets a
 * choice on an `unattended` policy while a user is signed in: connect straight away, or ask first as a courtesy.
 */
export function modeChoice(d: RemoteTarget): ModeChoice {
  const access = d.remote?.access ?? null;
  const signedIn = (d.metrics?.logged_in_users ?? []).map((u) => String(u ?? "").trim()).filter(Boolean);
  if (access === "prompt") return { access, allowed: ["prompt"], preferred: "prompt", signedIn };
  if (access === "unattended") return { access, allowed: signedIn.length ? ["prompt", "unattended"] : ["unattended"], preferred: "unattended", signedIn };
  if (access === "prompt_if_signed_in") return signedIn.length ? { access, allowed: ["prompt"], preferred: "prompt", signedIn } : { access, allowed: ["unattended"], preferred: "unattended", signedIn };
  return { access: null, allowed: [], preferred: "prompt", signedIn };
}

/** A server message as a sentence: "the device is offline" becomes "The device is offline." */
export function asSentence(message: string | null | undefined): string {
  const s = (message ?? "").trim();
  if (!s) return "";
  return s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? "" : ".");
}

/** The platform of the computer this page is open on, for offering the matching viewer download. */
export function viewerPlatform(): { os?: string } {
  const ua = typeof navigator === "undefined" ? "" : navigator.userAgent;
  if (/Windows/i.test(ua)) return { os: "windows" };
  if (/Macintosh|Mac OS X/i.test(ua)) return { os: "macos" };
  if (/Linux|X11/i.test(ua) && !/Android/i.test(ua)) return { os: "linux" };
  return {};
}

/**
 * Hands a one-time viewer link to the browser through a hidden frame, so the page itself never navigates away (which
 * would trip the unsaved-changes guard) and the link never appears in the document. The link carries the session's
 * password and token: it is kept in memory only while it may still be needed, never stored or logged.
 *
 * The server's Content-Security-Policy has to allow the viewer's scheme in frame-src (securityHeaders in
 * server/cmd/kajigger/main.go). Without that the browser drops the navigation silently and nothing opens.
 */
export function openLaunchLink(frame: HTMLIFrameElement | null, url: unknown) {
  // Only the viewer's own link scheme is ever handed to the browser.
  if (typeof url !== "string" || !/^itkj-remote-viewer:/i.test(url)) {
    throw new Error("The server did not return a link ITKJ Remote Viewer can open.");
  }
  const target = frame?.contentWindow;
  if (!target) throw new Error("ITKJ Remote Viewer could not be opened because this window was closed.");
  target.location.href = url;
}

/** Only same-site paths and web addresses are offered as a download. */
export const safeDownload = (url: string | null | undefined) => (url && /^(\/(?!\/)|https?:\/\/)/i.test(url) ? url : null);

/** The first ITKJ Remote Viewer release that opens the file transfer links "Transfer files" hands out. */
export const TRANSFER_VIEWER_VERSION = "1.5.3-itkj.10";

/** What "Transfer files" gets back: the file transfer link, the mode the device was armed in, and the viewer download. */
export type RemoteTransfer = { launch_url: string; mode: RemoteMode; viewer?: RemoteViewer };

export const startRemoteSession = (deviceId: number, body: { mode?: RemoteMode; reason?: string }) => api.post<RemoteSession>(`/rmm/devices/${deviceId}/remote`, body);
export const endRemoteSession = (id: string) => api.post(`/rmm/remote/sessions/${id}/end`);
/** Arms the device again for a connected session and returns a file transfer link for it (waits for the device, up to 30 s). */
export const openRemoteTransfer = (id: string) =>
  api<RemoteTransfer>(`/rmm/remote/sessions/${id}/transfer`, { method: "POST", body: {}, query: viewerPlatform() });
export const getRemoteChat = (id: string) => api.get<List<RemoteChatMessage>>(`/rmm/remote/sessions/${id}/chat`);
