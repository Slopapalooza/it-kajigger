// The guest API (/guest/v1, docs/api/rmm.md "Guest links"). Every call is a POST whose body carries the link's secret,
// so the secret never appears in an address, a log, or a Referer.

export type LinkState = "active" | "paused" | "withdrawn" | "expired" | "used";
export type SessionStatus = "arming" | "armed" | "launched" | "connected" | "ended" | "failed" | "expired";

export type Company = { name?: string; phone?: string; email?: string; website?: string; logo_url?: string | null };

export type GuestSession = {
  id: string;
  status: SessionStatus;
  mode: "prompt" | "unattended";
  error: string | null;
  created_at: string;
  launched_at: string | null;
  connected_at: string | null;
  ended_at: string | null;
  ends_at: string | null;
  /** Launched more than 30 seconds ago and the viewer has not reached the computer. */
  no_answer: boolean;
  /** The connection dropped, and the viewer may still reconnect (for 3 minutes). */
  reconnecting: boolean;
  /** Seconds until the session's time limit, as the server counts. */
  seconds_left: number;
};

export type LinkDetails = {
  guest_name: string;
  guest_org: string;
  invited_by: string;
  message: string;
  computer: string;
  computer_online: boolean;
  /** Whether the person at the computer is asked to accept: always, never, or only while someone is signed in. */
  asks: "always" | "never" | "when_signed_in";
  control: boolean;
  clipboard: boolean;
  file_transfer: boolean;
  audio: boolean;
  session_minutes: number;
  /** Sessions the link may still start; null for any number until it expires. */
  sessions_left: number | null;
  warn_minutes: number;
};

export type Viewer = { published: boolean; version?: string; size?: number; sha256?: string; signed?: boolean; download_url?: string };

/** What the page shows. A link that no longer works carries only its state, its expiry, and the company. */
export type LinkView = {
  state: LinkState;
  expires_at: string;
  company: Company;
  source_url: string;
  link?: LinkDetails;
  viewer?: Viewer;
  server_host?: string;
  live_session?: GuestSession | null;
};

export class GuestError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

async function call<T>(path: string, token: string): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/guest/v1${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
      credentials: "omit",
      cache: "no-store",
      referrerPolicy: "no-referrer",
    });
  } catch {
    throw new GuestError(0, "network", "The server could not be reached. Check your internet connection, then try again.");
  }
  const body = await res.json().catch(() => null);
  if (!res.ok) {
    const msg = typeof body?.error === "string" && res.status < 500 ? body.error : "Something went wrong on the server. Try again in a minute.";
    throw new GuestError(res.status, typeof body?.code === "string" ? body.code : "error", msg);
  }
  return body as T;
}

export const getLink = (token: string) => call<LinkView>("/link", token);
export const startSession = (token: string) => call<GuestSession>("/sessions", token);
export const getSession = (token: string, id: string) => call<GuestSession>(`/sessions/${encodeURIComponent(id)}`, token);
export const launchSession = (token: string, id: string) => call<{ launch_url: string }>(`/sessions/${encodeURIComponent(id)}/launch`, token);
export const endSession = (token: string, id: string) => call<GuestSession>(`/sessions/${encodeURIComponent(id)}/end`, token);

/** The link's secret: what follows # in the address (43 characters of base64url). */
export function tokenFromLocation(): string | null {
  const t = window.location.hash.replace(/^#/, "").trim();
  return /^[A-Za-z0-9_-]{43}$/.test(t) ? t : null;
}

/**
 * Hands the one-time viewer link to the browser through a hidden frame, so this page stays open. Only the viewer's own
 * scheme is ever handed over. The link carries the session's password: it stays in memory, never stored or logged.
 */
export function openViewer(frame: HTMLIFrameElement | null, url: unknown) {
  if (typeof url !== "string" || !/^itkj-remote-viewer:/i.test(url)) {
    throw new Error("The server did not return a link ITKJ Remote Viewer can open.");
  }
  const target = frame?.contentWindow;
  if (!target) throw new Error("ITKJ Remote Viewer could not be opened from this page. Reload it and try again.");
  target.location.href = url;
}

export const isLive = (s: GuestSession | null | undefined) =>
  !!s && (s.status === "arming" || s.status === "armed" || s.status === "launched" || s.status === "connected" || s.reconnecting);
