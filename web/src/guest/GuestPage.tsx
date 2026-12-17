// The page a guest opens from a remote access link (docs/remote-access.md "Guest access"): who invited them to which
// computer and what they may do there, the viewer to install, and the session with its time left.
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  endSession, getLink, getSession, GuestError, isLive, launchSession, openViewer, startSession, tokenFromLocation,
  type GuestSession, type LinkDetails, type LinkView,
} from "./api";

const PAGE_TITLE = "Remote access";

export default function GuestPage() {
  const [token] = useState(tokenFromLocation);
  const [view, setView] = useState<LinkView | null>(null);
  const [loadError, setLoadError] = useState<GuestError | null>(null);

  const refresh = useCallback(async () => {
    if (!token) return;
    try {
      setView(await getLink(token));
      setLoadError(null);
    } catch (e) {
      setLoadError(e instanceof GuestError ? e : new GuestError(0, "error", String(e)));
    }
  }, [token]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // A corrected link pasted into this tab changes only what follows #, which does not load the page again.
  useEffect(() => {
    const reload = () => window.location.reload();
    window.addEventListener("hashchange", reload);
    return () => window.removeEventListener("hashchange", reload);
  }, []);

  // The company's logo, when there is one, stands for the page in the browser's tab.
  useEffect(() => {
    if (!view?.company.logo_url) return;
    const icon = document.createElement("link");
    icon.rel = "icon";
    icon.href = view.company.logo_url;
    document.head.appendChild(icon);
    return () => icon.remove();
  }, [view?.company.logo_url]);

  if (!token) {
    return (
      <Shell>
        <Notice title="This page needs the whole link">
          Open the full link from your invitation. It ends with a long code after a # sign; if your email program split it
          across two lines, copy all of it into the address bar.
        </Notice>
      </Shell>
    );
  }
  if (loadError && !view) {
    return (
      <Shell>
        <Notice title={loadError.code === "invalid_link" ? "This link is not valid" : "The page could not be loaded"}>
          {loadError.code === "invalid_link"
            ? "Check that you copied all of it. If it still does not work, ask whoever sent it for a new one."
            : loadError.message}
        </Notice>
        {loadError.code !== "invalid_link" && (
          <button type="button" onClick={() => void refresh()} className={secondaryButton + " mt-4"}>
            Try again
          </button>
        )}
      </Shell>
    );
  }
  if (!view) {
    return (
      <Shell>
        <p className="py-10 text-center text-ink-500">Loading…</p>
      </Shell>
    );
  }
  if (!view.link) {
    return (
      <Shell company={view}>
        <Notice title={closedTitle[view.state] ?? "This link does not work right now"}>
          {closedText(view)} <ContactLine view={view} />
        </Notice>
      </Shell>
    );
  }
  return (
    <Shell company={view}>
      <Invitation view={view} link={view.link} token={token} onChange={refresh} />
    </Shell>
  );
}

const closedTitle: Record<string, string> = {
  withdrawn: "This link was withdrawn",
  expired: "This link has expired",
  used: "This link has been used",
  paused: "Remote access through this link is paused",
};

function closedText(view: LinkView): string {
  switch (view.state) {
    case "withdrawn":
      return "The company that sent it no longer allows connections through it.";
    case "expired":
      return `It worked until ${dateTime(view.expires_at)}.`;
    case "used":
      return "It allowed one session, which has taken place.";
    default:
      return "Connections through it are not allowed at the moment.";
  }
}

function ContactLine({ view }: { view: LinkView }) {
  const c = view.company;
  if (!c.name) return null;
  return (
    <>
      If you still need access, contact {c.name}
      {c.phone ? ` at ${c.phone}` : ""}
      {c.email ? `${c.phone ? " or " : " at "}${c.email}` : ""}.
    </>
  );
}

function Invitation({ view, link, token, onChange }: { view: LinkView; link: LinkDetails; token: string; onChange: () => Promise<void> }) {
  const company = view.company.name || "the company";
  const [session, setSession] = useState<GuestSession | null>(view.live_session ?? null);
  const [endsAt, setEndsAt] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const frame = useRef<HTMLIFrameElement>(null);
  const launchLink = useRef<string | null>(null);
  const startedHere = useRef<string | null>(null);
  const launching = useRef(false);

  const take = useCallback((s: GuestSession) => {
    setSession(s);
    setEndsAt(s.ends_at ? Date.now() + Math.max(0, s.seconds_left) * 1000 : null);
  }, []);
  useEffect(() => {
    if (view.live_session) take(view.live_session);
  }, [view.live_session, take]);

  const launch = useCallback(
    async (id: string) => {
      if (launching.current) return;
      launching.current = true;
      try {
        const res = await launchSession(token, id);
        launchLink.current = res.launch_url;
        openViewer(frame.current, res.launch_url);
        take(await getSession(token, id));
      } catch (e) {
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        launching.current = false;
      }
    },
    [token, take],
  );

  // Follow the session: every 2 seconds while it is getting going, every 5 once connected.
  const live = isLive(session);
  const status = session?.status;
  useEffect(() => {
    if (!session || !live) return;
    const id = session.id;
    const every = status === "connected" || session.reconnecting ? 5000 : 2000;
    const timer = window.setTimeout(async () => {
      try {
        const s = await getSession(token, id);
        take(s);
        if (s.status === "armed" && startedHere.current === id && !launchLink.current) void launch(id);
        if (!isLive(s)) void onChange();
      } catch (e) {
        if (e instanceof GuestError && (e.status === 404 || e.status === 410)) void onChange();
      }
    }, every);
    return () => window.clearTimeout(timer);
  }, [session, live, status, token, take, launch, onChange]);

  // While no session is going, check now and then whether the computer is online and the link still works.
  useEffect(() => {
    if (live) return;
    const timer = window.setInterval(() => void onChange(), 20_000);
    return () => window.clearInterval(timer);
  }, [live, onChange]);

  const start = async () => {
    setBusy(true);
    setError(null);
    launchLink.current = null;
    try {
      const s = await startSession(token);
      startedHere.current = s.id;
      take(s);
      if (s.status === "armed") void launch(s.id);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      if (e instanceof GuestError && (e.status === 410 || e.code === "paused")) void onChange();
    } finally {
      setBusy(false);
    }
  };

  const end = async () => {
    if (!session) return;
    setBusy(true);
    try {
      take(await endSession(token, session.id));
      launchLink.current = null;
      void onChange();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const canStart = view.state === "active" && !live;
  const who = link.guest_org ? `${link.guest_name} (${link.guest_org})` : link.guest_name;

  return (
    <>
      <h1 className="text-xl font-semibold text-ink-900">Remote access to {link.computer}</h1>
      <p className="mt-2 text-ink-700">
        {link.invited_by} at {company} invited you, {who}, to connect to this computer with ITKJ Remote.
      </p>
      {link.message && (
        <div className="mt-4 rounded-lg border border-ink-200 bg-ink-50 px-4 py-3">
          <div className="text-xs font-medium text-ink-500">Message from {link.invited_by}</div>
          <p className="mt-1 whitespace-pre-wrap text-ink-800">{link.message}</p>
        </div>
      )}

      <ul className="mt-4 space-y-1.5 text-ink-700">
        <Fact>{link.control ? "You can use the computer's keyboard and mouse." : "You can see the screen, but not use the keyboard or mouse."}</Fact>
        {link.clipboard && <Fact>Copy and paste works between your computer and this one.</Fact>}
        {link.file_transfer && <Fact>You can send and receive files.</Fact>}
        {link.audio && <Fact>You hear the computer's sound.</Fact>}
        <Fact>{asksText[link.asks]}</Fact>
        <Fact>
          Each session lasts up to {minutesText(link.session_minutes)}. You are warned {link.warn_minutes} minutes before it ends.
        </Fact>
        <Fact>
          This link works until {dateTime(view.expires_at)}
          {link.sessions_left === 1 ? ", for one session" : link.sessions_left ? `, for ${link.sessions_left} more sessions` : ""}.
        </Fact>
      </ul>

      <Step n={1} title="Get ITKJ Remote Viewer">
        <ViewerStep view={view} />
      </Step>

      <Step n={2} title="Connect">
        {session && (live || session.error || status === "ended") ? (
          <SessionPanel
            session={session}
            link={link}
            endsAt={endsAt}
            busy={busy}
            onEnd={end}
            onLaunch={() => void launch(session.id)}
            onReopen={() => {
              try {
                openViewer(frame.current, launchLink.current);
              } catch (e) {
                setError(e instanceof Error ? e.message : String(e));
              }
            }}
            canReopen={!!launchLink.current}
          />
        ) : null}
        {canStart && (
          <div className={session ? "mt-4" : ""}>
            {!link.computer_online && (
              <p className="mb-3 text-sm text-amber-800">The computer is offline right now. You can connect once it is on and connected to the internet.</p>
            )}
            <button type="button" onClick={start} disabled={busy || !link.computer_online} className={primaryButton}>
              {session ? "Start a new session" : "Start session"}
            </button>
            <p className="mt-2 text-sm text-ink-500">ITKJ Remote Viewer opens and connects. Your browser may ask whether to open it: allow it.</p>
          </div>
        )}
        {!canStart && !live && view.state !== "active" && <p className="text-ink-600">{closedText(view)}</p>}
        {error && (
          <p role="alert" className="mt-3 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-800">
            {error}
          </p>
        )}
      </Step>

      <p className="mt-8 border-t border-ink-100 pt-4 text-xs text-ink-500">
        If you were not expecting this invitation, close this page and tell {company}
        {view.company.phone ? ` at ${view.company.phone}` : ""}. Closing this page does not end a session: end it here, or close ITKJ Remote Viewer.
      </p>
      <iframe ref={frame} title="ITKJ Remote Viewer launcher" aria-hidden tabIndex={-1} className="hidden" />
    </>
  );
}

const asksText: Record<LinkDetails["asks"], string> = {
  always: "The person at the computer is asked to accept each session.",
  never: "You connect without anyone at the computer having to accept.",
  when_signed_in: "Someone signed in at the computer is asked to accept. When nobody is signed in, you connect directly.",
};

function ViewerStep({ view }: { view: LinkView }) {
  const v = view.viewer;
  const windows = /Windows/i.test(navigator.userAgent);
  if (!v?.published || !v.download_url) {
    return <p className="text-ink-600">ITKJ Remote Viewer cannot be downloaded from this server yet. <ContactLine view={view} /></p>;
  }
  return (
    <div>
      {!windows && (
        <p className="mb-3 text-sm text-amber-800">ITKJ Remote Viewer runs on Windows. Open this link on a Windows computer to connect.</p>
      )}
      <a href={v.download_url} download className={windows ? primaryButton : secondaryButton}>
        Download ITKJ Remote Viewer{v.version ? ` ${v.version}` : ""}
      </a>
      <p className="mt-2 text-sm text-ink-500">
        Run the download, then come back to this page. Already installed? Go on to step 2.
        {v.size ? ` (${(v.size / 1048576).toFixed(1)} MB)` : ""}
      </p>
      {v.sha256 && (
        <details className="mt-2 text-xs text-ink-500">
          <summary className="cursor-pointer">Check the file</summary>
          <p className="mt-1">SHA-256:</p>
          <code className="block break-all font-mono text-ink-700">{v.sha256}</code>
        </details>
      )}
    </div>
  );
}

function SessionPanel(props: {
  session: GuestSession;
  link: LinkDetails;
  endsAt: number | null;
  busy: boolean;
  canReopen: boolean;
  onEnd: () => void;
  onLaunch: () => void;
  onReopen: () => void;
}) {
  const { session: s, link, endsAt, busy, canReopen, onEnd, onLaunch, onReopen } = props;
  const now = useNow(isLive(s) && !!endsAt);
  const left = endsAt ? Math.max(0, Math.round((endsAt - now) / 1000)) : null;
  const warnAt = link.warn_minutes * 60;
  const warning = left !== null && left <= warnAt && (s.status === "connected" || s.reconnecting);
  useEndWarning(warning, left);

  if (!isLive(s)) {
    return (
      <div className="rounded-lg border border-ink-200 bg-ink-50 px-4 py-3">
        <div className="font-medium text-ink-800">The session ended</div>
        {s.error && <p className="mt-1 text-sm text-ink-600">{s.error}</p>}
      </div>
    );
  }

  let title = "";
  let detail: ReactNode = null;
  if (s.reconnecting) {
    title = "Reconnecting";
    detail = "The connection dropped, often because the person at the computer signed out or switched users. ITKJ Remote Viewer keeps trying to reconnect for 3 minutes.";
  } else if (s.status === "arming") {
    title = "Getting the computer ready…";
  } else if (s.status === "armed") {
    title = "The computer is ready";
    detail = canReopen ? null : (
      <button type="button" onClick={onLaunch} className={primaryButton + " mt-2"}>
        Open ITKJ Remote Viewer
      </button>
    );
  } else if (s.status === "launched") {
    title = s.mode === "prompt" ? "Waiting for the person at the computer to accept" : "Waiting for ITKJ Remote Viewer to connect";
    detail = s.no_answer ? (
      <div className="text-sm text-ink-600">
        <p>ITKJ Remote Viewer has not reached the computer yet.</p>
        <ul className="mt-1 list-disc pl-5">
          <li>If it did not open, install it (step 1), then open it again{canReopen ? "" : " by ending this session and starting a new one"}.</li>
          {s.mode === "prompt" && <li>The person at the computer may not have accepted yet.</li>}
        </ul>
        {canReopen && (
          <button type="button" onClick={onReopen} className={secondaryButton + " mt-2"}>
            Open ITKJ Remote Viewer again
          </button>
        )}
      </div>
    ) : null;
  } else {
    title = "Connected";
  }

  return (
    <div>
      {warning && left !== null && (
        <div role="alert" className="mb-3 rounded-lg border border-amber-300 bg-amber-50 px-4 py-3 text-amber-900">
          <div className="font-medium">This session ends in {Math.max(1, Math.ceil(left / 60))} {Math.ceil(left / 60) === 1 ? "minute" : "minutes"}</div>
          <p className="mt-1 text-sm">
            Save your work. At {clock(endsAt)} ITKJ Remote Viewer is disconnected
            {link.sessions_left === 0 ? "." : "; you can then start a new session from this page while the link works."}
          </p>
        </div>
      )}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-ink-200 px-4 py-3">
        <div>
          <div className="flex items-center gap-2 font-medium text-ink-900">
            <span className={`inline-block size-2.5 rounded-full ${s.status === "connected" && !s.reconnecting ? "bg-emerald-500" : "bg-amber-400"}`} aria-hidden />
            {title}
          </div>
          {left !== null && (
            <div className="mt-0.5 text-sm text-ink-500">
              Time left: <span className="font-mono tabular-nums text-ink-700">{countdown(left)}</span> (ends at {clock(endsAt)})
            </div>
          )}
        </div>
        <button type="button" onClick={onEnd} disabled={busy} className={secondaryButton}>
          End session
        </button>
      </div>
      {detail && <div className="mt-3">{typeof detail === "string" ? <p className="text-sm text-ink-600">{detail}</p> : detail}</div>}
      {s.status === "connected" && <NotifyOffer />}
    </div>
  );
}

/** Offers a desktop notification for the warning, which reaches the guest while the viewer covers this page. */
function NotifyOffer() {
  const supported = typeof Notification !== "undefined";
  const [permission, setPermission] = useState(supported ? Notification.permission : "denied");
  if (!supported || permission !== "default") return null;
  return (
    <button
      type="button"
      onClick={() => void Notification.requestPermission().then(setPermission)}
      className="mt-3 text-sm font-medium text-brand-700 hover:underline"
    >
      Notify me before the session ends
    </button>
  );
}

/** When the warning starts: the tab's title shows the time left, and a notification goes out if the guest allowed them. */
function useEndWarning(active: boolean, left: number | null) {
  const notified = useRef(false);
  const minutes = left === null ? null : Math.max(1, Math.ceil(left / 60));
  useEffect(() => {
    if (!active || minutes === null) {
      document.title = PAGE_TITLE;
      return;
    }
    document.title = `(${minutes} min left) ${PAGE_TITLE}`;
    if (!notified.current && typeof Notification !== "undefined" && Notification.permission === "granted") {
      notified.current = true;
      new Notification("Your remote session ends soon", { body: `ITKJ Remote Viewer is disconnected in ${minutes} minutes. Save your work.` });
    }
  }, [active, minutes]);
  useEffect(() => () => void (document.title = PAGE_TITLE), []);
}

function useNow(ticking: boolean): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!ticking) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [ticking]);
  return now;
}

// ---------------------------------------------------------------- layout

function Shell({ company, children }: { company?: LinkView; children: ReactNode }) {
  const c = company?.company;
  const [logoFailed, setLogoFailed] = useState(false);
  return (
    <div className="min-h-screen px-4 py-8 sm:py-14">
      <main className="mx-auto max-w-xl">
        <header className="mb-4 flex min-h-8 items-center gap-3">
          {c?.logo_url && !logoFailed ? (
            <img src={c.logo_url} alt={c.name || "Company logo"} className="h-8 max-w-48 object-contain" onError={() => setLogoFailed(true)} />
          ) : c?.name ? (
            <span className="text-base font-semibold text-ink-800">{c.name}</span>
          ) : null}
        </header>
        <div className="rounded-xl border border-ink-200 bg-white p-6 shadow-card">{children}</div>
        <footer className="mt-4 flex flex-wrap justify-between gap-2 px-1 text-xs text-ink-400">
          <span>
            {c?.website ? (
              <a href={safeWebsite(c.website)} rel="noreferrer noopener" target="_blank" className="hover:underline">
                {c.website.replace(/^https?:\/\//, "")}
              </a>
            ) : null}
          </span>
          <span>
            ITKJ Remote is free software.{" "}
            <a href={company?.source_url || "https://github.com/Slopapalooza/it-kajigger"} rel="noreferrer noopener" target="_blank" className="hover:underline">
              Source code
            </a>
          </span>
        </footer>
      </main>
    </div>
  );
}

function Notice({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div>
      <h1 className="text-lg font-semibold text-ink-900">{title}</h1>
      <p className="mt-2 text-ink-700">{children}</p>
    </div>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <section className="mt-6">
      <h2 className="mb-2 flex items-center gap-2 font-semibold text-ink-900">
        <span className="flex size-6 items-center justify-center rounded-full bg-brand-100 text-xs font-semibold text-brand-800">{n}</span>
        {title}
      </h2>
      <div className="pl-8">{children}</div>
    </section>
  );
}

function Fact({ children }: { children: ReactNode }) {
  return (
    <li className="flex gap-2">
      <span className="mt-2 size-1.5 shrink-0 rounded-full bg-ink-300" aria-hidden />
      <span>{children}</span>
    </li>
  );
}

const primaryButton =
  "inline-flex items-center justify-center rounded-md bg-brand-600 px-4 py-2 font-medium text-white shadow-sm hover:bg-brand-700 disabled:bg-ink-300";
const secondaryButton =
  "inline-flex items-center justify-center rounded-md border border-ink-300 bg-white px-3 py-1.5 font-medium text-ink-800 hover:bg-ink-50 disabled:text-ink-400";

// ---------------------------------------------------------------- formatting

function minutesText(m: number): string {
  const h = Math.floor(m / 60);
  const rest = m % 60;
  const hours = h === 1 ? "1 hour" : `${h} hours`;
  if (!h) return `${m} minutes`;
  return rest ? `${hours} ${rest} minutes` : hours;
}

function dateTime(ts: string): string {
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

function clock(ms: number | null): string {
  return ms ? new Date(ms).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" }) : "";
}

function countdown(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

/** Only web addresses are linked; anything else in the company's website setting is shown as text. */
function safeWebsite(w: string): string | undefined {
  const url = /^https?:\/\//i.test(w) ? w : `https://${w}`;
  try {
    return new URL(url).protocol.startsWith("http") ? url : undefined;
  } catch {
    return undefined;
  }
}
