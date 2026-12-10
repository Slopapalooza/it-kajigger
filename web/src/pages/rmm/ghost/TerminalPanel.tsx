// Terminal panel: a console on the device that the agent owns, running as SYSTEM, optionally with the signed-in user's
// context (their registry as HKCU:, and their profile folder named in ITKJ_USER_PROFILE; the shell starts in
// System32). Shown with xterm.js; the server relays input, the typing lease, resizes, and output (agent protocol
// 11.3).
import { FitAddon } from "@xterm/addon-fit";
import { Terminal as XTerm } from "@xterm/xterm";
import "@xterm/xterm/css/xterm.css";
import { Play, RotateCw, SquareTerminal, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Button, ErrorNote, HelpTip, Select } from "@/components/ui";
import { api } from "@/lib/api";
import type { Workspace } from "./api";

type Shell = "powershell" | "cmd";
/** Always SYSTEM, starting in System32; "user" adds their registry as HKCU: and their profile in ITKJ_USER_PROFILE. */
type Context = "system" | "user";
type TermState = "starting" | "open" | "exited" | "failed" | "closed";
type Output = {
  chunks: { cursor: number; data: string }[];
  cursor: number;
  state: TermState;
  exit_code: number | null;
  error: string | null;
  lost: boolean;
  context: Context;
  context_user: string | null;
};

/** The terminal of each workspace, kept while the technician switches panels (the shell keeps running on the device). */
const sessions = new Map<number, { termId: string; shell: Shell; context: Context }>();

const LEASE_EVERY = 2000;

function toBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function fromBase64(data: string): Uint8Array {
  const s = atob(data);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

const shellLabel: Record<Shell, string> = { powershell: "Windows PowerShell", cmd: "Command Prompt" };

export default function TerminalPanel({ ws }: { ws: Workspace }) {
  const [session, setSession] = useState(() => sessions.get(ws.id) ?? null);
  const [shell, setShell] = useState<Shell>(session?.shell ?? "powershell");
  const [context, setContext] = useState<Context>(session?.context ?? "system");
  const [contextUser, setContextUser] = useState<string | null>(null);
  const [state, setState] = useState<TermState>(session ? "starting" : "closed");
  const [ended, setEnded] = useState<string | null>(null);
  const [leaseLive, setLeaseLive] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const host = useRef<HTMLDivElement>(null);
  const allowed = ws.terminal === "system";
  const signedIn = ws.last_user ? ws.last_user.split("\\").pop() : null;

  const start = async (which: Shell, as: Context) => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ term_id: string; shell: Shell; context: Context }>(`/rmm/ghost/${ws.id}/terminals`, {
        shell: which, context: as, cols: 120, rows: 34,
      });
      const s = { termId: res.term_id, shell: which, context: res.context ?? as };
      sessions.set(ws.id, s);
      setEnded(null);
      setContextUser(null);
      setState("starting");
      setSession(s);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  const close = async () => {
    if (!session) return;
    try {
      await api.post(`/rmm/ghost/${ws.id}/terminals/${session.termId}/close`);
    } catch {
      /* the poll reports what happened */
    }
  };

  useEffect(() => {
    if (!session || !host.current) return;
    const base = `/rmm/ghost/${ws.id}/terminals/${session.termId}`;
    const term = new XTerm({
      fontFamily: 'ui-monospace, "Cascadia Code", Consolas, monospace',
      fontSize: 13,
      cursorBlink: true,
      scrollback: 5000,
      convertEol: false,
      theme: { background: "#0f1420", foreground: "#e9ecf2", cursor: "#e9ecf2", selectionBackground: "#434e68" },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(host.current);
    let alive = true;
    let ended = false;

    // Input, sent in small batches. The server renews the lease with every batch.
    let pending = "";
    let timer: ReturnType<typeof setTimeout> | null = null;
    const flush = () => {
      timer = null;
      const data = pending;
      pending = "";
      if (data) void api.post(`${base}/input`, { data: toBase64(data) }).catch(() => undefined);
    };
    const typed = term.onData((d) => {
      if (ended) return;
      pending += d;
      if (!timer) timer = setTimeout(flush, 10);
    });

    // Size.
    let sent = "";
    let resizeTimer: ReturnType<typeof setTimeout> | null = null;
    const sendSize = () => {
      const size = `${term.cols}x${term.rows}`;
      if (size === sent || ended) return;
      sent = size;
      void api.post(`${base}/resize`, { cols: term.cols, rows: term.rows }).catch(() => undefined);
    };
    const observer = new ResizeObserver(() => {
      try {
        fit.fit();
      } catch {
        /* hidden */
      }
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(sendSize, 200);
    });
    observer.observe(host.current);
    try {
      fit.fit();
    } catch {
      /* not laid out yet */
    }

    // The lease: only a visible tab keeps it, so typing stops on the device soon after the tab is closed or hidden.
    const renew = () => {
      if (ended || document.visibilityState !== "visible") {
        setLeaseLive(false);
        return;
      }
      api.post(`${base}/lease`).then(() => alive && setLeaseLive(true), () => alive && setLeaseLive(false));
    };
    renew();
    const lease = setInterval(renew, LEASE_EVERY);

    // Output. The long poll is aborted when the panel closes, so no request outlives it.
    const stop = new AbortController();
    const poll = async () => {
      let cursor = 0;
      while (alive) {
        try {
          const out = await api.get<Output>(`${base}/output`, { after: cursor }, stop.signal);
          if (!alive) return;
          if (out.lost) term.write("\r\n\x1b[33m[earlier output is no longer kept]\x1b[0m\r\n");
          for (const c of out.chunks) term.write(fromBase64(c.data));
          cursor = out.cursor;
          setState(out.state);
          setContextUser(out.context_user ?? null);
          if (out.state === "open") sendSize();
          if (out.state !== "open" && out.state !== "starting") {
            ended = true;
            setLeaseLive(false);
            const why = out.state === "exited" ? `The shell ended${out.exit_code != null ? ` (exit code ${out.exit_code})` : ""}.` : out.error ?? (out.state === "failed" ? "The terminal could not start." : "The terminal was closed.");
            setEnded(why);
            term.write(`\r\n\x1b[90m[${why}]\x1b[0m\r\n`);
            sessions.delete(ws.id);
            return;
          }
        } catch (e) {
          if (!alive) return;
          setError(e);
          await new Promise((r) => setTimeout(r, 3000));
        }
      }
    };
    void poll();
    term.focus();

    return () => {
      alive = false;
      stop.abort();
      clearInterval(lease);
      if (timer) clearTimeout(timer);
      if (resizeTimer) clearTimeout(resizeTimer);
      observer.disconnect();
      typed.dispose();
      term.dispose();
    };
  }, [session?.termId]); // eslint-disable-line react-hooks/exhaustive-deps

  const running = !!session && (state === "open" || state === "starting");

  return (
    <div>
      <div className="mb-3.5 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-xl font-semibold">Terminal</h2>
        <div className="flex flex-wrap items-center gap-2">
          <Select className="w-64" value={context} onChange={(e) => setContext(e.target.value as Context)} disabled={running || !allowed} aria-label="Run as">
            <option value="system">SYSTEM</option>
            <option value="user" disabled={!ws.user_context}>
              {ws.user_context ? `SYSTEM with ${signedIn ?? "the signed-in user"}'s context` : "SYSTEM with the user's context (needs agent 0.1.17)"}
            </option>
          </Select>
          <HelpTip label="What does the user's context change?">
            The shell always runs as SYSTEM and starts in System32. With the user's context, HKCU: is the signed-in user's registry and
            the ITKJ_USER_PROFILE variable names their profile folder.
          </HelpTip>
          <Select className="w-52" value={shell} onChange={(e) => setShell(e.target.value as Shell)} disabled={running || !allowed} aria-label="Shell">
            <option value="powershell">Windows PowerShell</option>
            <option value="cmd">Command Prompt</option>
          </Select>
          {running ? (
            <>
              <Button icon={RotateCw} onClick={() => void close().then(() => start(shell, context))}>Restart shell</Button>
              <Button icon={X} onClick={() => void close()}>End</Button>
            </>
          ) : (
            <Button variant="primary" icon={Play} loading={busy} disabled={!allowed} onClick={() => void start(shell, context)}>Start terminal</Button>
          )}
        </div>
      </div>
      <ErrorNote error={error} className="mb-3" />
      {!allowed && <p className="mb-3 rounded-lg border border-ink-200 bg-ink-50 px-3 py-2.5 text-[13px] text-ink-700">The terminal is not allowed in this workspace (its policy turns it off, or an administrator switched it off).</p>}
      <div className="flex min-h-[560px] min-w-0 flex-col overflow-hidden rounded-xl bg-ink-950">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-white/5 bg-ink-900 px-3.5 py-2 text-[12.5px] text-ink-300">
          {running ? (
            <span className={leaseLive ? "inline-flex items-center gap-1.5 text-ink-100" : "inline-flex items-center gap-1.5 text-amber-200"}>
              <span className={`size-[7px] rounded-full ${leaseLive ? "bg-emerald-400" : "bg-amber-400"}`} />
              {state === "starting" ? "Starting…" : leaseLive ? "You can type" : "Typing paused: waiting for the device"}
            </span>
          ) : (
            <span>{ended ?? "No terminal is running"}</span>
          )}
          <span>
            NT AUTHORITY\SYSTEM
            {session?.context === "user" && `, with ${contextUser ?? signedIn ?? "the signed-in user"}'s context`}
          </span>
          {session && <span>{shellLabel[session.shell]}</span>}
        </div>
        {session ? (
          <div ref={host} className="min-h-0 flex-1 px-2 py-1.5" />
        ) : (
          <div className="flex flex-1 flex-col items-center justify-center gap-2 p-6 text-center text-[13px] text-ink-300">
            <SquareTerminal className="size-8 text-ink-500" />
            {ended ?? "Start a terminal to work on the device. Nothing you type shows on the user's screen."}
          </div>
        )}
      </div>
    </div>
  );
}
