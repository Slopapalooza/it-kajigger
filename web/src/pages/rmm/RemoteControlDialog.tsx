// Remote control: the header button and the dialog that walks a technician through one ITKJ Remote session.
// Two programs are involved: ITKJ Remote runs on the device, ITKJ Remote Viewer on the technician's computer.
// The server brokers the session (docs/api/rmm.md, "Remote access"): start -> the agent arms the device -> a one-time
// launch link opens the viewer on this computer -> the device reports the connection.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Circle, CircleStop, Clock, Download, RotateCw, ScreenShare, XCircle } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { Button, cx, ErrorNote, Field, Input, Modal, Spinner, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtBytes } from "@/lib/format";
import { useInvalidate, useIsAdmin } from "@/lib/scope";
import {
  asSentence, clockTime, endRemoteSession, isSessionLive, modeChoice, NO_ANSWER_REASONS, NO_ANSWER_TITLE, openLaunchLink, RECONNECTING_TEXT, REMOTE_SETTINGS_PATH, remoteBlocker, safeDownload, sessionDuration,
  startRemoteSession, useRemoteSettings, viewerPlatform, type RemoteMode, type RemoteSession, type RemoteTarget, type RemoteViewer,
} from "./remote";
import { TransferFilesFooterButton, TransferFilesNote, useCanTransferFiles, useFileTransfer } from "./RemoteTransfer";
import { deviceName } from "./types";

/**
 * The device header's "Remote control" button. When a session cannot be started it stays visible but disabled,
 * and its tooltip says why.
 */
export function RemoteControlButton({ device, onStart }: { device: RemoteTarget; onStart: () => void }) {
  const isAdmin = useIsAdmin();
  const ready = !!device.remote_ready;
  const settings = useRemoteSettings(!ready);
  if (ready) return <Button variant="primary" icon={ScreenShare} onClick={onStart}>Remote control</Button>;
  const why = remoteBlocker(device, settings.data);
  return (
    <Tooltip
      content={
        <span className="block py-0.5 leading-snug">
          {why?.reason ?? "Remote control is not available for this device right now."}
          {why?.fix === "settings" && (isAdmin
            ? <Link to={REMOTE_SETTINGS_PATH} className="mt-1 block font-semibold underline">Open the remote access settings</Link>
            : <span className="mt-1 block">Ask an administrator to finish the setup.</span>)}
        </span>
      }
    >
      {/* A disabled button gets no pointer events, so the wrapper carries the tooltip and the keyboard focus. */}
      <span tabIndex={0} className="inline-flex rounded-md focus-visible:ring-2 focus-visible:ring-brand-500/40 focus-visible:outline-none">
        <Button icon={ScreenShare} disabled className="pointer-events-none">Remote control</Button>
      </span>
    </Tooltip>
  );
}

/** Line under the remote control button's tooltip text, as page content: the reason, with a real link to where it is fixed. */
export function RemoteBlockerNote({ device, policyHref }: { device: RemoteTarget; policyHref?: string }) {
  const isAdmin = useIsAdmin();
  const settings = useRemoteSettings(!device.remote_ready);
  const why = remoteBlocker(device, settings.data);
  if (!why) return null;
  return (
    <p className="text-[12.5px] leading-snug text-ink-600">
      {why.reason}{" "}
      {why.fix === "settings" && (isAdmin
        ? <Link to={REMOTE_SETTINGS_PATH} className="font-medium text-brand-700 hover:underline">Open the remote access settings</Link>
        : "Ask an administrator to finish the setup.")}
      {why.fix === "policy" && policyHref && <Link to={policyHref} className="font-medium text-brand-700 hover:underline">Open the policy</Link>}
    </p>
  );
}

type StepState = "todo" | "active" | "done" | "error";

function Step({ state, title, children }: { state: StepState; title: ReactNode; children?: ReactNode }) {
  return (
    <li className="flex gap-3">
      <span className="mt-0.5 flex size-5 shrink-0 items-center justify-center">
        {state === "active" ? <Spinner className="size-4 text-brand-600" />
          : state === "done" ? <CheckCircle2 className="size-5 text-emerald-500" />
          : state === "error" ? <XCircle className="size-5 text-red-500" />
          : <Circle className="size-4 text-ink-300" />}
      </span>
      <div className="min-w-0 flex-1">
        <p className={cx("text-sm", state === "todo" ? "text-ink-400" : "font-medium text-ink-900")}>{title}</p>
        {children && state !== "todo" && <div className="mt-0.5 text-[13px] leading-snug text-ink-600">{children}</div>}
      </div>
    </li>
  );
}

function ModeOption({ checked, onSelect, title, children }: { checked: boolean; onSelect: () => void; title: string; children: ReactNode }) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={checked}
      onClick={onSelect}
      className={cx("flex w-full items-start gap-2.5 rounded-lg border px-3 py-2.5 text-left transition-colors", checked ? "border-brand-500 bg-brand-50/60 ring-1 ring-brand-500/30" : "border-ink-200 bg-white hover:bg-ink-50")}
    >
      <span className={cx("mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border", checked ? "border-brand-600" : "border-ink-300")}>
        {checked && <span className="size-2 rounded-full bg-brand-600" />}
      </span>
      <span className="min-w-0">
        <span className="block text-sm font-medium text-ink-900">{title}</span>
        <span className="block text-[12.5px] leading-snug text-ink-600">{children}</span>
      </span>
    </button>
  );
}

/** "Nothing happened?" help: the viewer download and a fresh attempt. A launch link works once, so retrying starts a new session. */
function ViewerHelp({ viewer, onRetry, retrying, title = "Nothing happened? Install the viewer" }: { viewer: RemoteViewer | undefined; onRetry: () => void; retrying: boolean; title?: string }) {
  const isAdmin = useIsAdmin();
  const href = safeDownload(viewer?.download_url);
  const published = !!viewer && viewer.published !== false && !!href;
  return (
    <div className="rounded-lg border border-sky-200 bg-sky-50 px-3.5 py-3">
      <p className="text-sm font-semibold text-sky-950">{title}</p>
      <p className="mt-1 text-[13px] leading-snug text-sky-900">
        Sessions open in ITKJ Remote Viewer, an app on this computer. Download it and run the file: it installs itself (Windows asks for an administrator's approval) and is ready from then on. Then choose Try again.
      </p>
      {viewer && !published && (
        <p className="mt-2 text-[13px] leading-snug text-sky-900">
          ITKJ Remote Viewer has not been published on this server yet.{" "}
          {isAdmin ? <Link to={REMOTE_SETTINGS_PATH} className="font-semibold underline">Upload it in the remote access settings</Link> : "Ask an administrator to upload it under Administration › Remote access."}
        </p>
      )}
      <div className="mt-2.5 flex flex-wrap items-center gap-2">
        {published && (
          <a
            href={href!}
            download
            className="inline-flex h-9 items-center gap-1.5 rounded-md bg-brand-600 px-3.5 text-sm font-medium whitespace-nowrap text-white shadow-sm transition-colors hover:bg-brand-700"
          >
            <Download className="size-4" />Download ITKJ Remote Viewer{viewer?.version ? ` ${viewer.version}` : ""}
          </a>
        )}
        <Button icon={RotateCw} loading={retrying} onClick={onRetry}>Try again</Button>
        {published && !!viewer?.size && <span className="text-[12.5px] text-sky-900/80">{fmtBytes(viewer.size)}</span>}
      </div>
    </div>
  );
}

/** Shown while a launched session has had no connection reach the device for 30 seconds (lab run 2026-12-06, finding 5). */
function NoAnswerHint() {
  const isAdmin = useIsAdmin();
  return (
    <div className="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-3 text-[13px] leading-snug text-amber-900">
      <p className="flex items-start gap-2 font-semibold text-amber-950"><AlertTriangle className="mt-0.5 size-4 shrink-0" />{NO_ANSWER_TITLE} in 30 seconds</p>
      <p className="mt-1">No connection has reached it. The likely reasons:</p>
      <ul className="mt-1 list-disc space-y-0.5 pl-5">
        {NO_ANSWER_REASONS.map((r) => <li key={r}>{r}</li>)}
      </ul>
      {isAdmin && <p className="mt-1.5"><Link to={REMOTE_SETTINGS_PATH} className="font-semibold underline">Check the remote access settings</Link></p>}
    </div>
  );
}

type Launch = { state: "idle" | "calling" | "done" | "error"; error?: string; viewer?: RemoteViewer };

/** Mount it to open the dialog; unmount it to close. Each mount is a fresh attempt. */
export function RemoteControlDialog({ device, onClose }: { device: RemoteTarget; onClose: () => void }) {
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const name = deviceName(device);
  const choice = modeChoice(device);
  const [mode, setMode] = useState<RemoteMode>(choice.preferred);
  const [reason, setReason] = useState("");
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<unknown>(null);
  const [launch, setLaunch] = useState<Launch>({ state: "idle" });
  const [ending, setEnding] = useState(false);
  const frame = useRef<HTMLIFrameElement>(null);
  const launchedIds = useRef(new Set<string>());
  // The link of the session that is waiting for the viewer, so "Open ITKJ Remote Viewer" can hand it to the browser
  // again. A browser may ignore the automatic attempt (it was not a direct click) or the technician may dismiss its prompt.
  const launchLink = useRef<string | null>(null);
  const [canReopen, setCanReopen] = useState(false);
  const transfer = useFileTransfer();
  const asks = choice.allowed.length > 1;
  const users = choice.signedIn.join(", ");

  const { data: session, error: pollError } = useQuery({
    queryKey: ["rmm-remote-session", sessionId],
    queryFn: ({ signal }) => api.get<RemoteSession>(`/rmm/remote/sessions/${sessionId}`, undefined, signal),
    enabled: !!sessionId,
    // About once a second while the device is being prepared, a little slower while waiting for the viewer or connected.
    // A session whose viewer may still reconnect is followed too.
    refetchInterval: (q) => {
      const st = q.state.data?.status;
      return !st || st === "arming" || st === "armed" ? 1000 : isSessionLive(q.state.data) ? 2000 : false;
    },
  });
  const status = session?.status;
  const canTransfer = useCanTransferFiles(session);

  // The launch link can be requested once, so the request is tied to the session id rather than to renders.
  useEffect(() => {
    if (!session || session.status !== "armed" || launchedIds.current.has(session.id)) return;
    const id = session.id;
    launchedIds.current.add(id);
    setLaunch({ state: "calling" });
    void (async () => {
      try {
        const res = await api<{ launch_url: string; viewer?: RemoteViewer }>(`/rmm/remote/sessions/${id}/launch`, { method: "POST", body: {}, query: viewerPlatform() });
        openLaunchLink(frame.current, res.launch_url);
        launchLink.current = res.launch_url;
        setCanReopen(true);
        setLaunch({ state: "done", viewer: res.viewer });
      } catch (e) {
        setLaunch({ state: "error", error: asSentence(errorMessage(e)) });
      }
      void qc.invalidateQueries({ queryKey: ["rmm-remote-session", id] });
    })();
  }, [session?.id, session?.status]); // eslint-disable-line react-hooks/exhaustive-deps

  // Lists of sessions and the device's readiness follow the session as it moves on.
  useEffect(() => {
    if (status && status !== "arming") invalidate("list", "rmm-device-remote");
    // The link is only of use while the viewer has not connected; after that it is dropped.
    if (status && status !== "arming" && status !== "armed" && status !== "launched") {
      launchLink.current = null;
      setCanReopen(false);
    }
  }, [status]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => () => { launchLink.current = null; }, []);

  const reopen = () => {
    try {
      openLaunchLink(frame.current, launchLink.current);
    } catch (e) {
      toast(asSentence(errorMessage(e)), "error");
    }
  };

  const waiting = launch.state === "done" && (status === "armed" || status === "launched");
  const needsViewer = waiting || status === "expired";
  const fetchedViewer = useQuery({
    queryKey: ["rmm-remote-viewer"],
    queryFn: () => api.get<RemoteViewer>("/rmm/remote/viewer", viewerPlatform()),
    enabled: needsViewer && !launch.viewer,
    staleTime: 60_000,
  });
  const viewer = launch.viewer ?? fetchedViewer.data;

  const start = async () => {
    setStarting(true);
    setStartError(null);
    try {
      const created = await startRemoteSession(device.id, { ...(asks ? { mode } : {}), ...(reason.trim() ? { reason: reason.trim() } : {}) });
      qc.setQueryData(["rmm-remote-session", created.id], created);
      launchLink.current = null;
      setCanReopen(false);
      setLaunch({ state: "idle" });
      setSessionId(created.id);
      invalidate("list", "rmm-device-remote");
    } catch (e) {
      setSessionId(null);
      setStartError(new Error(asSentence(errorMessage(e))));
    } finally {
      setStarting(false);
    }
  };

  /** Ends a session that is still open. Failures are ignored where the session is being abandoned anyway. */
  const endQuietly = async (s: RemoteSession | undefined) => {
    if (!s || !isSessionLive(s)) return;
    try {
      await endRemoteSession(s.id);
    } catch {
      // The server lets an unanswered session expire on its own.
    }
  };

  const retry = async () => {
    setStarting(true);
    if (status !== "connected") await endQuietly(session);
    await start();
  };

  const end = async () => {
    if (!session) return;
    setEnding(true);
    try {
      await endRemoteSession(session.id);
      await qc.invalidateQueries({ queryKey: ["rmm-remote-session", session.id] });
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setEnding(false);
    }
  };

  const close = () => {
    // A device that is still being prepared would otherwise stay open for the viewer until the time limit.
    if (status === "arming" || (status === "armed" && launch.state !== "done")) void endQuietly(session);
    invalidate("list", "rmm-device-remote");
    onClose();
  };
  const cancelRequest = async () => {
    setEnding(true);
    await endQuietly(session);
    invalidate("list", "rmm-device-remote");
    onClose();
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void start();
  };

  // ---------------------------------------------------------------- before the session starts

  if (!sessionId) {
    const policyAsks = choice.access === "prompt";
    return (
      <Modal
        open
        onClose={onClose}
        title={`Remote control: ${name}`}
        footer={
          <>
            <Button onClick={onClose}>Cancel</Button>
            <Button variant="primary" icon={ScreenShare} type="submit" form="remote-form" loading={starting}>Connect</Button>
          </>
        }
      >
        <form id="remote-form" onSubmit={submit} className="space-y-4">
          {asks ? (
            <div role="radiogroup" aria-label="How to connect" className="space-y-2">
              <ModeOption checked={mode === "prompt"} onSelect={() => setMode("prompt")} title="Ask the signed-in user">
                {users || "The signed-in user"} sees a request on the device and has to accept it before you see the screen.
              </ModeOption>
              <ModeOption checked={mode === "unattended"} onSelect={() => setMode("unattended")} title="Connect unattended">
                Connects without asking, as this device's policy allows. {users} is signed in and is not asked first.
              </ModeOption>
            </div>
          ) : policyAsks && choice.signedIn.length === 0 ? (
            <div className="flex items-start gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-3 text-[13px] text-amber-900">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <p>This device's policy requires the signed-in user to accept each session, and nobody appears to be signed in. The request fails until someone signs in.</p>
            </div>
          ) : (
            <p className="text-[13px] leading-relaxed text-ink-600">
              {choice.allowed[0] === "prompt"
                ? `${users} sees a request on the device and has to accept it before you see the screen. ${policyAsks ? "This device's policy always asks." : "This device's policy asks whenever someone is signed in."}`
                : choice.access
                  ? "Nobody is signed in on the device, so the session connects without asking anyone."
                  : "ITKJ Remote Viewer opens on this computer and connects to the device."}
            </p>
          )}
          <Field label="Reason" hint="Optional. Recorded with the session in the audit log and the device's activity.">
            <Input value={reason} maxLength={200} autoFocus={!asks} onChange={(e) => setReason(e.target.value)} placeholder="Ticket 1042: printer driver" />
          </Field>
          <ErrorNote error={startError} />
        </form>
      </Modal>
    );
  }

  // ---------------------------------------------------------------- following the session

  const asked = session?.mode === "prompt";
  const failed = status === "failed";
  const launchFailed = launch.state === "error" && !failed && status !== "ended" && status !== "expired";
  const pastArming = !!status && status !== "arming" && !failed;
  const pastLaunch = launch.state === "done" || status === "launched" || status === "connected" || status === "ended" || status === "expired";
  const wasConnected = !!session?.connected_at;
  const reconnecting = !!session?.reconnecting;
  const duration = session ? sessionDuration(session) : null;

  const prepare: StepState = failed ? "error" : pastArming ? "done" : "active";
  // Whether the app really opened is only known once the device reports the connection, so this step keeps spinning until then.
  const opening: StepState = failed ? "todo" : launchFailed ? "error" : pastLaunch && !waiting ? "done" : pastArming ? "active" : "todo";
  const connect: StepState = failed || launchFailed ? "todo"
    : reconnecting ? "active"
    : status === "connected" || (status === "ended" && wasConnected) ? "done"
    : status === "expired" || status === "ended" ? "error"
    : pastLaunch ? "active" : "todo";

  const footer = status === "connected" || reconnecting ? (
    <>
      <Button icon={CircleStop} loading={ending} onClick={() => void end()}>End session</Button>
      {canTransfer && session && (
        <TransferFilesFooterButton mode={session.mode} preparing={transfer.state.phase === "preparing"} onClick={() => void transfer.start(session.id)} />
      )}
      <Button variant="primary" onClick={close}>Close</Button>
    </>
  ) : status === "expired" ? (
    // The viewer help below already offers "Try again".
    <Button variant="primary" onClick={close}>Close</Button>
  ) : status === "ended" || failed || launchFailed ? (
    <>
      <Button icon={RotateCw} loading={starting} onClick={() => void retry()}>{status === "ended" && wasConnected ? "Connect again" : "Try again"}</Button>
      <Button variant="primary" onClick={close}>Close</Button>
    </>
  ) : waiting ? (
    <>
      <Button loading={ending} onClick={() => void cancelRequest()}>Cancel request</Button>
      <Button variant="primary" onClick={close}>Close</Button>
    </>
  ) : (
    <Button loading={ending} onClick={() => void cancelRequest()}>Cancel</Button>
  );

  return (
    <Modal open onClose={close} title={`Remote control: ${name}`} footer={footer}>
      <div className="space-y-4">
        <ol className="space-y-3">
          <Step state={prepare} title={prepare === "done" ? "The device is ready" : prepare === "error" ? "The device could not be prepared" : "Preparing the device"}>
            {prepare === "active" && (asked ? "The agent is getting ITKJ Remote ready to ask the signed-in user." : "The agent is opening ITKJ Remote on the device for this one session.")}
            {prepare === "error" && (asSentence(session?.error) || "The agent could not get ITKJ Remote ready. Check the device's activity for details.")}
          </Step>
          <Step
            state={opening}
            title={opening === "error" ? "ITKJ Remote Viewer could not be opened" : opening === "done" ? (wasConnected ? "ITKJ Remote Viewer opened on this computer" : "ITKJ Remote Viewer was asked to open on this computer") : "Opening ITKJ Remote Viewer…"}
          >
            {opening === "active" && "Your browser may ask for permission to open the app. Allow it to continue."}
            {waiting && canReopen && (
              <span className="mt-2 flex flex-wrap items-center gap-2">
                <Button icon={ScreenShare} onClick={reopen}>Open ITKJ Remote Viewer</Button>
                <span className="text-[12.5px] text-ink-500">Use this if no prompt appeared or you dismissed it.</span>
              </span>
            )}
            {opening === "error" && launch.error}
          </Step>
          <Step
            state={connect}
            title={
              status === "connected" ? `Connected since ${clockTime(session?.connected_at)}`
                : reconnecting ? "Connection lost: reconnecting"
                : status === "ended" ? (wasConnected ? "Session ended" : "The request was ended before anyone connected")
                : status === "expired" ? "Nobody connected in time"
                : "Waiting for the connection"
            }
          >
            {connect === "active" && (asked
              ? "The signed-in user has to accept the request on the device. If nobody accepts, the request expires."
              : "ITKJ Remote Viewer is connecting to the device.")}
            {status === "connected" && (
              <>
                {session?.peer_name || session?.peer_ip ? <>From {[session.peer_name, session.peer_ip].filter(Boolean).join(" · ")}. </> : null}
                Closing this window does not end the session: end it here, or later from Remote sessions.
              </>
            )}
            {reconnecting && <>{RECONNECTING_TEXT} End the session here if you are done.</>}
            {status === "ended" && !reconnecting && wasConnected && <>Ended at {clockTime(session?.ended_at, session?.connected_at)}{duration ? `, after ${duration}` : ""}.</>}
            {status === "ended" && !reconnecting && !wasConnected && asSentence(session?.error)}
            {status === "expired" && (
              <>
                {asSentence(session?.error) || "No connection was reported within the time limit."}{" "}
                {asked ? "The signed-in user may not have accepted the request. " : "The device has stopped waiting. "}
                If ITKJ Remote Viewer is showing the device's screen, that connection carries on.
              </>
            )}
          </Step>
        </ol>

        {status === "connected" && <TransferFilesNote state={transfer.state} />}
        {waiting && status === "launched" && session?.no_answer && <NoAnswerHint />}
        {waiting && (
          <p className="flex items-start gap-2 text-[12.5px] leading-snug text-ink-500">
            <Clock className="mt-0.5 size-3.5 shrink-0" />
            You can close this window while you work. If ITKJ Remote Viewer is already showing the device's screen, there is nothing more to do here.
          </p>
        )}
        {needsViewer && <ViewerHelp viewer={viewer} retrying={starting} onRetry={() => void retry()} title={status === "expired" ? "Is ITKJ Remote Viewer installed on this computer?" : undefined} />}
        {pollError && isSessionLive(session) ? <ErrorNote error={new Error(`The session's status could not be refreshed: ${errorMessage(pollError)}`)} /> : null}
        <ErrorNote error={startError} />
      </div>
      {/* The launch link is opened here: a custom-protocol address never loads a page, so the frame stays empty. */}
      <iframe ref={frame} title="ITKJ Remote Viewer launcher" aria-hidden tabIndex={-1} className="hidden" />
      {transfer.launcher}
    </Modal>
  );
}
