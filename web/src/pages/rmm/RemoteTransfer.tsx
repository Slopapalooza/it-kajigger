// "Transfer files" for a connected session. The viewer opens file transfer as a connection of its own, which the device
// accepts only while it is armed for the session and with a token that has not expired, and both last only the
// session's arming time (2 minutes by default). So IT-Kajigger arms the device again for the same session and hands the
// viewer a file transfer link (docs/api/rmm.md, POST /rmm/remote/sessions/{id}/transfer).
import { AlertTriangle, FolderSync } from "lucide-react";
import { useRef, useState } from "react";
import { Button, Spinner, Tooltip, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { useCanEdit, useUser } from "@/lib/scope";
import {
  asSentence, openLaunchLink, openRemoteTransfer, safeDownload, TRANSFER_VIEWER_VERSION, type RemoteMode, type RemoteSession, type RemoteViewer,
} from "./remote";

export type FileTransferState =
  | { phase: "idle" }
  | { phase: "preparing" }
  | { phase: "opened"; mode: RemoteMode; viewer?: RemoteViewer }
  | { phase: "error"; message: string };

/** Only the technician who started a session can open file transfer for it, only while it is connected, and only with write access. */
export function useCanTransferFiles(session: Pick<RemoteSession, "status" | "user_id"> | undefined): boolean {
  const user = useUser();
  const canEdit = useCanEdit("remote.control");
  return !!session && session.status === "connected" && session.user_id === user.id && canEdit;
}

/** Opens file transfer for a session. Render `launcher` once: the link reaches the browser through that hidden frame. */
export function useFileTransfer() {
  const frame = useRef<HTMLIFrameElement>(null);
  const [state, setState] = useState<FileTransferState>({ phase: "idle" });
  const start = async (id: string): Promise<FileTransferState> => {
    setState({ phase: "preparing" });
    let next: FileTransferState;
    try {
      const res = await openRemoteTransfer(id);
      openLaunchLink(frame.current, res.launch_url);
      next = { phase: "opened", mode: res.mode, viewer: res.viewer };
    } catch (e) {
      next = { phase: "error", message: asSentence(errorMessage(e)) || "File transfer could not be opened." };
    }
    setState(next);
    return next;
  };
  // A custom-protocol address never loads a page, so the frame stays empty.
  const launcher = <iframe ref={frame} title="ITKJ Remote Viewer file transfer launcher" aria-hidden tabIndex={-1} className="hidden" />;
  return { state, start, launcher };
}

const transferHelp = (mode: RemoteMode | undefined) =>
  `Opens file transfer for this session in ITKJ Remote Viewer ${TRANSFER_VIEWER_VERSION} or later.${mode === "prompt" ? " The signed-in user is asked to accept it on the device." : ""}`;

function openedText(mode: RemoteMode) {
  return mode === "prompt"
    ? "File transfer is opening in ITKJ Remote Viewer. The signed-in user is asked to accept it on the device."
    : "File transfer is opening in ITKJ Remote Viewer.";
}

/** The dialog's line about file transfer: preparing, opened (with what to do when nothing opens), or why it failed. */
export function TransferFilesNote({ state }: { state: FileTransferState }) {
  if (state.phase === "idle") return null;
  if (state.phase === "preparing") {
    return (
      <p className="flex items-start gap-2 text-[13px] leading-snug text-ink-600">
        <Spinner className="mt-0.5 size-3.5 shrink-0 text-brand-600" />
        Preparing the device for file transfer. This usually takes a few seconds.
      </p>
    );
  }
  if (state.phase === "error") {
    return (
      <p className="flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-[13px] leading-snug text-red-800">
        <AlertTriangle className="mt-0.5 size-4 shrink-0" />{state.message}
      </p>
    );
  }
  const href = safeDownload(state.viewer?.download_url);
  return (
    <p className="text-[13px] leading-snug text-ink-600">
      {openedText(state.mode)} File transfer opened from here needs ITKJ Remote Viewer {TRANSFER_VIEWER_VERSION} or later.
      {href && state.viewer?.published !== false && <> If no file transfer window opens, <a href={href} download className="font-medium text-brand-700 hover:underline">download the current viewer{state.viewer?.version ? ` (${state.viewer.version})` : ""}</a>.</>}
    </p>
  );
}

/**
 * "Transfer files" in a list of sessions, as an icon with the label in its tooltip (the lists have no room for more).
 * Shown only where the technician can use it (useCanTransferFiles).
 */
export function TransferFilesButton({ session }: { session: Pick<RemoteSession, "id" | "status" | "user_id" | "mode"> }) {
  const allowed = useCanTransferFiles(session);
  const { toast } = useFeedback();
  const { state, start, launcher } = useFileTransfer();
  if (!allowed) return null;
  const preparing = state.phase === "preparing";
  const run = async () => {
    const res = await start(session.id);
    if (res.phase === "opened") toast(openedText(res.mode));
    else if (res.phase === "error") toast(res.message, "error");
  };
  return (
    <>
      <Tooltip
        content={
          <span className="block max-w-72 py-0.5 leading-snug">
            {preparing ? "Preparing the device for file transfer…" : <><span className="font-semibold">Transfer files.</span> {transferHelp(session.mode)}</>}
          </span>
        }
      >
        <Button size="sm" icon={FolderSync} loading={preparing} aria-label={preparing ? "Preparing the device for file transfer" : "Transfer files"} onClick={() => void run()} />
      </Tooltip>
      {launcher}
    </>
  );
}

/** "Transfer files" in the remote control dialog's footer; the dialog shows TransferFilesNote with the same state. */
export function TransferFilesFooterButton({ mode, preparing, onClick }: { mode: RemoteMode | undefined; preparing: boolean; onClick: () => void }) {
  return (
    <Tooltip content={<span className="block max-w-72 py-0.5 leading-snug">{transferHelp(mode)}</span>}>
      <Button icon={FolderSync} loading={preparing} onClick={onClick}>{preparing ? "Preparing…" : "Transfer files"}</Button>
    </Tooltip>
  );
}
