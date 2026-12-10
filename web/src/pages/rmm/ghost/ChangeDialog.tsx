// Every Ghost Shell change goes through this dialog: what it affects, the state it expects, and who authorized it.
import { useQueryClient } from "@tanstack/react-query";
import { ShieldCheck, TriangleAlert } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Button, ErrorNote, Modal, useFeedback } from "@/components/ui";
import { ghostCall, statusLabel, type CallResult, type Workspace } from "./api";

export type ChangeRequest = {
  title: string;
  /** What the change affects; shown in the amber box. */
  impact: ReactNode;
  /** The state checked right before it runs. */
  check: ReactNode;
  operation: string;
  params: Record<string, unknown>;
  expect?: Record<string, unknown>;
  confirmLabel: string;
  danger?: boolean;
  /** Short words for the toast when it is done. */
  done: string;
};

/** Words for a change's outcome that a technician can act on. */
export function outcomeMessage(res: CallResult, done: string): { text: string; tone: "success" | "error" | "info" } {
  switch (res.status) {
    case "ok":
      return { text: done, tone: "success" };
    case "stale":
      return { text: "Not changed: the state on the device had moved on. The panel shows what it is now.", tone: "info" };
    case "running":
      return { text: "The device is still working on it. Its result appears in Changes and results.", tone: "info" };
    case "outcome_unknown":
      return { text: "The connection dropped during the change. It was not run again; check Changes and results.", tone: "error" };
    default:
      return { text: `${statusLabel[res.status] ?? res.status}: ${res.error ?? "the device did not say why"}`, tone: "error" };
  }
}

export function ChangeDialog({ workspace, request, onClose, onDone }: {
  workspace: Workspace; request: ChangeRequest | null; onClose: () => void; onDone?: (res: CallResult) => void;
}) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  if (!request) return null;
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await ghostCall(workspace.id, request.operation, request.params, request.expect);
      const msg = outcomeMessage(res, request.done);
      toast(msg.text, msg.tone);
      void qc.invalidateQueries({ queryKey: ["ghost", workspace.id] });
      void qc.invalidateQueries({ queryKey: ["ghost-operations", workspace.id] });
      onDone?.(res);
      onClose();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  const ticket = workspace.ticket_number ? `ticket #${workspace.ticket_number}` : null;
  return (
    <Modal
      open
      onClose={onClose}
      size="md"
      title={request.title}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant={request.danger ? "danger" : "primary"} loading={busy} onClick={() => void run()}>{request.confirmLabel}</Button>
        </>
      }
    >
      <div className="space-y-3 text-[13.5px]">
        <div className="flex gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-amber-950">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" />
          <div>{request.impact}</div>
        </div>
        <div className="flex gap-2.5 rounded-lg border border-ink-100 bg-ink-50 px-3 py-2.5 text-ink-800">
          <ShieldCheck className="mt-0.5 size-4 shrink-0" />
          <div><b className="font-semibold">Checked right before it runs:</b> {request.check} If that has changed, nothing is done and you see what changed.</div>
        </div>
        <p className="text-[13px] text-ink-700">
          {ticket ? <>Authorized by {ticket}, the reason this workspace was opened. </> : <>This workspace was opened without a ticket. </>}
          The change is recorded before it is sent, and it is never run twice.
        </p>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}
