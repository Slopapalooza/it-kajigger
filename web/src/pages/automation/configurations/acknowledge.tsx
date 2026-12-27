// Acknowledging failures of a configuration: the question with its optional note, and taking it back.
import { useState, type ReactNode } from "react";
import { Button, ErrorNote, Field, Input, Modal, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import type { ConfigPartState } from "@/lib/configurations";
import { plural } from "@/lib/format";
import type { AckActions } from "./parts";

type Target = { configurationId: number; devices: { id: number; name: string }[]; part?: ConfigPartState };
type Result = { devices: number; parts: number };

const where = (t: Target) => (t.devices.length === 1 ? t.devices[0]!.name : plural(t.devices.length, "device"));

/** `ask` opens the dialog for one part of a device, or for everything failing on the devices; render `dialog` once. */
export function useAcknowledge(onDone: () => void): {
  dialog: ReactNode; ask: (t: Target) => void; actions: (configurationId: number, device: { id: number; name: string }) => AckActions;
} {
  const { toast } = useFeedback();
  const [target, setTarget] = useState<Target | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const ask = (t: Target) => { setNote(""); setError(null); setTarget(t); };
  const body = (t: Target) => ({ device_ids: t.devices.map((d) => d.id), ...(t.part ? { part_ids: [t.part.part_id] } : {}) });
  const submit = async () => {
    if (!target || busy) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<Result>(`/rmm/configurations/${target.configurationId}/acknowledge`, { ...body(target), note: note.trim() });
      toast(res.parts ? `Acknowledged on ${target.devices.length === 1 ? where(target) : plural(res.devices, "device")}` : "Nothing fails there any longer", res.parts ? "success" : "info");
      setTarget(null);
      onDone();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  const undo = async (t: Target) => {
    try {
      await api.post<Result>(`/rmm/configurations/${t.configurationId}/unacknowledge`, body(t));
      toast(`${t.part?.label ?? "The failure"} shows as failed again`);
      onDone();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const dialog = (
    <Modal open={!!target} onClose={() => setTarget(null)} size="sm" title={target?.part ? `Acknowledge: ${target.part.label}` : "Acknowledge failures"}
      footer={<><Button onClick={() => setTarget(null)}>Cancel</Button><Button variant="primary" loading={busy} onClick={() => void submit()}>Acknowledge</Button></>}>
      {target && (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
          <p className="text-[13px] text-ink-700">
            {target.part ? "This failure" : "Everything this configuration fails to apply now"} on <span className="font-medium text-ink-900">{where(target)}</span> no
            longer counts as failed or opens an alert, also after the configuration changes. It shows again if it fails for another reason.
          </p>
          {target.part?.detail && <p className="rounded-lg bg-ink-50 px-3 py-2 text-[12.5px] break-words text-ink-700">{target.part.detail}</p>}
          <Field label="Note" hint="Optional, for example when the device is replaced.">
            <Input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
          </Field>
          {error != null && <ErrorNote error={error} />}
        </form>
      )}
    </Modal>
  );
  return {
    dialog, ask,
    actions: (configurationId, device) => ({
      onAcknowledge: (part) => ask({ configurationId, devices: [device], part }),
      onUndo: (part) => void undo({ configurationId, devices: [device], part }),
    }),
  };
}
