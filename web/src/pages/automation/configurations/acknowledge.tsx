// Acknowledging failures of a configuration, excusing them from compliance as well, and taking it back.
import { useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Button, ErrorNote, Field, Input, Modal, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import type { ConfigPartState } from "@/lib/configurations";
import { plural } from "@/lib/format";
import { useCanEdit } from "@/lib/scope";
import { Segmented } from "../shared";
import type { AckActions } from "./parts";

/** `excuse`: the dialog starts with the failures excused from compliance too. */
type Target = { configurationId: number; devices: { id: number; name: string }[]; part?: ConfigPartState; excuse?: boolean };
type Result = { devices: number; parts: number };

const where = (t: Target) => (t.devices.length === 1 ? t.devices[0]!.name : plural(t.devices.length, "device"));

/** `ask` opens the dialog for one part of a device, or for everything failing on the devices; render `dialog` once. */
export function useAcknowledge(onDone: () => void): {
  dialog: ReactNode; ask: (t: Target) => void; actions: (configurationId: number, device: { id: number; name: string }) => AckActions;
} {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  // The same permission as excusing a device from a whole compliance check.
  const mayExcuse = useCanEdit("devices.manage");
  const [target, setTarget] = useState<Target | null>(null);
  const [note, setNote] = useState("");
  const [excuse, setExcuse] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const ask = (t: Target) => { setNote(t.part?.acknowledged?.note ?? ""); setExcuse(!!t.excuse && mayExcuse); setError(null); setTarget(t); };
  const done = () => {
    void qc.invalidateQueries({ queryKey: ["rmm-device-compliance"] });
    void qc.invalidateQueries({ queryKey: ["compliance-summary"] });
    onDone();
  };
  const body = (t: Target) => ({ device_ids: t.devices.map((d) => d.id), ...(t.part ? { part_ids: [t.part.part_id] } : {}) });
  // The encryption check reports BitLocker's failures, so excusing them here would change nothing.
  const bitlocker = target?.part?.type === "bitlocker";
  const known = !!target?.part?.acknowledged;
  const was = !!target?.part?.acknowledged?.excused;
  const submit = async () => {
    if (!target || busy) return;
    if (excuse && !note.trim()) return setError(new Error("Say why the failure is excused."));
    setBusy(true);
    setError(null);
    try {
      // "No" is sent only to take an excuse back: other failures on the devices may have one of their own.
      const res = await api.post<Result>(`/rmm/configurations/${target.configurationId}/acknowledge`, { ...body(target), note: note.trim(), ...(excuse || was ? { excuse } : {}) });
      const on = target.devices.length === 1 ? where(target) : plural(res.devices, "device");
      toast(!res.parts ? "Nothing fails there any longer" : excuse ? `Excused on ${on}` : `Acknowledged on ${on}`, res.parts ? "success" : "info");
      setTarget(null);
      done();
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
      done();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const dialog = (
    <Modal open={!!target} onClose={() => setTarget(null)} size="sm" title={target?.part ? `${known ? "Excuse" : "Acknowledge"}: ${target.part.label}` : "Acknowledge failures"}
      footer={<><Button onClick={() => setTarget(null)}>Cancel</Button><Button variant="primary" loading={busy} onClick={() => void submit()}>{known ? "Save" : excuse ? "Acknowledge and excuse" : "Acknowledge"}</Button></>}>
      {target && (
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void submit(); }}>
          {known ? (
            <p className="text-[13px] text-ink-700">
              This failure on <span className="font-medium text-ink-900">{where(target)}</span> is acknowledged. It shows again if it fails for another reason.
            </p>
          ) : (
            <p className="text-[13px] text-ink-700">
              {target.part ? "This failure" : "Everything this configuration fails to apply now"} on <span className="font-medium text-ink-900">{where(target)}</span> no
              longer counts as failed or opens an alert, also after the configuration changes. It shows again if it fails for another reason.
            </p>
          )}
          {target.part?.detail && <p className="rounded-lg bg-ink-50 px-3 py-2 text-[12.5px] break-words text-ink-700">{target.part.detail}</p>}
          {bitlocker ? (
            <p className="text-[12.5px] text-ink-500">Compliance checks the drive by itself. To excuse the device there, use Drive encryption on its Overview.</p>
          ) : mayExcuse && (
            <div>
              <p className="mb-1 text-[13px] font-medium text-ink-700">Excuse from compliance</p>
              <Segmented<"yes" | "no"> label="Excuse from compliance" value={excuse ? "yes" : "no"} options={[{ value: "yes", label: "Yes" }, { value: "no", label: "No" }]}
                onChange={(v) => { setExcuse(v === "yes"); setError(null); }} />
              <p className="mt-1 text-xs text-ink-500">
                {excuse ? "This failure no longer counts against compliance. The compliance report lists the reason." : "A device stays not compliant while this fails."}
              </p>
            </div>
          )}
          <Field label={excuse ? "Reason" : "Note"} required={excuse} hint={excuse ? undefined : "Optional, for example when the device is replaced."}>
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
      onExcuse: mayExcuse ? (part) => ask({ configurationId, devices: [device], part, excuse: true }) : undefined,
      onUndo: (part) => void undo({ configurationId, devices: [device], part }),
    }),
  };
}
