// Dialogs for device operations that need input: lockdown, maintenance, and the result of a bulk action.
import { AlertTriangle, CheckCircle2, Lock, Wrench } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Button, ErrorNote, Field, Input, Modal, Select, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { plural } from "@/lib/format";
import { useInvalidate } from "@/lib/scope";
import { bulkAction, lockdownExplanation } from "./actions";
import type { BulkResult } from "./types";

export type Targets = { ids: number[]; label: string };

/** Asks for a reason and engages lockdown on one or more devices. */
export function LockdownDialog({ open, onClose, targets, onDone }: { open: boolean; onClose: () => void; targets: Targets; onDone?: (res: BulkResult | null) => void }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (open) { setReason(""); setError(null); }
  }, [open]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (targets.ids.length === 1) {
        await api.post(`/rmm/devices/${targets.ids[0]}/isolate`, { reason: reason.trim() });
        toast(`Lockdown engaged on ${targets.label}`);
        onDone?.(null);
      } else {
        onDone?.(await bulkAction(targets.ids, "isolate", { reason: reason.trim() }));
      }
      invalidate("list", "rmm-", "nav-counts", "dashboard");
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={`Lock down ${targets.label}?`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="danger" icon={Lock} type="submit" form="lockdown-form" loading={busy} disabled={!reason.trim()}>Engage lockdown</Button>
        </>
      }
    >
      <form id="lockdown-form" onSubmit={submit} className="space-y-4">
        <div className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-3.5 py-3 text-[13px] text-red-900">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <p>{lockdownExplanation}</p>
        </div>
        <Field label="Reason" required hint="Recorded in the activity feed and shown on the device while it is locked down.">
          <Textarea rows={2} required autoFocus value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Suspected ransomware; containing the device" />
        </Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

const durations: [string, string][] = [["1", "1 hour"], ["2", "2 hours"], ["4", "4 hours"], ["8", "8 hours"], ["24", "1 day"], ["72", "3 days"], ["168", "1 week"]];

/** Starts maintenance mode (no alerts, nothing scheduled runs) for a number of hours. */
export function MaintenanceDialog({ open, onClose, targets, onDone }: { open: boolean; onClose: () => void; targets: Targets; onDone?: (res: BulkResult | null) => void }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [hours, setHours] = useState("2");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (open) { setHours("2"); setReason(""); setError(null); }
  }, [open]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const body = { hours: Number(hours), reason: reason.trim() };
    try {
      if (targets.ids.length === 1) {
        await api.post(`/rmm/devices/${targets.ids[0]}/maintenance`, body);
        toast(`Maintenance mode started on ${targets.label}`);
        onDone?.(null);
      } else {
        onDone?.(await bulkAction(targets.ids, "maintenance", body));
      }
      invalidate("list", "rmm-", "nav-counts", "dashboard");
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title="Maintenance mode"
      description={`Target: ${targets.label}`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={Wrench} type="submit" form="maintenance-form" loading={busy}>Start maintenance</Button>
        </>
      }
    >
      <form id="maintenance-form" onSubmit={submit} className="space-y-3.5">
        <p className="text-[13px] text-ink-600">While on, the device raises no alerts, and nothing scheduled runs on it: policy and scheduled scripts, patch scans and installs, third-party updates, and policy software installs. Actions started by hand still run.</p>
        <Field label="Duration">
          <Select value={hours} onChange={(e) => setHours(e.target.value)}>
            {durations.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </Select>
        </Field>
        <Field label="Reason">
          <Input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Replacing the system drive" />
        </Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

export type BulkOutcome = { title: string; result: BulkResult; names: Map<number, string> };

/** Lists the devices a bulk action failed on, and any warnings it returned. Only shown then; full success is a toast. */
export function BulkResultDialog({ outcome, onClose }: { outcome: BulkOutcome | null; onClose: () => void }) {
  const failed = outcome?.result.failed ?? [];
  const warnings = outcome?.result.warnings ?? [];
  return (
    <Modal open={!!outcome} onClose={onClose} title={outcome?.title ?? ""} footer={<Button variant="primary" onClick={onClose}>Close</Button>}>
      {outcome && (
        <div className="space-y-3 text-[13px]">
          <p className="flex items-center gap-2 text-ink-800">
            <CheckCircle2 className="size-4 text-emerald-500" /> Done on {plural(outcome.result.done, "device")}
          </p>
          {(failed.length > 0 || warnings.length === 0) && (
            <>
              <p className="flex items-center gap-2 font-medium text-red-700">
                <AlertTriangle className="size-4" /> Failed on {plural(failed.length, "device")}
              </p>
              <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
                {failed.map((f) => (
                  <li key={f.device_id} className="flex gap-3 px-3 py-2">
                    <span className="w-40 shrink-0 truncate font-medium text-ink-900">{outcome.names.get(f.device_id) ?? `Device ${f.device_id}`}</span>
                    <span className="min-w-0 flex-1 text-ink-600">{f.error}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
          {warnings.length > 0 && (
            <>
              <p className="flex items-center gap-2 font-medium text-amber-800">
                <AlertTriangle className="size-4" /> {plural(warnings.length, "device")} with a warning
              </p>
              <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
                {warnings.map((w) => (
                  <li key={w.device_id} className="flex gap-3 px-3 py-2">
                    <span className="w-40 shrink-0 truncate font-medium text-ink-900">{outcome.names.get(w.device_id) ?? `Device ${w.device_id}`}</span>
                    <span className="min-w-0 flex-1 text-ink-600">{w.warning}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </div>
      )}
    </Modal>
  );
}
