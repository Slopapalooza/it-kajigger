// Emergency controls (jit.security): emergency stop and resume, suspend or resume a technician, block a file by its
// SHA-256. Each action says what it does and how to undo it before it is sent; the reason goes to the audit log.
import { OctagonPause, Siren } from "lucide-react";
import { useState } from "react";
import { Button, ErrorNote, Field, Input, Modal, Select, Textarea, useFeedback } from "@/components/ui";
import { LookupSelect } from "@/components/form";
import { errorMessage } from "@/lib/api";
import { useCanEdit, useInvalidate, useMode, useScope } from "@/lib/scope";
import { useTechnicians } from "@/pages/psa/pickers";
import { jitApi, PERM, type EmergencyAction } from "./api";
import { ALL_CLIENTS_NOTE, useAllClients } from "./shared";

const ACTIONS: { id: EmergencyAction; label: string }[] = [
  { id: "halt", label: "Emergency stop: give no new admin rights" },
  { id: "resume", label: "Resume after an emergency stop" },
  { id: "suspend_technician", label: "Suspend a technician" },
  { id: "resume_technician", label: "Resume a technician" },
  { id: "block_digest", label: "Block admin rights for one file (by SHA-256)" },
];

/** How each action is undone, shown under what it does. */
const UNDO: Record<EmergencyAction, string> = {
  halt: "To undo: Emergency controls, Resume after an emergency stop, for the same place.",
  resume: "To undo: start an emergency stop again.",
  suspend_technician: "To undo: Emergency controls, Resume a technician.",
  resume_technician: "To undo: suspend the technician again.",
  block_digest: "This cannot be undone from the portal.",
};

const HEX64 = /^[0-9a-f]{64}$/;

type Target = { kind: "all" } | { kind: "client"; id: number } | { kind: "device"; id: number; name: string; clientId: number };

function consequence(action: EmergencyAction, where: string, tech: string): string {
  switch (action) {
    case "halt":
      return `No new admin rights are given on ${where}, not even by automatic or offline rules, as soon as each device receives the change. ` +
        "Offline devices receive it when they reconnect. Admin sessions already running keep going: end them on the Admin sessions page.";
    case "resume":
      return `New admin rights can be given again on ${where}, under the published rules. Requests denied during the emergency stop stay denied.`;
    case "suspend_technician":
      return `${tech} can no longer approve requests, start Technician Mode, or approve QR sign-ins, and their running Technician Mode and sign-in admin sessions are ended. Their portal sign-in is not changed.`;
    case "resume_technician":
      return `${tech} can approve and use admin access again, within their role and clients.`;
    case "block_digest":
      return `Requests for admin rights for this exact file are denied on ${where}, including automatic and offline rules, once each device receives the policy. ` +
        "It blocks admin rights only: the file can still run without administrator rights.";
  }
}

export function EmergencyButton({ device, size }: { device?: { id: number; name: string; clientId: number }; size?: "sm" | "md" }) {
  const allowed = useCanEdit(PERM.security);
  const [open, setOpen] = useState(false);
  if (!allowed) return null;
  return (
    <>
      <Button icon={Siren} size={size} onClick={() => setOpen(true)}>Emergency controls</Button>
      {open && <EmergencyDialog device={device} onClose={() => setOpen(false)} />}
    </>
  );
}

function EmergencyDialog({ device, onClose }: { device?: { id: number; name: string; clientId: number }; onClose: () => void }) {
  const scope = useScope();
  const { single, companyId } = useMode();
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const [action, setAction] = useState<EmergencyAction>("halt");
  const allClients = useAllClients();
  const [targetKind, setTargetKind] = useState<"all" | "client" | "device">(device ? "device" : scope.clientId || !allClients ? "client" : "all");
  const [clientId, setClientId] = useState<number | null>(scope.clientId ?? companyId ?? null);
  const [technicianId, setTechnicianId] = useState<number | null>(null);
  const technicians = useTechnicians();
  const [sha, setSha] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const technicianName = technicians.find((t) => t.id === technicianId)?.name ?? "";
  const techAction = action === "suspend_technician" || action === "resume_technician";
  // A digest is blocked for a whole client (or everywhere), never for one device: opened from a device, it is that
  // device's client.
  const blockFromDevice = action === "block_digest" && targetKind === "device" && !!device;
  const target: Target = blockFromDevice ? { kind: "client", id: device!.clientId }
    : targetKind === "device" && device ? { kind: "device", id: device.id, name: device.name, clientId: device.clientId }
    : targetKind === "client" && clientId ? { kind: "client", id: clientId } : { kind: "all" };
  const where = blockFromDevice ? `every device of ${device!.name}'s client`
    : target.kind === "device" ? `the device ${target.name}`
    : target.kind === "client" ? (scope.client?.name && clientId === scope.clientId ? `every device of ${scope.client.name}` : "every device of the selected client")
    : "every device of every client";
  const digest = sha.trim().toLowerCase();
  const needsAll = techAction || target.kind === "all";
  const valid = reason.trim().length >= 5 && (!techAction || !!technicianId) && (action !== "block_digest" || HEX64.test(digest)) && (targetKind !== "client" || !!clientId)
    && (!needsAll || allClients);

  const submit = async () => {
    const tech = technicianName || "The technician";
    const ok = await confirm({
      title: ACTIONS.find((a) => a.id === action)!.label + "?",
      message: <div className="space-y-2"><p>{consequence(action, where, tech)}</p><p className="font-medium">{UNDO[action]}</p></div>,
      confirmLabel: ACTIONS.find((a) => a.id === action)!.label,
      danger: action === "halt" || action === "suspend_technician" || action === "block_digest",
    });
    if (!ok) return;
    setBusy(true);
    setError(null);
    try {
      await jitApi.emergency({
        action,
        client_id: techAction ? null : target.kind === "client" ? target.id : target.kind === "device" ? target.clientId : null,
        // block_digest takes a client or nothing, never a device.
        device_id: techAction ? null : target.kind === "device" ? target.id : null,
        technician_id: techAction ? technicianId : null,
        sha256: action === "block_digest" ? digest : null,
        reason: reason.trim(),
      });
      toast("Done. The change is in the audit log.");
      invalidate("jit", "list", "nav-counts");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title="Emergency controls"
      description="For incidents. Each action says what it does and how to undo it, and is recorded with your name and reason."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="danger" icon={OctagonPause} loading={busy} disabled={!valid} onClick={submit}>Continue</Button>
        </>
      }
    >
      <div className="space-y-4">
        <Field label="Action">
          <Select value={action} onChange={(e) => setAction(e.target.value as EmergencyAction)}>
            {ACTIONS.map((a) => <option key={a.id} value={a.id} disabled={!allClients && (a.id === "suspend_technician" || a.id === "resume_technician")}>{a.label}</option>)}
          </Select>
        </Field>
        {techAction ? (
          <Field label="Technician" required>
            <Select value={technicianId ?? ""} onChange={(e) => setTechnicianId(e.target.value ? Number(e.target.value) : null)}>
              <option value="">Choose a technician</option>
              {technicians.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </Select>
          </Field>
        ) : (
          <>
            <Field label="Where">
              <Select value={targetKind} onChange={(e) => setTargetKind(e.target.value as typeof targetKind)}>
                {device && <option value="device">{action === "block_digest" ? `This device's client (every device of it)` : `This device (${device.name})`}</option>}
                <option value="client">{single ? "The company" : "One client"}</option>
                {!single && <option value="all" disabled={!allClients}>All clients{allClients ? "" : " (needs access to all clients)"}</option>}
              </Select>
            </Field>
            {targetKind === "client" && !single && (
              <Field label="Client" required>
                <LookupSelect lookup={{ path: "/clients" }} value={clientId} onChange={setClientId} placeholder="Choose a client" required />
              </Field>
            )}
          </>
        )}
        {action === "block_digest" && (
          <Field label="SHA-256" required error={digest && !HEX64.test(digest) ? "Enter the 64 hexadecimal characters of the file's SHA-256." : undefined}>
            <Input value={sha} onChange={(e) => setSha(e.target.value)} className="font-mono" spellCheck={false} autoComplete="off" placeholder="64 hexadecimal characters" />
          </Field>
        )}
        <Field label="Reason" required hint="Recorded in the audit log. At least 5 characters.">
          <Textarea rows={2} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <div className="space-y-1 rounded-md bg-ink-50 px-3 py-2 text-[13px] text-ink-700">
          <p>{consequence(action, where, technicianName || "The technician")}</p>
          <p className="font-medium text-ink-800">{UNDO[action]}</p>
        </div>
        {!allClients && <p className="text-[12.5px] text-ink-500">{ALL_CLIENTS_NOTE} An emergency stop for all clients and suspending a technician are not available to you.</p>}
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}
