// Turning BitLocker on for the Windows drive: the prerequisite checks (from the agent and the server), the
// "Turn on BitLocker" dialog (also used by the BitLocker ready list), and the state of the last attempt.
import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Info, Loader2, Lock, ShieldCheck, XCircle, type LucideIcon } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Badge, Button, Card, Checkbox, cx, ErrorNote, Field, Modal, Select, useFeedback, type Tone } from "@/components/ui";
import { isJobActive } from "@/components/jobs";
import { api, errorMessage } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useCan } from "@/lib/scope";
import { cmpVersion } from "../agentUpdates";
import { Banner } from "../parts";
import { useDevice } from "./context";

export type Check = { id: string; label: string; status: "pass" | "warn" | "fail" | "info"; detail: string; fix?: string };
export type Readiness = {
  mount_point: string; state: "ready" | "blocked" | "protected" | "in_progress" | "pending_restart"; ready: boolean;
  policy_method?: string; policy_used_space_only?: boolean; checks: Check[];
};
export type EnableJob = {
  id: number; status: string; error: string | null; created_at: string; finished_at: string | null; created_by_name: string | null;
  result: { restart_required?: boolean } | null;
};

export const methodLabel: Record<string, string> = {
  XtsAes128: "XTS-AES 128", XtsAes256: "XTS-AES 256", Aes128: "AES-CBC 128", Aes256: "AES-CBC 256", Aes128Diffuser: "AES 128 with diffuser",
  Aes256Diffuser: "AES 256 with diffuser", HardwareEncryption: "Hardware encryption", None: "",
};

const statusIcon: Record<Check["status"], { icon: LucideIcon; className: string }> = {
  pass: { icon: CheckCircle2, className: "text-emerald-600" },
  warn: { icon: AlertTriangle, className: "text-amber-600" },
  fail: { icon: XCircle, className: "text-red-600" },
  info: { icon: Info, className: "text-ink-400" },
};

const stateBadge: Record<Readiness["state"], { tone: Tone; label: string }> = {
  ready: { tone: "green", label: "Can be turned on" },
  blocked: { tone: "red", label: "Cannot be turned on yet" },
  protected: { tone: "green", label: "On" },
  in_progress: { tone: "blue", label: "In progress" },
  pending_restart: { tone: "yellow", label: "Waiting for a restart" },
};

function CheckRow({ c }: { c: Check }) {
  const { icon: Icon, className } = statusIcon[c.status] ?? statusIcon.info;
  return (
    <li className="flex gap-2.5 px-4 py-2.5">
      <Icon className={cx("mt-0.5 size-4 shrink-0", className)} />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap gap-x-3 text-[13.5px]">
          <span className="w-44 shrink-0 font-medium text-ink-900">{c.label}</span>
          <div className="min-w-0 flex-1 basis-60">
            <div className="text-ink-700">{c.detail}</div>
            {c.fix && c.status !== "pass" && <div className="mt-0.5 text-[12.5px] text-ink-500">{c.fix}</div>}
          </div>
        </div>
      </div>
    </li>
  );
}

/** The checks and the button, for a Windows drive that BitLocker does not protect yet. */
export function BitLockerReadiness({ readiness, serverChecks, canEnable, job, osProtected, encryptedByWindows }: {
  readiness: Readiness | null; serverChecks: Check[]; canEnable: boolean; job: EnableJob | null;
  /** BitLocker already protects the Windows drive (from the volume list). */
  osProtected: boolean;
  /** The drive's method when Windows encrypted it already but nothing protects it yet; null otherwise. */
  encryptedByWindows: string | null;
}) {
  const { device, openJob } = useDevice();
  const allowed = useCan("devices.encrypt");
  const [open, setOpen] = useState(false);

  const active = job && isJobActive(job.status);
  if (!readiness) {
    if (device.os_family !== "windows" || osProtected) return null;
    return (
      <Banner tone="blue" icon={Info}>
        {device.agent_version && cmpVersion(device.agent_version, "0.1.19") < 0
          ? `Turning BitLocker on from here needs agent 0.1.19 or later; this device runs ${device.agent_version}.`
          : "Whether BitLocker can be turned on arrives with the agent's next encryption inventory."}
      </Banner>
    );
  }
  if (readiness.state === "protected" && !active) return null;

  const badge = stateBadge[readiness.state];
  // Only the server's checks that stop it are worth a line; the passing ones say what the agent checks show anyway.
  // A running job has its own strip above the list.
  const checks = [...readiness.checks, ...serverChecks.filter((c) => c.status === "fail" && !(active && c.id === "job"))];
  const failedJob = job && !active && (job.status === "failed" || job.status === "timeout" || job.status === "canceled") ? job : null;
  const showButton = readiness.state === "ready" || readiness.state === "blocked";
  // Once BitLocker is under way only the drive's own state matters.
  const listed = showButton ? checks : checks.filter((c) => c.id === "os_volume");

  return (
    <>
      <Card
        title={<span className="inline-flex items-center gap-2"><ShieldCheck className="size-4 text-ink-500" />BitLocker for {readiness.mount_point}</span>}
        help="What the agent and the server check before BitLocker can be turned on from here: the agent, recovery key storage, the Windows edition, the TPM, the drive, and pending restarts. A warning does not stop it; a failed check does."
        actions={<Badge tone={badge.tone} dot>{badge.label}</Badge>}
        pad={false}
      >
        {active && (
          <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 bg-sky-50 px-4 py-2.5 text-[13px] text-sky-900">
            <Loader2 className="size-4 animate-spin" />
            <span className="min-w-0 flex-1">
              Turning BitLocker on: the recovery key is stored here first, then {encryptedByWindows !== null ? "the TPM protects the drive" : "encryption starts"}.
            </span>
            <Button size="sm" variant="ghost" onClick={() => openJob(job.id)}>View job</Button>
          </div>
        )}
        {failedJob && readiness.state !== "in_progress" && (
          <div className="flex flex-wrap items-start gap-2 border-b border-ink-100 bg-red-50 px-4 py-2.5 text-[13px] text-red-900">
            <XCircle className="mt-0.5 size-4 shrink-0" />
            <span className="min-w-0 flex-1">
              The last attempt {failedJob.finished_at ? timeAgo(failedJob.finished_at) : ""} did not turn BitLocker on{failedJob.error ? `: ${failedJob.error}` : "."}
            </span>
            <Button size="sm" variant="ghost" onClick={() => openJob(failedJob.id)}>View job</Button>
          </div>
        )}
        {readiness.state === "pending_restart" && (
          <div className="border-b border-ink-100 bg-amber-50 px-4 py-2.5 text-[13px] text-amber-900">
            BitLocker is set up and starts encrypting {readiness.mount_point} after the device restarts and passes the TPM test.
          </div>
        )}
        <ul className="divide-y divide-ink-100">
          {listed.map((c) => <CheckRow key={`${c.id}-${c.label}`} c={c} />)}
        </ul>
        {showButton && (
          <div className="flex flex-wrap items-center justify-end gap-3 border-t border-ink-100 bg-ink-50/60 px-4 py-3">
            {!allowed && <span className="text-[12.5px] text-ink-500">Your role cannot turn BitLocker on.</span>}
            {allowed && !canEnable && !active && <span className="text-[12.5px] text-ink-500">Fix the failed checks first.</span>}
            <Button variant="primary" icon={Lock} disabled={!allowed || !canEnable || !!active} onClick={() => setOpen(true)}>
              Turn on BitLocker
            </Button>
          </div>
        )}
      </Card>
      <TurnOnBitLockerDialog
        device={open ? { id: device.id, name: device.display_name || device.hostname } : null}
        onClose={() => setOpen(false)}
        readiness={readiness}
        encryptedByWindows={encryptedByWindows}
        onStarted={openJob}
      />
    </>
  );
}

/** The "Turn on BitLocker" dialog, from a device's Encryption tab or the BitLocker ready list. Open while `device` is set. */
export function TurnOnBitLockerDialog({ device, onClose, readiness, encryptedByWindows, onStarted }: {
  device: { id: number; name: string } | null; onClose: () => void; readiness: Readiness; encryptedByWindows: string | null;
  onStarted: (jobId: number) => void;
}) {
  // Mounted only while open, so every opening starts from the device's own defaults.
  if (!device) return null;
  return <EnableForm device={device} onClose={onClose} readiness={readiness} encryptedByWindows={encryptedByWindows} onStarted={onStarted} />;
}

function EnableForm({ device, onClose, readiness, encryptedByWindows, onStarted }: {
  device: { id: number; name: string }; onClose: () => void; readiness: Readiness; encryptedByWindows: string | null;
  onStarted: (jobId: number) => void;
}) {
  const { toast } = useFeedback();
  const qc = useQueryClient();
  const policyMethod = readiness.policy_method;
  const policySpace = readiness.policy_used_space_only;
  const [method, setMethod] = useState(policyMethod ?? "XtsAes128");
  const [usedSpaceOnly, setUsedSpaceOnly] = useState(policySpace ?? true);
  const [hardwareTest, setHardwareTest] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const warnings = readiness.checks.filter((c) => c.status === "warn");
  const methods = policyMethod ? [policyMethod] : ["XtsAes128", "XtsAes256"];

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // For a drive Windows encrypted already the server keeps its method and ignores the other choices.
      const body = encryptedByWindows !== null
        ? { mount_point: readiness.mount_point }
        : { mount_point: readiness.mount_point, encryption_method: method, used_space_only: usedSpaceOnly, hardware_test: hardwareTest };
      const res = await api.post<{ job_id: number }>(`/rmm/devices/${device.id}/bitlocker`, body);
      toast(`Turning BitLocker on for ${readiness.mount_point} on ${device.name}`);
      await Promise.all([
        qc.invalidateQueries({ queryKey: ["rmm-device-encryption", device.id] }),
        qc.invalidateQueries({ queryKey: ["list", "/rmm/bitlocker/devices"] }),
        qc.invalidateQueries({ queryKey: ["rmm-bitlocker-summary"] }),
      ]);
      onClose();
      onStarted(res.job_id);
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={`Turn on BitLocker for ${readiness.mount_point}`}
      description={`${device.name}: the Windows drive, protected by the TPM.`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={Lock} type="submit" form="bitlocker-enable" loading={busy}>Turn on BitLocker</Button>
        </>
      }
    >
      <form id="bitlocker-enable" onSubmit={submit} className="space-y-4">
        {encryptedByWindows !== null ? (
          <p className="text-[13.5px] text-ink-700">
            Windows already encrypted {readiness.mount_point}{methodLabel[encryptedByWindows] ? ` (${methodLabel[encryptedByWindows]})` : ""} but has not protected it
            yet: the key sits unprotected on the drive, so anyone who has the disk can read it. The agent first adds a recovery key and sends it here; only after the key is stored does it add the TPM, which protects the
            drive at once. If the key cannot be stored, it is removed again and nothing else changes. Nothing needs to be encrypted, and no restart is needed.
          </p>
        ) : (
          <>
            <p className="text-[13.5px] text-ink-700">
              The agent first adds a recovery key and sends it here. Encryption starts only after the key is stored; if it cannot be stored, the key is removed again
              and nothing else changes. Encryption runs in the background, and the device can be used meanwhile.
            </p>
            <Field label="Encryption method" hint={policyMethod ? "Set by group policy on the device." : undefined} help={policyMethod ? undefined : "XTS-AES 128 is the Windows default."}>
              <Select value={method} onChange={(e) => setMethod(e.target.value)} disabled={!!policyMethod}>
                {methods.map((m) => <option key={m} value={m}>{methodLabel[m] ?? m}</option>)}
              </Select>
            </Field>
            <div className="space-y-2">
              <div className="space-y-1">
                <Checkbox
                  checked={usedSpaceOnly} onChange={setUsedSpaceOnly} disabled={policySpace !== undefined} label="Encrypt used space only (faster)"
                  help={policySpace !== undefined ? undefined : "Fine for a new or recently set-up device. Full encryption also covers data deleted earlier, and takes longer."}
                />
                {policySpace !== undefined && <p className="pl-6 text-xs text-ink-500">Set by group policy on the device.</p>}
              </div>
              <Checkbox
                checked={hardwareTest} onChange={setHardwareTest} label="Test the TPM at the next restart first"
                help="Windows checks at the next restart that the TPM can unlock the drive, and encrypts only after that. Without it, encryption starts now."
              />
            </div>
          </>
        )}
        {warnings.length > 0 && (
          <div className="rounded-lg border border-amber-200 bg-amber-50 px-3.5 py-2.5 text-[13px] text-amber-900">
            <div className="mb-1 font-medium">Worth fixing, but it does not stop BitLocker:</div>
            <ul className="list-disc space-y-0.5 pl-5">
              {warnings.map((w) => <li key={w.id}>{w.label}: {w.detail}</li>)}
            </ul>
          </div>
        )}
        {error ? <ErrorNote error={error} /> : null}
      </form>
    </Modal>
  );
}
