// Turning BitLocker on for the Windows drive, or resuming it when its protection is suspended: the prerequisite checks
// (from the agent and the server), the dialog (also used by the BitLocker ready list), and the state of the last
// attempt. A request for an offline device waits in the queue until the device is back.
import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Clock, Info, Loader2, Lock, ShieldCheck, XCircle, type LucideIcon } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Badge, Button, Card, Checkbox, cx, ErrorNote, Field, Modal, Select, useFeedback, type Tone } from "@/components/ui";
import { isJobActive } from "@/components/jobs";
import { api, errorMessage } from "@/lib/api";
import { fmtDate, timeAgo } from "@/lib/format";
import { useCan } from "@/lib/scope";
import { cmpVersion } from "../agentUpdates";
import { Banner } from "../parts";
import { useDevice } from "./context";

export type Check = { id: string; label: string; status: "pass" | "warn" | "fail" | "info"; detail: string; fix?: string };
export type Readiness = {
  /** suspended: BitLocker is set up on the drive, but its protection is off. It is resumed, not turned on. */
  mount_point: string; state: "ready" | "suspended" | "blocked" | "protected" | "in_progress" | "pending_restart"; ready: boolean;
  policy_method?: string; policy_used_space_only?: boolean; checks: Check[];
};
export type EnableJob = {
  /** bitlocker_enable, or bitlocker_resume for a drive whose protection was suspended. */
  id: number; kind: string; status: string; error: string | null; created_at: string; finished_at: string | null; expires_at: string | null;
  created_by_name: string | null; result: { restart_required?: boolean } | null;
};

export const RESUME_JOB = "bitlocker_resume";
/** A job that ended without doing its work, the one that waited in vain for an offline device included. */
export const isFailedAttempt = (status: string) => ["failed", "timeout", "canceled", "expired"].includes(status);
/** The server's note that the device is offline and a request would wait for it; undefined for a device that is online. */
export const queueNote = (serverChecks: Check[]) => serverChecks.find((c) => c.id === "agent" && c.status === "info")?.detail;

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
  suspended: { tone: "yellow", label: "Protection suspended" },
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

/** The checks and the button, for a Windows drive that BitLocker does not protect yet or whose protection is suspended. */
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
  const resume = readiness.state === "suspended";
  // The job waits in the queue for a device that is offline.
  const waiting = !!active && job.status === "queued" && !device.online;
  const jobResumes = job?.kind === RESUME_JOB;
  // The server's checks that passed say what the agent's checks show anyway; the rest are worth a line: what stops it,
  // and that a request for an offline device waits. A job that waits or runs has its own strip above the list.
  const checks = [...readiness.checks, ...serverChecks.filter((c) => c.status !== "pass" && !(active && (c.id === "job" || c.status === "info")))];
  const failedJob = job && !active && isFailedAttempt(job.status) ? job : null;
  const showButton = readiness.state === "ready" || readiness.state === "blocked" || resume;
  // Once BitLocker is under way only the drive's own state matters.
  const listed = showButton ? checks : checks.filter((c) => c.id === "os_volume");

  return (
    <>
      <Card
        title={<span className="inline-flex items-center gap-2"><ShieldCheck className="size-4 text-ink-500" />BitLocker for {readiness.mount_point}</span>}
        help="What the agent and the server check before BitLocker can be turned on from here: the agent, recovery key storage, the Windows edition, the TPM, the drive, and pending restarts. A warning does not stop it; a failed check does. For a device that is offline the request waits in the queue, and the agent checks again before it changes anything."
        actions={<Badge tone={badge.tone} dot>{badge.label}</Badge>}
        pad={false}
      >
        {active && (
          <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 bg-sky-50 px-4 py-2.5 text-[13px] text-sky-900">
            {waiting ? <Clock className="size-4" /> : <Loader2 className="size-4 animate-spin" />}
            <span className="min-w-0 flex-1">
              {waiting
                ? `${jobResumes ? "Resuming protection" : "Turning BitLocker on"} is queued and starts when the device is next online${job.expires_at ? `. It waits until ${fmtDate(job.expires_at)}` : ""}. Cancel the job to take it out of the queue.`
                : jobResumes
                  ? `Resuming BitLocker protection on ${readiness.mount_point}.`
                  : `Turning BitLocker on: the recovery key is stored here first, then ${encryptedByWindows !== null ? "the TPM protects the drive" : "encryption starts"}.`}
            </span>
            <Button size="sm" variant="ghost" onClick={() => openJob(job.id)}>View job</Button>
          </div>
        )}
        {failedJob && readiness.state !== "in_progress" && (
          <div className="flex flex-wrap items-start gap-2 border-b border-ink-100 bg-red-50 px-4 py-2.5 text-[13px] text-red-900">
            <XCircle className="mt-0.5 size-4 shrink-0" />
            <span className="min-w-0 flex-1">
              The last attempt {failedJob.finished_at ? timeAgo(failedJob.finished_at) : ""} did not {failedJob.kind === RESUME_JOB ? "resume protection" : "turn BitLocker on"}{failedJob.error ? `: ${failedJob.error}` : "."}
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
              {resume ? "Resume protection" : "Turn on BitLocker"}
            </Button>
          </div>
        )}
      </Card>
      <TurnOnBitLockerDialog
        device={open ? { id: device.id, name: device.display_name || device.hostname } : null}
        onClose={() => setOpen(false)}
        readiness={readiness}
        encryptedByWindows={encryptedByWindows}
        offline={queueNote(serverChecks)}
        onStarted={openJob}
      />
    </>
  );
}

type DialogProps = {
  onClose: () => void; readiness: Readiness; encryptedByWindows: string | null;
  /** Set for a device that is offline: the server's note that the request waits for it (queueNote). */
  offline?: string;
  onStarted: (jobId: number) => void;
};

/**
 * The "Turn on BitLocker" dialog, from a device's Encryption tab or the BitLocker ready list; for a drive whose
 * protection is suspended it resumes the protection instead. Open while `device` is set.
 */
export function TurnOnBitLockerDialog({ device, ...rest }: DialogProps & { device: { id: number; name: string } | null }) {
  // Mounted only while open, so every opening starts from the device's own defaults.
  if (!device) return null;
  return <EnableForm device={device} {...rest} />;
}

function EnableForm({ device, onClose, readiness, encryptedByWindows, offline, onStarted }: DialogProps & { device: { id: number; name: string } }) {
  const { toast } = useFeedback();
  const qc = useQueryClient();
  const policyMethod = readiness.policy_method;
  const policySpace = readiness.policy_used_space_only;
  const [method, setMethod] = useState(policyMethod ?? "XtsAes128");
  const [usedSpaceOnly, setUsedSpaceOnly] = useState(policySpace ?? true);
  const [hardwareTest, setHardwareTest] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const resume = readiness.state === "suspended";
  // The suspended drive's own check is what the dialog is about, not a warning beside it.
  const warnings = readiness.checks.filter((c) => c.status === "warn" && !(resume && c.id === "os_volume"));
  const methods = policyMethod ? [policyMethod] : ["XtsAes128", "XtsAes256"];
  const what = resume ? "Resuming BitLocker protection" : "Turning BitLocker on";

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // For a drive Windows encrypted already the server keeps its method and ignores the other choices; resuming
      // encrypts nothing, so it has no choices.
      const body = resume || encryptedByWindows !== null
        ? { mount_point: readiness.mount_point }
        : { mount_point: readiness.mount_point, encryption_method: method, used_space_only: usedSpaceOnly, hardware_test: hardwareTest };
      const res = await api.post<{ job_id: number; online: boolean }>(`/rmm/devices/${device.id}/bitlocker`, body);
      toast(res.online
        ? `${what} for ${readiness.mount_point} on ${device.name}`
        : `${what} for ${readiness.mount_point} is queued for when ${device.name} is next online`);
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
      title={resume ? `Resume BitLocker protection on ${readiness.mount_point}` : `Turn on BitLocker for ${readiness.mount_point}`}
      description={`${device.name}: the Windows drive, protected by the TPM.`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={Lock} type="submit" form="bitlocker-enable" loading={busy}>
            {resume ? (offline ? "Resume when online" : "Resume protection") : offline ? "Turn on when online" : "Turn on BitLocker"}
          </Button>
        </>
      }
    >
      <form id="bitlocker-enable" onSubmit={submit} className="space-y-4">
        {offline && (
          <div className="flex gap-2 rounded-lg border border-sky-200 bg-sky-50 px-3.5 py-2.5 text-[13px] text-sky-900">
            <Clock className="mt-0.5 size-4 shrink-0" />
            <span>
              {offline}{" "}
              {resume
                ? "The agent checks the drive again before it resumes anything."
                : "The agent runs every check again then, and still stores the recovery key here before it encrypts anything."}
            </span>
          </div>
        )}
        {resume ? (
          <>
            <p className="text-[13.5px] text-ink-700">
              BitLocker is set up on {readiness.mount_point}, but its protection is suspended: the key sits unprotected on the drive, so anyone who has the disk can
              read it. Resuming puts the key back under the TPM. Nothing is encrypted again, no restart is needed, and the drive's recovery key is already stored here.
            </p>
            <p className="text-[13.5px] text-ink-700">
              A firmware update suspends BitLocker until the device has restarted. If one is waiting for a restart, restart the device first: resuming before that
              restart can make the device ask for its recovery key.
            </p>
          </>
        ) : encryptedByWindows !== null ? (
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
            <div className="mb-1 font-medium">{resume ? "Worth a look before resuming:" : "Worth fixing, but it does not stop BitLocker:"}</div>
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
