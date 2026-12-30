// Encryption tab: BitLocker status per volume, turning BitLocker on for the Windows drive (or resuming its suspended
// protection), and the recovery keys held for this device.
import { useQuery } from "@tanstack/react-query";
import { HardDrive, KeyRound, Lock, LockOpen, ShieldOff } from "lucide-react";
import { Link } from "react-router";
import { Badge, Card, EmptyState, ErrorNote, HelpTip, Loading, type Tone } from "@/components/ui";
import { isJobActive } from "@/components/jobs";
import { api } from "@/lib/api";
import { timeAgo } from "@/lib/format";
import { useCan, useScope } from "@/lib/scope";
import { Banner, sentence } from "../parts";
import { RecoveryKeyTable, type RecoveryKey } from "../keyParts";
import { BitLockerReadiness, methodLabel, type Check, type EnableJob, type Readiness } from "./BitLockerEnable";
import { useDevice } from "./context";
import { policySection, sectionPolicy, useDevicePolicy } from "./policy";

type Volume = {
  mount_point: string; label: string; volume_type: string; protection: string; status: string; percent: number; method: string;
  locked: boolean; auto_unlock: boolean; capacity_gb: number; protectors: string[]; recovery_key_ids: string[];
};
type Encryption = {
  reported: boolean; reported_at: string | null; supported: boolean; escrow: boolean; reason: string; volumes: Volume[]; keys: RecoveryKey[];
  readiness: Readiness | null; server_checks: Check[]; can_enable: boolean; enable_job: EnableJob | null;
};

const protectorLabel: Record<string, string> = {
  tpm: "TPM", tpm_pin: "TPM and PIN", tpm_startup_key: "TPM and startup key", tpm_pin_startup_key: "TPM, PIN, and startup key",
  recovery_password: "Recovery key", external_key: "Startup or recovery key file", password: "Password", sid: "Active Directory account",
  public_key: "Certificate", tpm_network_key: "Network unlock",
};
const typeLabel: Record<string, string> = { os: "Windows", data: "Data", other: "Other" };

function protection(v: Volume): { tone: Tone; label: string } {
  if (v.status === "encryption_in_progress") return { tone: "blue", label: `Encrypting, ${v.percent}%` };
  if (v.status === "decryption_in_progress") return { tone: "yellow", label: `Decrypting, ${v.percent}%` };
  if (v.protection === "on") return { tone: "green", label: "Encrypted" };
  // Windows pre-encrypts some drives and leaves the key unprotected until BitLocker is actually turned on.
  if (v.status === "fully_encrypted" && v.protectors.length === 0) return { tone: "yellow", label: "Encrypted, but not protected yet" };
  if (v.status === "fully_encrypted") return { tone: "yellow", label: "Encrypted, protection suspended" };
  if (v.status === "encryption_paused" || v.status === "decryption_paused") return { tone: "yellow", label: `${sentence(v.status)}, ${v.percent}%` };
  // Turned on with the hardware test: encryption starts after the next restart.
  if (v.status === "fully_decrypted" && v.protectors.includes("tpm")) return { tone: "yellow", label: "Turns on after a restart" };
  return { tone: "gray", label: "Not encrypted" };
}

export default function EncryptionTab() {
  const { device } = useDevice();
  const scope = useScope();
  const agentPolicy = sectionPolicy(useDevicePolicy(device.id).data, "agent");
  const canReveal = useCan("recovery_keys.reveal");
  const { data, error, isLoading } = useQuery({
    queryKey: ["rmm-device-encryption", device.id],
    queryFn: ({ signal }) => api.get<Encryption>(`/rmm/devices/${device.id}/encryption`, {}, signal),
    // Faster while BitLocker is being turned on or a drive is being encrypted (the agent reports every two minutes then).
    // A job that waits in the queue for an offline device is no reason to hurry.
    refetchInterval: (q) => {
      const d = q.state.data;
      const job = d?.enable_job;
      const busy = (job && isJobActive(job.status) && !(job.status === "queued" && !device.online)) || d?.volumes.some((v) => v.status.endsWith("_in_progress"));
      return busy ? 10_000 : 60_000;
    },
  });
  if (error) return <ErrorNote error={error} />;
  if (isLoading || !data) return <Loading />;
  if (!data.reported) {
    return <EmptyState icon={HardDrive} title="Encryption has not been reported yet">The status arrives with the agent's next inventory. Agents older than 0.1.7 do not report it.</EmptyState>;
  }

  const inEscrow = new Set(data.keys.map((k) => k.protector_id));
  const missing = data.volumes.filter((v) => v.recovery_key_ids.some((id) => !inEscrow.has(id)));
  // Windows 11 often encrypts the drive itself and waits for a protector; turning BitLocker on then only protects it.
  const osVolume = data.volumes.find((v) => v.mount_point === data.readiness?.mount_point);
  const encryptedByWindows = osVolume && osVolume.status === "fully_encrypted" && osVolume.protection !== "on" && osVolume.protectors.length === 0
    ? osVolume.method : null;
  return (
    <div className="space-y-4">
      {!data.supported && (
        <Banner tone="yellow" icon={ShieldOff}>BitLocker could not be read on this device{data.reason ? `: ${data.reason}` : "."}</Banner>
      )}
      {data.supported && !data.escrow && (
        <Banner tone="blue" icon={KeyRound}>
          This device's policy does not store recovery keys. Turn on "Store BitLocker recovery keys" under{" "}
          {agentPolicy
            ? <Link className="font-medium underline" to={scope.to(policySection(agentPolicy.id, "agent"))}>Agent and tray in {agentPolicy.name}</Link>
            : "Agent and tray in its policy"}{" "}
          to keep them here.
        </Banner>
      )}
      {data.escrow && missing.length > 0 && (
        <Banner tone="yellow" icon={KeyRound}>A recovery key on {missing.map((v) => v.mount_point).join(", ")} is not stored here yet. It is picked up at the next inventory; use Refresh inventory to collect it now.</Banner>
      )}

      <BitLockerReadiness
        readiness={data.readiness}
        serverChecks={data.server_checks ?? []}
        canEnable={data.can_enable}
        job={data.enable_job}
        osProtected={data.volumes.some((v) => v.volume_type === "os" && v.protection === "on")}
        encryptedByWindows={encryptedByWindows}
      />

      <Card title="Volumes" actions={data.reported_at && <span className="text-[12.5px] text-ink-500">Reported {timeAgo(data.reported_at)}</span>} pad={false}>
        {data.volumes.length === 0 ? (
          <div className="p-4 text-[13.5px] text-ink-500">No volumes reported.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                  <th className="px-4 py-2">Volume</th>
                  <th className="px-4 py-2 whitespace-nowrap">
                    <span className="inline-flex items-center gap-1">
                      Protection
                      <HelpTip>
                        Encrypted: BitLocker protects the volume. Not protected yet: Windows encrypted the drive, but its key stays readable on it
                        until BitLocker is turned on. Protection suspended: the key stays readable until protection resumes, usually after the next
                        restart.
                      </HelpTip>
                    </span>
                  </th>
                  <th className="hidden px-4 py-2 md:table-cell">Method</th>
                  <th className="px-4 py-2 whitespace-nowrap"><span className="inline-flex items-center gap-1">Unlocks with<HelpTip>The key protectors BitLocker accepts to unlock the volume.</HelpTip></span></th>
                  <th className="px-4 py-2 whitespace-nowrap"><span className="inline-flex items-center gap-1">Recovery key<HelpTip>Whether IT-Kajigger holds the volume's recovery key. Keys are stored only when the device's policy turns on storing them.</HelpTip></span></th>
                </tr>
              </thead>
              <tbody>
                {data.volumes.map((v) => {
                  const p = protection(v);
                  const stored = v.recovery_key_ids.filter((id) => inEscrow.has(id)).length;
                  return (
                    <tr key={v.mount_point} className="border-b border-ink-100 last:border-0">
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-2">
                          {v.locked ? <Lock className="size-4 text-amber-600" /> : v.protection === "on" ? <Lock className="size-4 text-emerald-600" /> : <LockOpen className="size-4 text-ink-400" />}
                          <span className="font-medium text-ink-900">{v.mount_point}</span>
                          {v.label && <span className="text-ink-500">{v.label}</span>}
                        </div>
                        <div className="pl-6 text-[12px] text-ink-500">{[typeLabel[v.volume_type] ?? sentence(v.volume_type), v.capacity_gb > 0 && `${v.capacity_gb} GB`, v.locked && "Locked"].filter(Boolean).join(" · ")}</div>
                      </td>
                      <td className="px-4 py-2.5"><Badge tone={p.tone} dot>{p.label}</Badge></td>
                      <td className="hidden px-4 py-2.5 text-ink-700 md:table-cell">{methodLabel[v.method] ?? v.method}</td>
                      <td className="px-4 py-2.5 text-ink-700">{v.protectors.length ? v.protectors.map((x) => protectorLabel[x] ?? sentence(x)).join(", ") : <span className="text-ink-400">Nothing</span>}</td>
                      <td className="px-4 py-2.5">
                        {v.recovery_key_ids.length === 0
                          ? <span className="text-ink-400">{v.protection === "on" ? "None on this volume" : "Not applicable"}</span>
                          : stored === v.recovery_key_ids.length
                            ? <Badge tone="green">Stored</Badge>
                            : <Badge tone="yellow">{stored > 0 ? `${stored} of ${v.recovery_key_ids.length} stored` : "Not stored"}</Badge>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* The table brings its own border; inside the card it should sit flush. */}
      <Card title="Recovery keys" pad={false} className="[&_.overflow-x-auto]:rounded-none [&_.overflow-x-auto]:border-0">
        <RecoveryKeyTable
          keys={data.keys}
          canWrite={canReveal}
          empty={<p className="px-4 py-5 text-center text-[13px] text-ink-500">No recovery keys are stored for this device.</p>}
        />
      </Card>
    </div>
  );
}
