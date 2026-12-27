// Windows updates that fail on this device: the likely cause, how sure that is, and the repairs next to it. The Overview has one
// row per update; the Patching tab shows the same under the update, with what the device found.
import { useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Wrench } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Badge, Button, Menu, Modal, useFeedback } from "@/components/ui";
import { api } from "@/lib/api";
import { fmtBytes, fmtDateTime, plural } from "@/lib/format";
import { useCan } from "@/lib/scope";
import { Segmented } from "@/pages/automation/shared";
import { errorMessage } from "../actions";
import { Ago } from "../parts";
import {
  causeText, confidenceLabel, confidenceTone, failureSummary, mayInstall, repairHelp, repairLabel, repairOutcome, REPAIRS,
  type FailingUpdate, type RepairKey, type UpdateFailures,
} from "../updateFailures";
import { useDevice } from "./context";
import { useDevicePolicy } from "./policy";

export function useUpdateFailures(deviceId: number, enabled: boolean) {
  return useQuery({
    queryKey: ["rmm-device-update-failures", deviceId],
    queryFn: () => api.get<UpdateFailures>(`/rmm/devices/${deviceId}/update-failures`),
    enabled,
    refetchInterval: 15_000,
  });
}

/** The best repair for the cause as a button, the others in a menu. While one runs, a button that opens its job. */
export function RepairButtons({ update, data }: { update: FailingUpdate; data: UpdateFailures }) {
  const { openJob } = useDevice();
  const canRun = useCan("devices.run");
  const [asking, setAsking] = useState<RepairKey | null>(null);
  const active = data.active_repair;
  if (active) {
    if (active.update_id !== update.update_id) return null;
    const text = active.status === "restarting" ? "Waiting for the restart" : `${repairLabel[active.repair]} is running`;
    return active.job_id ? <Button size="sm" onClick={() => openJob(active.job_id!)}>{text}<ChevronRight className="size-3.5" /></Button> : <span className="text-[12.5px] text-ink-500">{text}</span>;
  }
  if (!canRun) return null;
  const blocked = data.repair_blocked;
  const best = update.cause.repairs[0];
  const others = REPAIRS.filter((r) => r !== best);
  return (
    <>
      <span className="inline-flex flex-wrap items-center gap-1.5">
        {best && <Button size="sm" icon={Wrench} disabled={!!blocked} title={blocked || undefined} onClick={() => setAsking(best)}>{repairLabel[best]}</Button>}
        <Menu
          trigger={<Button size="sm" variant={best ? "ghost" : undefined} disabled={!!blocked} title={blocked || undefined}>{best ? "Other repairs" : "Repairs"}<ChevronDown className="size-3.5" /></Button>}
          items={others.map((r) => ({ label: repairLabel[r], onSelect: () => setAsking(r) }))}
        />
      </span>
      {asking && <RepairDialog update={update} repair={asking} onClose={() => setAsking(null)} />}
    </>
  );
}

function RepairDialog({ update, repair, onClose }: { update: FailingUpdate; repair: RepairKey; onClose: () => void }) {
  const { device, openJob, refresh } = useDevice();
  const { toast } = useFeedback();
  const policy = useDevicePolicy(device.id);
  const installs = mayInstall(update);
  const [again, setAgain] = useState<"yes" | "no">("yes");
  const [busy, setBusy] = useState(false);
  const minutes = Number(policy.data?.config?.patching?.reboot?.delay_minutes ?? 15);
  const start = async () => {
    setBusy(true);
    try {
      const res = await api.post<{ job_id: number }>(`/rmm/devices/${device.id}/update-repairs`, { patch_id: update.id, repair, then_install: installs && again === "yes" });
      refresh();
      onClose();
      if (res.job_id) openJob(res.job_id);
    } catch (e) {
      toast(errorMessage(e), "error");
      setBusy(false);
    }
  };
  return (
    <Modal
      open onClose={onClose} title={`${repairLabel[repair]}?`} description={update.title}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={() => void start()}>{repairLabel[repair]}</Button></>}
    >
      <div className="space-y-4 text-sm text-ink-700">
        <p>
          {repairHelp[repair]}
          {repair === "restart" && (minutes > 0 ? ` They are warned ${plural(minutes, "minute")} before, as the device's policy says.` : " The device's policy sets no delay, so it restarts right away.")}
        </p>
        {installs ? (
          <div>
            <p className="mb-1.5 font-medium text-ink-900">Try the update again afterwards?</p>
            <Segmented value={again} onChange={setAgain} label="Try the update again afterwards?" options={[{ value: "yes", label: "Yes" }, { value: "no", label: "No" }]} />
            <p className="mt-1.5 text-[12.5px] text-ink-500">
              {again === "yes" ? "The update installs right after the repair, not in the install window. The device may restart then, as its policy says." : "The install windows go on trying it as before."}
            </p>
          </div>
        ) : <p>The update is not approved, so it does not install afterwards.</p>}
      </div>
    </Modal>
  );
}

/** Cause, what the device found, and what to do. */
function Cause({ update }: { update: FailingUpdate }) {
  return (
    <>
      {causeText(update.cause)}
      {update.repairs_did_not_help && <> <strong className="font-medium text-ink-800">The repairs so far did not help.</strong></>}
    </>
  );
}

/** For the Overview's Health issues: the texts of one row. */
export function failureRow(u: FailingUpdate): { title: string; detail: ReactNode } {
  return {
    title: `${u.title} failed to install`,
    detail: <><Cause update={u} /><span className="mt-0.5 block text-ink-400">{failureSummary(u)}{u.failed_at && <> · <Ago ts={u.failed_at} /></>}</span></>,
  };
}

/** Under an update on the Patching tab. */
export function FailureNote({ update, data }: { update: FailingUpdate; data: UpdateFailures }) {
  const [open, setOpen] = useState(false);
  const { cause, evidence: e } = update;
  const facts: [string, ReactNode][] = [
    ["Error code", update.code],
    ["Last failure", update.failed_at ? fmtDateTime(update.failed_at) : null],
    ["Windows Update turned off", e.service_off && fmtDateTime(e.service_off.at) + (e.service_off.times > 1 ? `, ${e.service_off.times} times in the 7 days up to then` : "")],
    ["Windows Setup ended with", e.setup_result && e.setup_result !== update.code ? e.setup_result : null],
    ["Apps in the way", e.blocking_apps?.join(", ")],
    ["Drivers in the way", e.blocking_drivers?.join(", ")],
    ["Microsoft's safeguard hold", e.hold],
    ["Free disk space", e.free_bytes ? fmtBytes(e.free_bytes) : null],
    ["Restart pending", e.reboot_pending ? "Yes" : null],
    ["SetupDiag", e.setupdiag && [e.setupdiag.failure || e.setupdiag.rule, e.setupdiag.details, e.setupdiag.advice].filter(Boolean).join("\n")],
    ["Not read", e.note],
  ];
  return (
    <div className="mt-1 rounded border border-red-100 bg-red-50/60 px-2.5 py-2 text-[12.5px] text-ink-700">
      <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
        {/* A failed update's own line below counts its tries (failedTriesNote). */}
        <span className="font-medium text-red-800">{update.status !== "failed" ? failureSummary(update) : update.code ? `Error ${update.code}` : "No error code"}</span>
        <Badge tone={confidenceTone[cause.confidence]}>{cause.confidence === "unknown" ? "Cause unknown" : confidenceLabel[cause.confidence]}</Badge>
      </p>
      <p className="mt-1"><Cause update={update} /></p>
      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
        <RepairButtons update={update} data={data} />
        <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)}>
          Details<ChevronDown className={open ? "size-3.5 rotate-180" : "size-3.5"} />
        </Button>
      </div>
      {open && (
        <div className="mt-2 space-y-2 border-t border-red-100 pt-2">
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1">
            {facts.filter(([, v]) => v).map(([k, v]) => <div key={k} className="contents"><dt className="text-ink-500">{k}</dt><dd className="break-words whitespace-pre-line">{v}</dd></div>)}
          </dl>
          {!!e.log?.length && (
            <div>
              <p className="text-ink-500">Last errors in Windows Setup's log. They are not always the cause.</p>
              <pre className="mt-1 max-h-48 overflow-auto rounded bg-white px-2 py-1.5 text-[11.5px] whitespace-pre-wrap text-ink-700">{e.log.join("\n")}</pre>
            </div>
          )}
          {update.repairs.length > 0 && (
            <div>
              <p className="text-ink-500">Repairs in the last 30 days</p>
              <ul className="mt-0.5">
                {update.repairs.map((r) => (
                  <li key={r.id}>{repairLabel[r.repair]}, {r.source === "policy" ? "by the policy" : r.by ? `by ${r.by}` : "by hand"}, <Ago ts={r.created_at} />. {repairOutcome(r)}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
