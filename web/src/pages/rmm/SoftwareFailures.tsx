// Failed Chocolatey installs and uninstalls: a package's last try on a device that failed, with the reason. Listed on a
// device's Software tab and in Software inventory (one client or all), instead of an alert per device.
import { PackageX, RotateCw } from "lucide-react";
import { useEffect, useState } from "react";
import { SoftwareIcon } from "@/components/SoftwareIcon";
import { Button, Checkbox, Modal, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { plural } from "@/lib/format";
import { useInvalidate, useScope } from "@/lib/scope";
import { deviceAction, type ActionResult } from "./actions";
import { useAll } from "./lists";
import { Ago, Banner, DeviceLink } from "./parts";

export type SoftwareFailure = {
  device_id: number; device_name: string; client_id: number; client_name: string; online: boolean;
  action: "install" | "uninstall"; package: string; version: string | null; name: string; reason: string;
  failed_at: string; job_id: number; source: string;
};

const FAILURES_KEY = "rmm-software-failures";
export const POLICY_RETRY = "A policy tries its packages again every 6 hours on its own.";

const failedVerb = (f: SoftwareFailure) => (f.action === "install" ? "failed to install" : "failed to uninstall");

/** Tries a failed install or uninstall again on its device. */
function retry(f: SoftwareFailure): Promise<ActionResult> {
  return deviceAction(f.device_id, f.action === "install" ? "software_install" : "software_uninstall", { package: f.package, ...(f.version ? { version: f.version } : {}) });
}

/** One device's failures, above its Software tab's list. */
export function DeviceSoftwareFailures({ deviceId, canRun, onStarted, openJob }: {
  deviceId: number; canRun: boolean; onStarted: (r: ActionResult) => void; openJob: (jobId: number) => void;
}) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const failures = useAll<SoftwareFailure>(FAILURES_KEY, "/rmm/software/failures", { device_id: deviceId }, { refetchInterval: 30_000 });
  const [busy, setBusy] = useState<string | null>(null);
  const items = failures.data ?? [];
  if (!items.length) return null;
  const again = async (f: SoftwareFailure) => {
    setBusy(f.package + f.action);
    try {
      onStarted(await retry(f));
      invalidate(FAILURES_KEY);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  return (
    <Banner tone="yellow" icon={PackageX}>
      <div className="space-y-1.5">
        {items.map((f) => (
          <div key={f.package + f.action} className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
            <span><span className="font-medium">{f.name}</span> {failedVerb(f)} <Ago ts={f.failed_at} />: {f.reason}</span>
            <span className="inline-flex gap-1.5">
              <Button size="sm" variant="ghost" onClick={() => openJob(f.job_id)}>Job</Button>
              {canRun && <Button size="sm" icon={RotateCw} loading={busy === f.package + f.action} onClick={() => void again(f)}>Try again</Button>}
            </span>
          </div>
        ))}
        {items.some((f) => f.source === "policy") && <div className="text-[12px] text-amber-800">{POLICY_RETRY}</div>}
      </div>
    </Banner>
  );
}

type Group = { key: string; name: string; package: string; action: SoftwareFailure["action"]; items: SoftwareFailure[] };

function groups(items: SoftwareFailure[]): Group[] {
  const by = new Map<string, Group>();
  for (const f of items) {
    const key = `${f.action}:${f.package}`;
    const g = by.get(key) ?? { key, name: f.name, package: f.package, action: f.action, items: [] };
    g.items.push(f);
    by.set(key, g);
  }
  return [...by.values()].sort((a, b) => b.items.length - a.items.length || a.name.localeCompare(b.name));
}

/** Failures across the devices in scope, as a banner above Software inventory, with Try again on several devices. */
export function SoftwareFailures({ canRun }: { canRun: boolean }) {
  const scope = useScope();
  const failures = useAll<SoftwareFailure>(FAILURES_KEY, "/rmm/software/failures", { ...scope.query }, { refetchInterval: 60_000 });
  const [open, setOpen] = useState(false);
  const all = groups(failures.data ?? []);
  if (!all.length) return null;
  const devices = new Set((failures.data ?? []).map((f) => f.device_id)).size;
  return (
    <>
      <Banner tone="yellow" icon={PackageX} action={<Button size="sm" onClick={() => setOpen(true)}>Review</Button>}>
        <span className="font-medium">Failed software installs:</span>{" "}
        {all.slice(0, 4).map((g) => `${g.name}${g.action === "uninstall" ? " (uninstall)" : ""} on ${plural(g.items.length, "device")}`).join(", ")}
        {all.length > 4 ? `, and ${plural(all.length - 4, "more package")}` : ""}
        {all.length > 1 && <span className="text-amber-800"> ({plural(devices, "device")} in all)</span>}
      </Banner>
      <FailuresDialog open={open} onClose={() => setOpen(false)} groups={all} canRun={canRun} />
    </>
  );
}

function FailuresDialog({ open, onClose, groups, canRun }: { open: boolean; onClose: () => void; groups: Group[]; canRun: boolean }) {
  const scope = useScope();
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const key = (f: SoftwareFailure) => `${f.action}:${f.package}:${f.device_id}`;
  const [off, setOff] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (open) setOff(new Set());
  }, [open]);
  const picked = groups.flatMap((g) => g.items).filter((f) => !off.has(key(f)));
  const toggle = (k: string, on: boolean) => setOff((s) => {
    const next = new Set(s);
    if (on) next.delete(k);
    else next.add(k);
    return next;
  });
  const submit = async () => {
    setBusy(true);
    let started = 0;
    const failed = new Map<string, string[]>();
    for (const f of picked) {
      try {
        await retry(f);
        started++;
      } catch (e) {
        const why = errorMessage(e);
        failed.set(why, [...(failed.get(why) ?? []), f.device_name]);
      }
    }
    setBusy(false);
    invalidate(FAILURES_KEY);
    if (failed.size) {
      const reasons = [...failed].map(([why, names]) => `${names.join(", ")}: ${why}`).join(" ");
      toast(`${started ? `Started again on ${plural(started, "device")}. ` : ""}Not started on ${reasons}`, "error");
    } else {
      toast(`Started again on ${plural(started, "device")}. Devices on the same network take turns, so the Chocolatey repository does not turn them away; offline devices start when they reconnect.`);
    }
    if (started) onClose();
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title="Failed software installs"
      description={`Each package's last try on these devices failed. ${POLICY_RETRY}`}
      footer={
        <>
          <Button onClick={onClose}>{canRun ? "Cancel" : "Close"}</Button>
          {canRun && (
            <Button variant="primary" icon={RotateCw} loading={busy} disabled={!picked.length} onClick={() => void submit()}>
              Try again on {plural(picked.length, "device")}
            </Button>
          )}
        </>
      }
    >
      <div className="space-y-4">
        {groups.map((g) => (
          <div key={g.key}>
            <h4 className="mb-1.5 flex items-center gap-2 text-[13.5px] font-medium text-ink-900">
              <SoftwareIcon name={g.name} packageId={g.package} className="size-4" />
              {g.name}{g.action === "uninstall" && <span className="font-normal text-ink-500">(uninstall)</span>}
              <code className="text-[12px] font-normal text-ink-500">{g.package}</code>
            </h4>
            <div className="overflow-hidden rounded-lg border border-ink-200">
              <table className="w-full text-left text-[13px]">
                <thead>
                  <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                    {canRun && <th className="w-8 px-3 py-2" />}
                    <th className="px-3 py-2">Device</th>
                    <th className="px-3 py-2">Failed</th>
                    <th className="px-3 py-2">Why</th>
                  </tr>
                </thead>
                <tbody>
                  {g.items.map((f) => (
                    <tr key={key(f)} className="border-b border-ink-100 align-top last:border-0">
                      {canRun && (
                        <td className="px-3 py-2">
                          <Checkbox checked={!off.has(key(f))} onChange={(on) => toggle(key(f), on)} />
                        </td>
                      )}
                      <td className="px-3 py-2">
                        <DeviceLink id={f.device_id} clientId={f.client_id} name={f.device_name} online={f.online} tab="software" />
                        {!scope.clientId && <div className="pl-[18px] text-[12px] text-ink-500">{f.client_name}</div>}
                      </td>
                      <td className="px-3 py-2 text-ink-600"><Ago ts={f.failed_at} /></td>
                      <td className="px-3 py-2 text-ink-700">{f.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ))}
      </div>
    </Modal>
  );
}
