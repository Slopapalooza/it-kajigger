// Failed Chocolatey installs, uninstalls, and replacements: a package's last try on a device that failed, with the
// reason. On a device's Software tab each one is a red row in the list (SoftwareTab); Software inventory (one client
// or all) has a banner and a review dialog, instead of an alert per device.
import { ArrowUpCircle, Eraser, PackageX, RotateCw } from "lucide-react";
import { useEffect, useState } from "react";
import { SoftwareIcon } from "@/components/SoftwareIcon";
import { Button, Checkbox, Modal, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { plural } from "@/lib/format";
import { useInvalidate, useScope } from "@/lib/scope";
import { deviceAction, type ActionResult } from "./actions";
import { useAll } from "./lists";
import { Ago, Banner, DeviceLink } from "./parts";

export type SoftwareFailure = {
  device_id: number; device_name: string; client_id: number; client_name: string; online: boolean;
  action: "install" | "uninstall" | "replace"; package: string; version: string | null; name: string; reason: string;
  failed_at: string; job_id: number; source: string;
  /** A replace: the programs it removed before the install failed. */
  removed?: string[] | null;
  /** Chocolatey's packages on the device are out of step: updating this one fixes it. */
  fix_package?: string | null;
};

export const FAILURES_KEY = "rmm-software-failures";
export const POLICY_RETRY = "A policy tries its packages again every 6 hours on its own.";

/** What failed, as the start of a sentence: "Replace failed: WinSCP 5.11.1 was removed, then installing winscp failed". */
export function failureHeadline(f: SoftwareFailure): string {
  if (f.action === "replace") {
    const removed = f.removed ?? [];
    return removed.length
      ? `Replace failed: ${removed.join(", ")} ${removed.length === 1 ? "was" : "were"} removed, then installing ${f.package} failed`
      : `Replace failed: installing ${f.package} failed`;
  }
  return f.action === "install" ? "Install failed" : "Uninstall failed";
}

/** Tries a failed install, uninstall, or replace again on its device. A replace already removed the old copy, so it installs the package. */
export function retryFailure(f: SoftwareFailure): Promise<ActionResult> {
  return deviceAction(f.device_id, f.action === "uninstall" ? "software_uninstall" : "software_install", { package: f.package, ...(f.version ? { version: f.version } : {}) });
}

/** Updates the package that puts Chocolatey's packages on the device back in step. */
export function fixFailure(f: SoftwareFailure): Promise<ActionResult> {
  return deviceAction(f.device_id, "software_upgrade", { packages: [f.fix_package], all: false });
}

/** Takes a failure off the Software tab and Software inventory; the job stays in the device's job history. */
export function clearFailure(f: SoftwareFailure): Promise<unknown> {
  return api.post(`/rmm/devices/${f.device_id}/software/failures/clear`, { job_id: f.job_id });
}

/** One device's failures, for its Software tab. */
export function useDeviceSoftwareFailures(deviceId: number) {
  return useAll<SoftwareFailure>(FAILURES_KEY, "/rmm/software/failures", { device_id: deviceId }, { refetchInterval: 30_000 });
}

const actionNote = (a: SoftwareFailure["action"]) => (a === "uninstall" ? " (uninstall)" : a === "replace" ? " (replace)" : "");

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
export function SoftwareFailures({ canRun, canClear }: { canRun: boolean; canClear: boolean }) {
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
        {all.slice(0, 4).map((g) => `${g.name}${actionNote(g.action)} on ${plural(g.items.length, "device")}`).join(", ")}
        {all.length > 4 ? `, and ${plural(all.length - 4, "more package")}` : ""}
        {all.length > 1 && <span className="text-amber-800"> ({plural(devices, "device")} in all)</span>}
      </Banner>
      <FailuresDialog open={open} onClose={() => setOpen(false)} groups={all} canRun={canRun} canClear={canClear} />
    </>
  );
}

function FailuresDialog({ open, onClose, groups, canRun, canClear }: { open: boolean; onClose: () => void; groups: Group[]; canRun: boolean; canClear: boolean }) {
  const scope = useScope();
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const key = (f: SoftwareFailure) => `${f.action}:${f.package}:${f.device_id}`;
  const [off, setOff] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState<"retry" | "clear" | null>(null);
  const [fixing, setFixing] = useState<string | null>(null);
  const fix = async (f: SoftwareFailure) => {
    setFixing(key(f));
    try {
      const res = await fixFailure(f);
      toast(res.online ? `Updating ${f.fix_package} on ${f.device_name}. Then try again.` : `${f.device_name} is offline; ${f.fix_package} updates when it reconnects.`);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setFixing(null);
    }
  };
  const pickable = canRun || canClear;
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
  const clear = async () => {
    setBusy("clear");
    let cleared = 0;
    const failed: string[] = [];
    for (const f of picked) {
      try {
        await clearFailure(f);
        cleared++;
      } catch (e) {
        failed.push(`${f.device_name}: ${errorMessage(e)}`);
      }
    }
    setBusy(null);
    invalidate(FAILURES_KEY);
    if (failed.length) toast(`${cleared ? `Cleared ${plural(cleared, "failure")}. ` : ""}Not cleared: ${failed.join(" ")}`, "error");
    else toast(`Cleared ${plural(cleared, "failure")} from the list. The jobs stay in each device's job history.`);
    if (cleared) onClose();
  };
  const submit = async () => {
    setBusy("retry");
    let started = 0;
    const failed = new Map<string, string[]>();
    for (const f of picked) {
      try {
        await retryFailure(f);
        started++;
      } catch (e) {
        const why = errorMessage(e);
        failed.set(why, [...(failed.get(why) ?? []), f.device_name]);
      }
    }
    setBusy(null);
    invalidate(FAILURES_KEY);
    if (failed.size) {
      const reasons = [...failed].map(([why, names]) => `${names.join(", ")}: ${why}`).join(" ");
      toast(`${started ? `Started again on ${plural(started, "device")}. ` : ""}Not started on ${reasons}`, "error");
    } else {
      toast(`Started again on ${plural(started, "device")}. Devices on one network take turns, so the Chocolatey repository does not turn them away; offline devices start when they reconnect.`);
    }
    if (started) onClose();
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title="Failed software installs"
      description={`Trying a replace again only installs the package: the old copy is already removed. ${POLICY_RETRY}`}
      footer={
        <>
          <Button onClick={onClose}>{pickable ? "Cancel" : "Close"}</Button>
          {canClear && (
            <Button icon={Eraser} loading={busy === "clear"} disabled={!picked.length || !!busy} onClick={() => void clear()} title="Takes them off the list; the jobs stay in each device's job history">
              <span className="max-sm:hidden">Clear from the list</span><span className="sm:hidden">Clear</span>
            </Button>
          )}
          {canRun && (
            <Button variant="primary" icon={RotateCw} loading={busy === "retry"} disabled={!picked.length || !!busy} onClick={() => void submit()}>
              Try again<span className="max-sm:hidden"> on {plural(picked.length, "device")}</span>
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
              {g.name}{g.action !== "install" && <span className="font-normal text-ink-500">({g.action})</span>}
              <code className="text-[12px] font-normal text-ink-500">{g.package}</code>
            </h4>
            <div className="overflow-x-auto rounded-lg border border-ink-200">
              {/* Fixed column widths, so the columns line up from one package's table to the next; on a phone it scrolls sideways. */}
              <table className="w-full min-w-[34rem] table-fixed text-left text-[13px]">
                <thead>
                  <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                    {pickable && <th className="w-10 px-3 py-2" />}
                    <th className="w-44 px-3 py-2">Device</th>
                    <th className="w-32 px-3 py-2">Failed</th>
                    <th className="px-3 py-2">Why</th>
                  </tr>
                </thead>
                <tbody>
                  {g.items.map((f) => (
                    <tr key={key(f)} className="border-b border-ink-100 align-top last:border-0">
                      {pickable && (
                        <td className="px-3 py-2">
                          <Checkbox checked={!off.has(key(f))} onChange={(on) => toggle(key(f), on)} />
                        </td>
                      )}
                      <td className="px-3 py-2 break-words">
                        <DeviceLink id={f.device_id} clientId={f.client_id} name={f.device_name} online={f.online} tab="software" />
                        {!scope.clientId && <div className="pl-[18px] text-[12px] text-ink-500">{f.client_name}</div>}
                      </td>
                      <td className="px-3 py-2 text-ink-600"><Ago ts={f.failed_at} /></td>
                      <td className="px-3 py-2 text-ink-700">
                        {f.action === "replace" && <div className="font-medium text-red-700">{failureHeadline(f)}.</div>}
                        {f.reason}
                        {/* Chocolatey refuses everything until its packages are back in step, so trying again alone would fail the same way. */}
                        {canRun && f.fix_package && (
                          <div className="mt-1.5">
                            <Button size="sm" icon={ArrowUpCircle} loading={fixing === key(f)} disabled={!!fixing} onClick={() => void fix(f)}
                              title={`Updates ${f.fix_package}, which puts Chocolatey's packages on this device back in step`}>
                              Update {f.fix_package}
                            </Button>
                          </div>
                        )}
                      </td>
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
