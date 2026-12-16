// Replace with Chocolatey: remove other installs of an app, then install (or reinstall) its Chocolatey package. Used by
// a device's Software tab (one device) and the Software inventory page (every device with the app installed twice).
import { Copy, Replace } from "lucide-react";
import { useEffect, useState } from "react";
import { SoftwareIcon } from "@/components/SoftwareIcon";
import { Button, Checkbox, ErrorNote, HelpTip, Loading, Modal, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { plural } from "@/lib/format";
import { useInvalidate, useScope } from "@/lib/scope";
import { useAll } from "./lists";
import { Banner, DeviceLink } from "./parts";

/** An installed program, named as the inventory reported it. */
export type Program = { name: string; version: string | null };
export type ReplacePlan = { package: string; remove: Program[]; force: boolean };

export const programLabel = (p: Program) => (p.version ? `${p.name} ${p.version}` : p.name);
const programKey = (p: Program) => `${p.name}\u0000${p.version ?? ""}`;

/** Whether a program's version is its package's, as far as the shorter goes ("26.06" is 26.6.0; "26.8.3.1" is 26.8.3). */
export function sameVersion(program: string | null, pkg: string | null): boolean {
  const parts = (v: string | null) => {
    const out = (v ?? "").split(/\D+/).filter(Boolean).map(Number);
    while (out.length && out[out.length - 1] === 0) out.pop();
    return out;
  };
  const a = parts(program), b = parts(pkg);
  if (!a.length || !b.length) return false;
  const n = Math.min(a.length, b.length);
  return a.slice(0, n).every((x, i) => x === b[i]);
}

export const REPLACE_HELP =
  "Removes the other installs with their own uninstallers, then installs the Chocolatey package, so the app is installed once and Chocolatey keeps it up to date.";

type Started = { job_id: number; online: boolean };

export function replaceOnDevice(deviceId: number, pkg: string, remove: Program[]) {
  return api.post<Started>(`/rmm/devices/${deviceId}/software/replace`, { package: pkg, remove });
}

/** What happens, in words, for a plan. */
function PlanText({ plan }: { plan: Pick<ReplacePlan, "package" | "force"> }) {
  return (
    <p className="text-[13px] text-ink-600">
      {plan.force
        ? <>Then the Chocolatey package <code>{plan.package}</code> is installed again with its dependencies, so files a removed program shared with it are back.</>
        : <>Then the Chocolatey package <code>{plan.package}</code> is installed.</>}
      {" "}A program installed for one user only, or without a silent uninstaller, stays, and the job says which. The device may need a restart afterwards.
    </p>
  );
}

/** Replace on one device: pick which of the plan's programs go. */
export function ReplaceDialog({ deviceId, deviceName, plan, onClose, onStarted }: {
  deviceId: number; deviceName: string; plan: ReplacePlan | null; onClose: () => void; onStarted: (s: Started) => void;
}) {
  const { toast } = useFeedback();
  const [keep, setKeep] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  useEffect(() => setKeep(new Set()), [plan]);
  if (!plan) return <Modal open={false} onClose={onClose} title=""><span /></Modal>;
  const remove = plan.remove.filter((p) => !keep.has(programKey(p)));
  const submit = async () => {
    setBusy(true);
    try {
      onStarted(await replaceOnDevice(deviceId, plan.package, remove));
      onClose();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title="Replace with Chocolatey"
      description={deviceName}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="danger" icon={Replace} loading={busy} disabled={!remove.length} onClick={() => void submit()}>Replace</Button>
        </>
      }
    >
      <div className="space-y-3">
        <p className="text-[13px] text-ink-700">Remove {plan.remove.length === 1 ? "this program" : "these programs"} with {plan.remove.length === 1 ? "its own uninstaller" : "their own uninstallers"}:</p>
        <div className="space-y-1.5 rounded-lg border border-ink-200 px-3 py-2.5">
          {plan.remove.map((p) => (
            <div key={programKey(p)}>
              <Checkbox
                checked={!keep.has(programKey(p))}
                onChange={(on) => setKeep((k) => {
                  const next = new Set(k);
                  if (on) next.delete(programKey(p));
                  else next.add(programKey(p));
                  return next;
                })}
                label={<span className="tabular-nums">{programLabel(p)}</span>}
              />
            </div>
          ))}
        </div>
        <PlanText plan={plan} />
      </div>
    </Modal>
  );
}

type DuplicateDevice = { device_id: number; name: string; client_id: number; client_name: string; online: boolean; keep: Program; managed: boolean; replace: ReplacePlan };
type Duplicate = { package: string; name: string; icon_hash: string | null; devices: DuplicateDevice[] };

/** Apps installed more than once on some devices, as a banner above the Software inventory, with Replace on all of them. */
export function DuplicateInstalls() {
  const scope = useScope();
  const dups = useAll<Duplicate>("rmm-software-duplicates", "/rmm/software/duplicates", { ...scope.query }, { refetchInterval: 60_000 });
  const [open, setOpen] = useState(false);
  const items = dups.data ?? [];
  if (!items.length) return null;
  const devices = new Set(items.flatMap((d) => d.devices.map((x) => x.device_id))).size;
  return (
    <>
      <Banner
        tone="yellow"
        icon={Copy}
        action={<Button size="sm" onClick={() => setOpen(true)}>Review</Button>}
      >
        <span className="font-medium">Installed more than once:</span>
        <HelpTip className="mx-1">Several copies of one app on a device, such as an old version left next to a new one. Replace with Chocolatey removes them and installs the app once, as a Chocolatey package that stays up to date.</HelpTip>
        {items.slice(0, 4).map((d) => `${d.name} on ${plural(d.devices.length, "device")}`).join(", ")}
        {items.length > 4 ? `, and ${plural(items.length - 4, "more app")}` : ""}
        {items.length > 1 && <span className="text-amber-800"> ({plural(devices, "device")} in all)</span>}
      </Banner>
      <DuplicatesDialog open={open} onClose={() => setOpen(false)} items={items} loading={dups.isLoading} error={dups.error} />
    </>
  );
}

function DuplicatesDialog({ open, onClose, items, loading, error }: { open: boolean; onClose: () => void; items: Duplicate[]; loading: boolean; error: unknown }) {
  const scope = useScope();
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const key = (pkg: string, id: number) => `${pkg}:${id}`;
  const [off, setOff] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (open) setOff(new Set());
  }, [open]);
  const picked = items.flatMap((d) => d.devices.filter((x) => !off.has(key(d.package, x.device_id))).map((x) => ({ dup: d, dev: x })));
  const toggle = (k: string, on: boolean) => setOff((s) => {
    const next = new Set(s);
    if (on) next.delete(k);
    else next.add(k);
    return next;
  });
  const submit = async () => {
    setBusy(true);
    let started = 0;
    // Devices that refused, by reason, so one reason shared by many devices is said once.
    const failed = new Map<string, string[]>();
    for (const { dup, dev } of picked) {
      try {
        await replaceOnDevice(dev.device_id, dup.package, dev.replace.remove);
        started++;
      } catch (e) {
        const why = errorMessage(e);
        failed.set(why, [...(failed.get(why) ?? []), dev.name]);
      }
    }
    setBusy(false);
    invalidate("rmm-software-duplicates");
    if (failed.size) {
      const reasons = [...failed].map(([why, names]) => `${names.join(", ")}: ${why}`).join(" ");
      toast(`${started ? `Replace started on ${plural(started, "device")}. ` : ""}Not started on ${reasons}`, "error");
    } else {
      toast(`Replace started on ${plural(started, "device")}. Devices on one network take turns, so the Chocolatey repository does not turn them away; offline devices start when they reconnect.`);
    }
    if (started) onClose();
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title="Replace with Chocolatey"
      description={REPLACE_HELP}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="danger" icon={Replace} loading={busy} disabled={!picked.length} onClick={() => void submit()}>
            Replace on {plural(picked.length, "device")}
          </Button>
        </>
      }
    >
      {error ? <ErrorNote error={error} /> : loading ? <Loading /> : (
        <div className="space-y-4">
          {items.map((d) => (
            <div key={d.package}>
              <h4 className="mb-1.5 flex items-center gap-2 text-[13.5px] font-medium text-ink-900">
                <SoftwareIcon name={d.name} packageId={d.package} iconHash={d.icon_hash} className="size-4" />
                {d.name}<code className="text-[12px] font-normal text-ink-500">{d.package}</code>
              </h4>
              <div className="overflow-x-auto rounded-lg border border-ink-200">
                {/* Fixed column widths, so the columns line up from one app's table to the next; on a phone it scrolls sideways. */}
                <table className="w-full min-w-[34rem] table-fixed text-left text-[13px]">
                  <thead>
                    <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                      <th className="w-10 px-3 py-2" />
                      <th className="w-44 px-3 py-2">Device</th>
                      <th className="px-3 py-2">Removed</th>
                      <th className="px-3 py-2">Then</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.devices.map((x) => (
                      <tr key={x.device_id} className="border-b border-ink-100 align-top last:border-0">
                        <td className="px-3 py-2">
                          <Checkbox checked={!off.has(key(d.package, x.device_id))} onChange={(on) => toggle(key(d.package, x.device_id), on)} />
                        </td>
                        <td className="px-3 py-2">
                          <DeviceLink id={x.device_id} clientId={x.client_id} name={x.name} online={x.online} tab="software" />
                          {!scope.clientId && <div className="pl-[18px] text-[12px] text-ink-500">{x.client_name}</div>}
                        </td>
                        <td className="px-3 py-2 tabular-nums">{x.replace.remove.map(programLabel).join(", ")}</td>
                        <td className="px-3 py-2 text-ink-600">{x.replace.force ? <>Install <code>{d.package}</code> again; keeps {programLabel(x.keep)}</> : <>Install <code>{d.package}</code></>}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
          <p className="text-[13px] text-ink-600">
            Where the package is installed already, it is installed again with its dependencies, so files a removed program shared with it are
            back. A program installed for one user only, or without a silent uninstaller, stays, and the job says which.
          </p>
        </div>
      )}
    </Modal>
  );
}
