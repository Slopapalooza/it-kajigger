// Overview tab, Compliance card: which security requirements the device meets, the way to fix the ones it does not, and
// excusing it from one.
import { useQueryClient } from "@tanstack/react-query";
import { AlertCircle, CheckCircle2, CircleHelp, CircleMinus, CircleSlash } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge, Button, Card, cx, ErrorNote, Field, Input, Modal, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { CHECK_STATE, CHECK_TAB, checkDetail, deviceComplianceKey, useDeviceCompliance, type CheckState, type DeviceCompliance } from "@/lib/compliance";
import { fmtDate } from "@/lib/format";
import { useCanEdit } from "@/lib/scope";
import { useDevice } from "./context";

const ICON: Record<CheckState, { icon: typeof CheckCircle2; color: string }> = {
  pass: { icon: CheckCircle2, color: "text-emerald-500" }, fail: { icon: AlertCircle, color: "text-red-600" }, unknown: { icon: CircleHelp, color: "text-ink-400" },
  excepted: { icon: CircleSlash, color: "text-sky-600" }, not_applicable: { icon: CircleMinus, color: "text-ink-300" },
};
type Check = DeviceCompliance["checks"][number];

function ExcuseDialog({ check, deviceId, deviceName, onClose, onSaved }: { check: Check | null; deviceId: number; deviceName: string; onClose: () => void; onSaved: (d: DeviceCompliance) => void }) {
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (check) { setReason(check.exception?.reason ?? ""); setUntil(check.exception?.until ?? ""); setError(null); } }, [check]);
  const save = async () => {
    if (!check) return;
    if (!reason.trim()) return setError(new Error("Say why the device is excused."));
    setBusy(true);
    setError(null);
    try {
      onSaved(await api.put<DeviceCompliance>(`/rmm/devices/${deviceId}/compliance/${check.id}/exception`, { reason: reason.trim(), until: until || null }));
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={!!check} onClose={onClose} size="sm" title={`Excuse ${deviceName} from ${check?.label.toLowerCase() ?? ""}`}
      description="The device counts as compliant without it. The compliance report lists the reason."
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={() => void save()}>Excuse</Button></>}>
      <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <Field label="Reason" required><Input value={reason} maxLength={500} placeholder="Runs the X-ray machine; the vendor does not allow encryption" onChange={(e) => setReason(e.target.value)} /></Field>
        <Field label="Until" hint="The last day it counts. Leave empty for no end."><Input type="date" className="w-44" value={until} onChange={(e) => setUntil(e.target.value)} /></Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

export function ComplianceCard() {
  const { device, goToTab } = useDevice();
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const canManage = useCanEdit("devices.manage");
  const { data } = useDeviceCompliance(device.id, device.os_family === "windows");
  const [excusing, setExcusing] = useState<Check | null>(null);
  if (!data?.checked || !data.state) return null;
  const st = CHECK_STATE[data.state];
  const saved = (d: DeviceCompliance) => {
    qc.setQueryData(deviceComplianceKey(device.id), d);
    void qc.invalidateQueries({ queryKey: ["compliance-summary"] });
  };
  const end = async (c: Check) => {
    if (!(await confirm({ title: `End the exception from ${c.label.toLowerCase()}?`, message: `${device.hostname} counts as not compliant until it meets the requirement.`, confirmLabel: "End exception" }))) return;
    try {
      saved(await api.del<DeviceCompliance>(`/rmm/devices/${device.id}/compliance/${c.id}/exception`));
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const link = "text-[12.5px] font-medium text-brand-700 hover:underline";
  return (
    <Card title="Compliance" pad={false} actions={<Badge tone={st.tone} dot>{st.label}</Badge>}>
      <ul className="divide-y divide-ink-100">
        {data.checks.map((c) => {
          const { icon: Icon, color } = ICON[c.state];
          const tab = CHECK_TAB[c.id];
          // What passes or does not apply needs one line; the rest says what is wrong and what to do about it.
          const quiet = c.state === "pass" || c.state === "not_applicable";
          const open = c.state === "fail" || (c.state === "unknown" && !!c.fix);
          return (
            <li key={c.id} className="flex items-start gap-2.5 px-4 py-2">
              <Icon className={cx("mt-0.5 size-4 shrink-0", color)} role="img" aria-label={CHECK_STATE[c.state].label} />
              <div className="min-w-0 flex-1 text-[13px]">
                <p className={cx("font-medium", quiet ? "text-ink-700" : "text-ink-900")}>
                  {c.label}{!c.counted && <span className="ml-1.5 font-normal text-ink-400">not counted</span>}
                </p>
                <p className="text-[12.5px] text-ink-500">{checkDetail(c)}{open && c.fix ? `. ${c.fix}` : ""}</p>
                {c.exception && (
                  <p className="text-[12.5px] text-ink-600">
                    Excused{c.exception.created_by_name ? ` by ${c.exception.created_by_name}` : ""}{c.exception.until ? ` until ${fmtDate(c.exception.until)}` : ""}: {c.exception.reason}
                  </p>
                )}
                {(open || c.exception) && (
                  <p className="mt-0.5 flex flex-wrap gap-x-3">
                    {open && tab && <button type="button" className={link} onClick={() => goToTab(tab.id)}>Open {tab.label}</button>}
                    {canManage && open && !c.exception && <button type="button" className={link} onClick={() => setExcusing(c)}>Excuse…</button>}
                    {canManage && c.exception && <button type="button" className={link} onClick={() => setExcusing(c)}>Change</button>}
                    {canManage && c.exception && <button type="button" className={link} onClick={() => void end(c)}>End exception</button>}
                  </p>
                )}
              </div>
            </li>
          );
        })}
      </ul>
      <ExcuseDialog check={excusing} deviceId={device.id} deviceName={device.hostname} onClose={() => setExcusing(null)} onSaved={saved} />
    </Card>
  );
}
