// Overview tab, Compliance card: which security requirements the device meets, the way to fix the ones it does not, and
// excusing it from one.
import { useQueryClient } from "@tanstack/react-query";
import { AlertCircle, CheckCircle2, CircleHelp, CircleMinus, CircleSlash } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge, Button, Card, cx, ErrorNote, Field, Input, Modal, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { CHECK_STATE, CHECK_TAB, checkDetail, deviceComplianceKey, useDeviceCompliance, type CheckState, type DeviceCompliance } from "@/lib/compliance";
import { dayInput, fmtDate } from "@/lib/format";
import { useCanEdit } from "@/lib/scope";
import { Segmented } from "@/pages/automation/shared";
import { useDevice } from "./context";

const ICON: Record<CheckState, { icon: typeof CheckCircle2; color: string }> = {
  pass: { icon: CheckCircle2, color: "text-emerald-500" }, fail: { icon: AlertCircle, color: "text-red-600" }, unknown: { icon: CircleHelp, color: "text-ink-400" },
  excepted: { icon: CircleSlash, color: "text-sky-600" }, not_applicable: { icon: CircleMinus, color: "text-ink-300" },
};
type Check = DeviceCompliance["checks"][number];

function ExcuseDialog({ check, deviceId, deviceName, onClose, onSaved, onConfigurations }: {
  check: Check | null; deviceId: number; deviceName: string; onClose: () => void; onSaved: (d: DeviceCompliance) => void; onConfigurations: () => void;
}) {
  const [reason, setReason] = useState("");
  const [ends, setEnds] = useState<"never" | "date">("never");
  const [until, setUntil] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!check) return;
    setReason((check.exception ?? check.ended_exception)?.reason ?? "");
    setEnds(check.exception?.until ? "date" : "never");
    setUntil(check.exception?.until ?? "");
    setError(null);
  }, [check]);
  const save = async () => {
    if (!check) return;
    if (!reason.trim()) return setError(new Error("Say why the device is excused."));
    if (ends === "date" && until < dayInput(1)) return setError(new Error("Choose a last day after today, or let the excuse never end."));
    setBusy(true);
    setError(null);
    try {
      onSaved(await api.put<DeviceCompliance>(`/rmm/devices/${deviceId}/compliance/${check.id}/exception`, { reason: reason.trim(), until: ends === "date" ? until : null }));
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
        <div>
          <p className="mb-1 text-[13px] font-medium text-ink-700">Ends</p>
          <Segmented<"never" | "date"> label="Ends" value={ends} options={[{ value: "never", label: "Never" }, { value: "date", label: "After a date" }]} onChange={setEnds} />
          {ends === "never" && <p className="mt-1 text-xs text-ink-500">It stays until somebody ends it here.</p>}
        </div>
        {ends === "date" && (
          <Field label="Last day" required hint={until >= dayInput(1) ? `After ${fmtDate(until)} the device shows as not compliant again.` : "The device shows as not compliant again the day after."}>
            <Input type="date" className="w-44" min={dayInput(1)} value={until} onChange={(e) => setUntil(e.target.value)} />
          </Field>
        )}
        {check?.id === "configurations" && (
          <p className="rounded-lg bg-ink-50 px-3 py-2 text-[12.5px] text-ink-700">
            This covers every configuration, also one that fails later. To excuse only what fails now, choose <span className="font-medium">Acknowledge</span> next to it
            on the <button type="button" className="font-medium text-brand-700 hover:underline" onClick={onConfigurations}>Configurations tab</button>.
          </p>
        )}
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
          const ended = open && !c.exception ? c.ended_exception : null;
          const excused = c.excused ?? [];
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
                {ended && (
                  <p className="text-[12.5px] text-amber-800">
                    The excuse{ended.created_by_name ? ` by ${ended.created_by_name}` : ""} ended after {fmtDate(ended.until)}: {ended.reason}
                  </p>
                )}
                {excused.map((x) => (
                  <p key={`${x.configuration_id} ${x.part}`} className="text-[12.5px] text-ink-600">
                    {x.configuration_name}, {x.part}: excused{x.created_by_name ? ` by ${x.created_by_name}` : ""}: {x.reason}
                  </p>
                ))}
                {(open || c.exception || excused.length > 0) && (
                  <p className="mt-0.5 flex flex-wrap gap-x-3">
                    {(open || excused.length > 0) && tab && <button type="button" className={link} onClick={() => goToTab(tab.id)}>Open {tab.label}</button>}
                    {canManage && open && !c.exception && <button type="button" className={link} onClick={() => setExcusing(c)}>{ended ? "Excuse again…" : "Excuse…"}</button>}
                    {canManage && c.exception && <button type="button" className={link} onClick={() => setExcusing(c)}>Change</button>}
                    {canManage && c.exception && <button type="button" className={link} onClick={() => void end(c)}>End exception</button>}
                  </p>
                )}
              </div>
            </li>
          );
        })}
      </ul>
      <ExcuseDialog check={excusing} deviceId={device.id} deviceName={device.hostname} onClose={() => setExcusing(null)} onSaved={saved}
        onConfigurations={() => { setExcusing(null); goToTab("configurations"); }} />
    </Card>
  );
}
