// Compliance page: how many devices meet the security requirements, where the others fall short, and the requirements
// themselves. Everything here comes from what the agents already report.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { BarChart3, ClipboardCheck, SlidersHorizontal } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Checkbox, cx, EmptyState, ErrorNote, Field, Input, Loading, Modal, PageHeader, Select, Tooltip, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage } from "@/lib/api";
import {
  CHECK_STATE, CHECK_TAB, checkDetail, requirementDetail, type CheckId, type ComplianceCheck, type ComplianceDevice, type ComplianceSettings, type ComplianceSummary,
} from "@/lib/compliance";
import { fmtDate, plural, timeAgo } from "@/lib/format";
import { useCan, useIsAdmin, useScope } from "@/lib/scope";
import { useParam } from "./lists";
import { Chips, clientColumn, ClientLink, DeviceLink } from "./parts";

/** One check: how many of the devices it is for pass, and the ones that do not as a filter for the table. */
function CheckCard({ c, settings, active, onPick }: { c: ComplianceSummary["checks"][number]; settings: ComplianceSettings; active: boolean; onPick: () => void }) {
  const pass = c.pass ?? 0, fail = c.fail ?? 0, unknown = c.unknown ?? 0, excepted = c.excepted ?? 0;
  const total = pass + fail + unknown + excepted;
  const pct = (n: number) => `${total ? (n / total) * 100 : 0}%`;
  const detail = requirementDetail(c.id, settings);
  return (
    <button type="button" aria-pressed={active} onClick={onPick}
      className={cx("flex flex-col rounded-xl border bg-white p-3.5 text-left shadow-card transition-colors", active ? "border-brand-500 ring-1 ring-brand-500" : "border-ink-200 hover:border-brand-300", !c.counted && "opacity-70")}>
      <span className="flex items-center gap-2 text-sm font-medium text-ink-900">
        <span className="min-w-0 flex-1">{c.label}</span>
        {!c.counted && <Badge tone="gray">Not counted</Badge>}
      </span>
      <span className="mt-0.5 text-[12.5px] leading-snug text-ink-500">{c.requirement}.{detail && ` ${detail}.`}</span>
      <span className="mt-auto block w-full pt-2.5">
        <span className="flex h-1.5 w-full overflow-hidden rounded-full bg-ink-100" aria-hidden>
          <span className="h-full bg-red-500" style={{ width: pct(fail) }} />
          <span className="h-full bg-sky-400" style={{ width: pct(excepted) }} />
          <span className="h-full bg-emerald-500" style={{ width: pct(pass) }} />
        </span>
        <span className="mt-1.5 flex flex-wrap gap-x-2.5 text-[12.5px] text-ink-600 tabular-nums">
          {total === 0 ? <span className="text-ink-400">Applies to no device</span> : (
            <>
              {fail > 0 && <span className="font-medium text-red-700">{fail} not compliant</span>}
              {excepted > 0 && <span className="text-sky-800">{excepted} excused</span>}
              {unknown > 0 && <span>{unknown} not known</span>}
              <span>{pass} of {total} compliant</span>
            </>
          )}
        </span>
      </span>
    </button>
  );
}

/** What a device lacks: every failed check that counts (or the one the table is filtered by), then what is not known. */
function Missing({ d, check, checks }: { d: ComplianceDevice; check: string; checks: ComplianceCheck[] }) {
  const shown = checks.filter((c) => (check ? c.id === check : c.counted && ["fail", "unknown"].includes(d.checks[c.id]?.state ?? "")));
  if (!shown.length) return <span className="text-[13px] text-ink-500">Meets every requirement</span>;
  const order = (c: ComplianceCheck) => (d.checks[c.id]?.state === "fail" ? 0 : 1);
  return (
    <ul className="max-w-2xl min-w-56 space-y-1">
      {[...shown].sort((a, b) => order(a) - order(b)).map((c) => {
        const r = d.checks[c.id];
        if (!r) return null;
        const x = d.exceptions?.[c.id];
        const ended = d.ended_exceptions?.[c.id];
        const tab = CHECK_TAB[c.id];
        return (
          <li key={c.id} className="text-[13px]">
            {r.state === "fail" && tab
              ? <Link to={`/c/${d.client_id}/devices/${d.device_id}?tab=${tab.id}`} className="font-medium text-red-700 hover:underline">{c.label}</Link>
              : <span className={cx("font-medium", r.state === "fail" ? "text-red-700" : "text-ink-600")}>{c.label}</span>}
            <span className="text-ink-600">: {checkDetail(r)}{r.state === "unknown" && r.fix ? `. ${r.fix}` : ""}</span>
            {x && r.state === "excepted" && <span className="block text-[12.5px] text-ink-500">Excused{x.until ? ` until ${fmtDate(x.until)}` : ""}: {x.reason}</span>}
            {r.excused?.map((e) => <span key={`${e.configuration_id} ${e.part}`} className="block text-[12.5px] text-ink-500">Excused for {e.configuration_name}, {e.part}: {e.reason}</span>)}
            {ended && !x && ["fail", "unknown"].includes(r.state) && (
              <Link to={`/c/${d.client_id}/devices/${d.device_id}`} className="block text-[12.5px] text-amber-800 hover:underline">The excuse ended after {fmtDate(ended.until)}: {ended.reason}</Link>
            )}
          </li>
        );
      })}
    </ul>
  );
}

const NUMBERS: { key: "update_days" | "signature_days" | "stale_days"; label: string; hint: string; max: number }[] = [
  { key: "update_days", label: "Days a critical or important update may be missing", hint: "Counted from the day the device first reported it. A new monthly update that replaces one goes on counting.", max: 365 },
  { key: "signature_days", label: "Days old Microsoft Defender's definitions may be", hint: "Other antivirus products only need to be on.", max: 90 },
  { key: "stale_days", label: "Days a device's report counts", hint: "A device that was offline for longer is listed as not known.", max: 365 },
];

function RequirementsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const { data, error: loadError } = useQuery({
    queryKey: ["compliance-settings"], queryFn: () => api.get<{ settings: ComplianceSettings; defaults: ComplianceSettings; checks: ComplianceCheck[] }>("/rmm/compliance/settings"), enabled: open,
  });
  const [checks, setChecks] = useState<Record<string, boolean>>({});
  const [scope, setScope] = useState<ComplianceSettings["encryption_for"]>("workstations");
  const [days, setDays] = useState({ update_days: "", signature_days: "", stale_days: "" });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const fill = (s: ComplianceSettings) => {
    setChecks({ ...s.checks });
    setScope(s.encryption_for);
    setDays({ update_days: String(s.update_days), signature_days: String(s.signature_days), stale_days: String(s.stale_days) });
  };
  useEffect(() => { if (open && data) { fill(data.settings); setError(null); } }, [open, data]);
  const save = async () => {
    for (const n of NUMBERS) {
      const v = Number(days[n.key]);
      if (!Number.isInteger(v) || v < 1 || v > n.max) return setError(new Error(`${n.label}: enter a whole number from 1 to ${n.max}.`));
    }
    if (!Object.values(checks).some(Boolean)) return setError(new Error("Choose at least one requirement."));
    setSaving(true);
    setError(null);
    try {
      await api.put("/rmm/compliance/settings", {
        checks, encryption_for: scope, update_days: Number(days.update_days), signature_days: Number(days.signature_days), stale_days: Number(days.stale_days),
      });
      for (const k of ["compliance-settings", "compliance-summary", "list", "rmm-device-compliance"]) void qc.invalidateQueries({ queryKey: [k] });
      toast("Requirements saved. Devices are judged by them right away.");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setSaving(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title="Compliance requirements" description="What a device must have to be compliant, for every client."
      footer={
        <>
          {data && <Button variant="ghost" className="mr-auto" onClick={() => fill(data.defaults)}>Use the defaults</Button>}
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={saving} disabled={!data} onClick={() => void save()}>Save</Button>
        </>
      }>
      {loadError ? <ErrorNote error={loadError} /> : !data ? <Loading /> : (
        <div className="space-y-5">
          <fieldset>
            <legend className="mb-1.5 text-[13px] font-medium text-ink-700">A compliant device passes</legend>
            <ul className="space-y-2.5">
              {data.checks.map((c) => (
                <li key={c.id}>
                  <Checkbox checked={!!checks[c.id]} onChange={(on) => setChecks((x) => ({ ...x, [c.id]: on }))}
                    label={<span className="min-w-0">{c.label}<span className="block text-[12.5px] text-ink-500">{c.requirement}</span></span>} />
                </li>
              ))}
            </ul>
          </fieldset>
          <Field label="Drives must be encrypted on">
            <Select value={scope} onChange={(e) => setScope(e.target.value as ComplianceSettings["encryption_for"])}>
              <option value="laptops">Laptops and tablets</option>
              <option value="workstations">Laptops, tablets, and desktops</option>
              <option value="all">Every device, servers and virtual machines too</option>
            </Select>
          </Field>
          {NUMBERS.map((n) => (
            <Field key={n.key} label={n.label} hint={n.hint}>
              <Input type="number" min={1} max={n.max} className="w-28" value={days[n.key]} onChange={(e) => setDays((x) => ({ ...x, [n.key]: e.target.value }))} />
            </Field>
          ))}
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}

export default function CompliancePage() {
  const scope = useScope();
  const isAdmin = useIsAdmin();
  const canReport = useCan("reports.view");
  const [check, setCheck] = useParam("check");
  const [state, setState] = useParam("state", "fail");
  const [editing, setEditing] = useState(false);
  const { data: s, error, isLoading } = useQuery({
    queryKey: ["compliance-summary", scope.clientId ?? 0], queryFn: ({ signal }) => api.get<ComplianceSummary>("/rmm/compliance/summary", scope.query, signal), refetchInterval: 60_000,
  });
  const list = useList<ComplianceDevice>("/rmm/compliance/devices", { ...scope.query, state: state === "all" ? "" : state, check }, { pageSize: 25, refetchInterval: 60_000 });
  const picked = s?.checks.find((c) => c.id === check);
  const n = s?.devices;
  const count = (k: "pass" | "fail" | "unknown") => (picked ? picked[k] ?? 0 : n?.[k]);
  // "Excused" is a state of one check, not of a device.
  const pick = (id: CheckId) => { if (check === id) { setCheck(""); if (state === "excepted") setState("fail"); } else setCheck(id); };
  const columns: Column<ComplianceDevice>[] = [
    {
      key: "device_name", header: "Device",
      cell: (d) => (
        <div className="min-w-0">
          <DeviceLink id={d.device_id} clientId={d.client_id} name={d.device_name} online={d.online} />
          <div className="pl-[18px] text-[12px] text-ink-500">{[d.os_name, !d.online && d.last_seen_at && `seen ${timeAgo(d.last_seen_at)}`].filter(Boolean).join(" · ")}</div>
          {!scope.clientId && <div className="pl-[18px] text-[12px] whitespace-nowrap text-ink-500 min-[1600px]:hidden">{d.client_name}</div>}
        </div>
      ),
    },
    ...(scope.clientId ? [] : [{ key: "client_name", header: "Client", className: clientColumn, cell: (d: ComplianceDevice) => <ClientLink id={d.client_id} name={d.client_name} /> } satisfies Column<ComplianceDevice>]),
    {
      key: "state", header: "State", className: "hidden sm:table-cell",
      cell: (d) => { const st = CHECK_STATE[check ? d.checks[check]?.state ?? "unknown" : d.state]; return <span className="whitespace-nowrap"><Badge tone={st.tone} dot>{st.label}</Badge></span>; },
    },
    { key: "missing", header: picked ? picked.label : "What is missing", cell: (d) => <Missing d={d} check={check} checks={s?.checks ?? []} /> },
  ];
  return (
    <>
      <PageHeader icon={ClipboardCheck} title="Compliance"
        subtitle={<><ScopeNote />{n && n.total > 0 && <span className="tabular-nums">{n.pass} of {plural(n.total, "Windows device")} compliant</span>}</>}
        actions={
          <>
            {canReport && <Link to={scope.to("/reports/compliance")}><Button icon={BarChart3}>Report</Button></Link>}
            {isAdmin && <Button icon={SlidersHorizontal} onClick={() => setEditing(true)}>Requirements</Button>}
          </>
        } />
      {error ? <ErrorNote error={error} /> : isLoading || !s ? <Loading /> : n!.total === 0 ? (
        <EmptyState icon={ClipboardCheck} title="No devices to check">Compliance covers approved Windows devices. They show up here once their agent reports.</EmptyState>
      ) : (
        <>
          <div className="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-3" role="group" aria-label="Requirements">
            {s.checks.map((c) => <CheckCard key={c.id} c={c} settings={s.settings} active={check === c.id} onPick={() => pick(c.id)} />)}
          </div>
          <DataTable
            columns={columns} list={list} rowKey={(d) => d.device_id} searchPlaceholder={scope.clientId ? "Device…" : "Device or client…"}
            toolbar={
              <>
                <Chips value={state} onChange={setState} options={[
                  { id: "fail", label: "Not compliant", count: count("fail"), tone: "red" },
                  { id: "unknown", label: "Not known", count: count("unknown") },
                  ...(picked ? [{ id: "excepted", label: "Excused", count: picked.excepted ?? 0 }] : []),
                  { id: "pass", label: "Compliant", count: count("pass") },
                  { id: "all", label: "All" },
                ]} />
                {picked && (
                  <Tooltip content="Show every requirement again">
                    <button type="button" onClick={() => pick(picked.id)} className="text-[13px] font-medium text-brand-700 hover:underline">Only {picked.label.toLowerCase()} · Clear</button>
                  </Tooltip>
                )}
              </>
            }
            empty={
              <EmptyState icon={ClipboardCheck} title={state === "fail" && !list.q ? "Every device passes" : "No devices match"}>
                {state === "fail" && !list.q
                  ? count("unknown") ? `${plural(count("unknown") ?? 0, "device")} did not report enough to tell.` : "Nothing is missing."
                  : "Try another state or search."}
              </EmptyState>
            }
          />
        </>
      )}
      {isAdmin && <RequirementsDialog open={editing} onClose={() => setEditing(false)} />}
    </>
  );
}
