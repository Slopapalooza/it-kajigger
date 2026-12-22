// Antivirus: protection status of every device (with "Turn on" for protections that are off), and the threats antivirus
// has found across the fleet.
import { useQuery } from "@tanstack/react-query";
import { Info, Lock, Power, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { JobDrawer } from "@/components/jobs";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, cx, EmptyState, PageHeader, Tooltip, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, type List } from "@/lib/api";
import {
  DEFENDER_SILENT, defenderInactive, knownProductNote, lockSource, otherProductProblems, overdueReport, protectionStates, showDefender, TAMPER_GUIDANCE,
  type AvFeature,
} from "@/lib/antivirus";
import { defenderSilent, protectionState } from "@/lib/antivirusFacts";
import { fmtDateTime, plural } from "@/lib/format";
import { useCan, useInvalidate, useScope } from "@/lib/scope";
import { bulkAction, deviceAction, errorMessage } from "./actions";
import { BulkResultDialog, LockdownDialog, type BulkOutcome } from "./dialogs";
import { useParam } from "./lists";
import { Ago, Chips, clientColumn, ClientLink, dash, definitionsTone, DeviceWithClient, fmtAgeDays, LockdownBadge, TabBar } from "./parts";
import { ThreatsTable } from "./ThreatsTable";
import type { AvRow, Threat } from "./types";

/** Shown in their own column, with a button, rather than in the problem line under the device name. */
const PROTECTION_PROBLEMS = new Set(["Real-time protection is off", "Tamper protection is off"]);

const usesDefender = (r: AvRow) => showDefender(r.status, r.defender_managed);

/** The antivirus products other than Defender that are on, for devices that do not use Defender. */
const activeOthers = (r: AvRow) => (r.other_products ?? []).filter((o) => o.enabled !== false);

/** Why the row's stored state does not count, or null. */
const overdue: (r: AvRow) => string | null = overdueReport;

/** What is wrong with a device's protection, most serious first. Empty when everything is fine. */
function problems(r: AvRow): string[] {
  const s = r.status;
  const out: string[] = [];
  if (r.active_threats > 0) out.push(`${r.active_threats} active ${r.active_threats === 1 ? "threat" : "threats"}`);
  if (r.av_known_product) return out;
  const old = overdue(r);
  if (old) return [...out, old];
  if (!s && defenderSilent(r.status_error, r.other_products)) return [...out, DEFENDER_SILENT];
  if (!s && !r.other_products?.length) return [...out, "No status reported"];
  if (!usesDefender(r)) return [...out, ...otherProductProblems(r.other_products)];
  if (!s) return out;
  if (s.realtime_enabled === false) out.push("Real-time protection is off");
  if (s.antivirus_enabled === false) out.push("Antivirus is disabled");
  if (s.am_service_enabled === false) out.push("Antimalware service is stopped");
  if ((s.signature_age_days ?? 0) > 7) out.push("Definitions are out of date");
  if (s.tamper_protected === false) out.push("Tamper protection is off");
  return out;
}

/** The protections that are off on one device, each with "Turn on" when the agent can change it. */
function OffProtections({ row, onTurnOn }: { row: AvRow; onTurnOn: ((features: AvFeature[]) => void) | null }) {
  if (!row.status || row.av_report_overdue || row.av_known_product || !usesDefender(row)) return dash;
  const inactive = defenderInactive(row.status, row.other_products);
  if (inactive) {
    return (
      <Tooltip content={inactive}>
        <span className="inline-flex items-center gap-1 text-[12.5px] whitespace-nowrap text-amber-800">Defender not active <Info className="size-3.5" /></span>
      </Tooltip>
    );
  }
  const off = protectionStates(row.status, row.preferences, row.policy_locks).filter((s) => s.on === false);
  const tamperOff = row.status.tamper_protected === false;
  if (off.length === 0 && !tamperOff) return <span className="text-ink-400">None</span>;
  return (
    <div className="flex max-w-[26rem] min-w-56 flex-wrap items-center gap-1.5" data-noclick>
      {off.map((s) => (
        <span key={s.id} className="inline-flex items-center gap-0.5 rounded-md border border-red-200 bg-red-50 py-px pr-0.5 pl-1.5 text-[12px] font-medium text-red-800">
          <Tooltip
            content={<>{s.label} {s.offLabel ? `is in ${s.offLabel.toLowerCase()} mode` : "is off"}.{s.lock && ` ${lockSource(s.lock)} sets it off (${s.lock.setting}), so turning it on here will not stick.`}</>}
          >
            <span className="inline-flex items-center gap-1 whitespace-nowrap">{s.short}{s.lock && <Lock className="size-3" />}</span>
          </Tooltip>
          {onTurnOn && (
            <button type="button" className="rounded px-1.5 py-px text-[11.5px] font-semibold whitespace-nowrap text-red-700 hover:bg-red-100" onClick={() => onTurnOn([s.id])}>
              Turn on
            </button>
          )}
        </span>
      ))}
      {tamperOff && (
        <Tooltip content={TAMPER_GUIDANCE}>
          <span className="inline-flex items-center gap-1 rounded-md border border-amber-200 bg-amber-50 px-1.5 py-px text-[12px] font-medium whitespace-nowrap text-amber-800">
            Tamper <Info className="size-3" />
          </span>
        </Tooltip>
      )}
      {onTurnOn && off.length > 1 && <Button size="sm" variant="ghost" icon={Power} onClick={() => onTurnOn(off.map((s) => s.id))}>Turn on all</Button>}
    </div>
  );
}

function Protection() {
  const scope = useScope();
  const canRun = useCan("devices.run");
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const list = useList<AvRow>("/rmm/antivirus", { ...scope.query }, { refetchInterval: 30_000 });
  const lastScan = (r: AvRow) => [r.status?.quick_scan_at, r.status?.full_scan_at].filter(Boolean).sort().pop() ?? null;
  const [selected, setSelected] = useState<Set<string | number>>(new Set());
  const [jobId, setJobId] = useState<number | null>(null);
  const [outcome, setOutcome] = useState<BulkOutcome | null>(null);
  const [busy, setBusy] = useState(false);
  const names = useRef(new Map<number, string>());
  for (const r of list.rows) names.current.set(r.id, r.device_name);
  useEffect(() => setSelected(new Set()), [list.q, scope.clientId]);

  const turnOn = async (r: AvRow, features: AvFeature[]) => {
    try {
      const res = await deviceAction(r.id, "av_enable", { features });
      setJobId(res.job_id);
      if (!res.online) toast(`${r.device_name} is offline. The job starts when it reconnects.`, "info");
      if (res.warnings?.length) toast(res.warnings.join(" "), "info");
      invalidate("list", "rmm-");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const turnOnSelected = async () => {
    const ids = [...selected].map(Number);
    if (!(await confirm({
      title: `Turn on protections on ${plural(ids.length, "device")}?`,
      message: "On each device the agent turns on every Microsoft Defender protection that is off: real-time protection, behavior monitoring, " +
        "download and attachment scanning, cloud-delivered protection, potentially unwanted app blocking, and network protection. Each device's " +
        "job reports what stayed off and why. Tamper protection cannot be turned on this way.",
      confirmLabel: "Turn on",
    }))) return;
    setBusy(true);
    try {
      const res = await bulkAction(ids, "av_enable", { all: true });
      if ((res.failed ?? []).length || (res.warnings ?? []).length) setOutcome({ title: "Turn on protections", result: res, names: new Map(names.current) });
      else toast(`Turn on protections: queued on ${plural(res.done, "device")}`);
      setSelected(new Set());
      invalidate("list", "rmm-");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };

  const columns: Column<AvRow>[] = [
    {
      key: "state", header: "", className: "w-8 pr-0",
      cell: (r) => {
        const p = problems(r);
        const state = protectionState(r, p.length > 0);
        if (state === "unknown") {
          const old = overdue(r);
          return (
            <Tooltip content={old ? `Not known: ${old}` : "No status reported"}>
              <ShieldQuestion className={cx("size-4", old && r.av_report_state === "overdue" ? "text-amber-500" : "text-ink-300")} />
            </Tooltip>
          );
        }
        if (state === "other") return <Tooltip content={knownProductNote(r)}><ShieldCheck className="size-4 text-ink-400" /></Tooltip>;
        return state === "problem"
          ? <Tooltip content={<ul>{p.map((x) => <li key={x}>{x}</li>)}</ul>}><ShieldAlert className="size-4 text-red-500" /></Tooltip>
          : <Tooltip content="Protected"><ShieldCheck className="size-4 text-emerald-500" /></Tooltip>;
      },
    },
    {
      key: "device_name", header: "Device",
      cell: (r) => {
        const old = overdue(r);
        const p = problems(r).filter((x) => !PROTECTION_PROBLEMS.has(x) && x !== old);
        return (
          <div className="min-w-44">
            <DeviceWithClient id={r.id} clientId={r.client_id} name={r.device_name} online={r.online} tab="antivirus" clientName={scope.clientId ? null : r.client_name} />
            {p.length > 0 && <div className="pl-[18px] text-[12px] font-medium text-red-700">{p.join(" · ")}</div>}
            {/* Amber only when the device should have reported: not while it is offline, nor with an agent that cannot tell. */}
            {old && <div className={cx("pl-[18px] text-[12px] font-medium", r.av_report_state === "overdue" ? "text-amber-800" : "text-ink-500")}>{old}</div>}
            {r.av_known_product && <div className="pl-[18px] text-[12px] font-medium text-ink-500">{r.av_known_product}, last seen {fmtDateTime(r.av_known_product_at)}</div>}
            {(r.isolation_desired || r.isolation_actual) && <div className="mt-1 pl-[18px]"><LockdownBadge desired={r.isolation_desired} actual={r.isolation_actual} /></div>}
          </div>
        );
      },
    },
    ...(scope.clientId ? [] : [{ key: "client_name", header: "Client", className: clientColumn, cell: (r: AvRow) => <ClientLink id={r.client_id} name={r.client_name} /> } satisfies Column<AvRow>]),
    {
      key: "product", header: "Product", className: "hidden whitespace-nowrap min-[1400px]:table-cell",
      cell: (r) => r.av_known_product || [...(usesDefender(r) && r.product ? [r.product] : []), ...activeOthers(r).map((o) => o.name)].join(", ") || dash,
    },
    {
      key: "off", header: "Turned off",
      help: "Microsoft Defender protections that are off. A lock means Group Policy or MDM turns it off, so turning it on here will not stick.",
      cell: (r) => <OffProtections row={r} onTurnOn={canRun ? (f) => void turnOn(r, f) : null} />,
    },
    {
      key: "definitions", header: "Definitions",
      help: "For Microsoft Defender, the age of the definitions: yellow after 3 days, red after 7. Other products report only whether they are up to date.",
      cell: (r) => {
        const s = r.status;
        if (r.av_report_overdue || r.av_known_product) return dash;
        if (!usesDefender(r)) {
          const known = activeOthers(r).filter((o) => o.up_to_date !== undefined);
          if (!known.length) return dash;
          const current = known.every((o) => o.up_to_date);
          return <Badge tone={current ? "green" : "yellow"} dot>{current ? "Up to date" : "Out of date"}</Badge>;
        }
        if (!s) return dash;
        return (
          <Tooltip content={<>Version {s.signature_version ?? "unknown"}{s.signature_updated_at ? `, updated ${fmtDateTime(s.signature_updated_at)}` : ""}</>}>
            <span><Badge tone={definitionsTone(s.signature_age_days)} dot>{fmtAgeDays(s.signature_age_days)}</Badge></span>
          </Tooltip>
        );
      },
    },
    { key: "last_scan", header: "Last scan", className: "hidden xl:table-cell", cell: (r) => (r.status && !r.av_known_product && usesDefender(r) ? <Ago ts={lastScan(r)} className="text-ink-600" empty={<span className="text-amber-700">Never</span>} /> : dash) },
    {
      key: "active_threats", header: "Threats",
      cell: (r) => (r.active_threats > 0
        ? <Badge tone="red">{r.active_threats} active</Badge>
        : <span className="whitespace-nowrap text-ink-400 tabular-nums">{r.total_threats > 0 ? `${r.total_threats} resolved` : "None"}</span>),
    },
  ];

  return (
    <>
      <DataTable
        columns={columns}
        list={list}
        rowHref={(r) => scope.forClient(r.client_id, `/devices/${r.id}?tab=antivirus`)}
        searchPlaceholder="Search devices…"
        selected={canRun ? selected : undefined}
        onSelect={canRun ? setSelected : undefined}
        bulk={<Button size="sm" variant="primary" icon={Power} disabled={busy} onClick={() => void turnOnSelected()}>Turn on protections</Button>}
        empty={<EmptyState icon={ShieldQuestion} title={list.q ? "No devices match" : "No devices yet"} />}
      />
      <JobDrawer jobId={jobId} onClose={() => { setJobId(null); invalidate("list", "rmm-", "nav-counts"); }} />
      <BulkResultDialog outcome={outcome} onClose={() => setOutcome(null)} />
    </>
  );
}

function Threats() {
  const scope = useScope();
  const invalidate = useInvalidate();
  const [filter, setFilter] = useParam("status", "active");
  const status = filter === "all" ? "active,quarantined,removed,allowed,failed" : filter === "quarantined" ? "quarantined" : "active";
  const list = useList<Threat>("/rmm/threats", { ...scope.query, status }, { refetchInterval: 15_000 });
  const [jobId, setJobId] = useState<number | null>(null);
  const [lockTarget, setLockTarget] = useState<Threat | null>(null);
  return (
    <>
      <ThreatsTable
        list={list}
        showDevice
        showClient={!scope.clientId}
        onJob={setJobId}
        onLockdown={setLockTarget}
        emptyText={filter === "active" ? "No active threats" : filter === "quarantined" ? "Nothing is in quarantine" : "No threats have been detected"}
        toolbar={<Chips value={filter === "all" || filter === "quarantined" ? filter : "active"} onChange={setFilter} options={[{ id: "active", label: "Active" }, { id: "quarantined", label: "Quarantined" }, { id: "all", label: "All" }]} />}
      />
      <JobDrawer jobId={jobId} onClose={() => { setJobId(null); invalidate("list", "rmm-", "nav-counts"); }} />
      <LockdownDialog open={!!lockTarget} onClose={() => setLockTarget(null)} targets={{ ids: lockTarget ? [lockTarget.device_id] : [], label: lockTarget?.device_name ?? "" }} />
    </>
  );
}

export default function Antivirus() {
  const scope = useScope();
  const [tab, setTab] = useParam("tab", "protection");
  // Active threats, on the tab as on the menu entry, so they are not missed from the Protection status tab.
  const active = useQuery({
    queryKey: ["list", "/rmm/threats", "active-count", scope.query],
    queryFn: () => api.get<List<Threat>>("/rmm/threats", { ...scope.query, status: "active", limit: 1 }),
    refetchInterval: 15_000,
  });
  return (
    <>
      <PageHeader icon={ShieldAlert} title="Antivirus" subtitle={<ScopeNote />} />
      <TabBar
        value={tab === "threats" ? "threats" : "protection"}
        onChange={setTab}
        tabs={[{ id: "protection", label: "Protection status" }, { id: "threats", label: "Threats", count: active.data?.total || undefined, alert: true }]}
      />
      {tab === "threats" ? <Threats /> : <Protection />}
    </>
  );
}
