// Backups: each client's backup monitors, their health and last 14 days, and results no monitor claimed.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, DatabaseBackup, Pause, Pencil, Play, Plus, Settings, Trash2, X } from "lucide-react";
import { useState } from "react";
import { Link, useSearchParams } from "react-router";
import { SearchInput } from "@/components/table";
import { Badge, Button, Card, EmptyState, ErrorNote, HelpTip, Loading, PageHeader, Tabs, Tooltip, useDebounced, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDateTime, plural } from "@/lib/format";
import { useIsAdmin, useCan, useInvalidate, useScope } from "@/lib/scope";
import { RowMenu } from "@/pages/automation/shared";
import { useParamState } from "@/pages/psa/common";
import { Ago, Chips, dash } from "@/pages/rmm/parts";
import { MonitorDrawer } from "./MonitorDrawer";
import { MonitorForm, type MonitorPrefill } from "./MonitorForm";
import { CHANNEL, ChannelIcons, DayStrip, HEALTH_HELP, HealthBadge, monitorInput, StatusBadge, type BackupMonitor, type Unmatched } from "./shared";

type MonitorList = { items: BackupMonitor[]; total: number; unmatched: number };

export default function BackupsPage() {
  const scope = useScope();
  const canWrite = useCan("devices.manage");
  const [params, setParams] = useSearchParams();
  const [tabParam, setTabParam] = useParamState("tab");
  const tab = tabParam === "unmatched" ? "unmatched" : "monitors";
  const setTab = (t: string) => setTabParam(t === "monitors" ? null : t);
  const [q, setQ] = useState("");
  const [state, setState] = useState("all");
  const [openId, setOpenId] = useParamState("open");
  const [editing, setEditing] = useState<BackupMonitor | null | undefined>(undefined);
  const [fromUnmatched, setFromUnmatched] = useState<{ id: number; prefill: MonitorPrefill } | null>(null);
  const search = useDebounced(q.trim(), 250);
  const { data, error, isLoading } = useQuery({
    queryKey: ["backups", "list", scope.clientId ?? 0, search, state],
    queryFn: ({ signal }) => api.get<MonitorList>("/rmm/backups", { ...scope.query, state: state === "all" ? undefined : state, q: search || undefined, limit: 500 }, signal),
    placeholderData: keepPreviousData,
  });
  const admin = useIsAdmin();
  return (
    <>
      <PageHeader icon={DatabaseBackup} title="Backups" subtitle={<ScopeNote />}
        actions={<>
          {admin && <Link to="/admin/backups"><Button variant="secondary" icon={Settings}>Settings</Button></Link>}
          {canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New backup monitor</Button>}
        </>} />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "monitors", label: "Monitors", count: data?.total }, { id: "unmatched", label: "Unmatched", count: data?.unmatched }]}>
        {tab === "monitors" ? (
          <>
            <div className="mb-3 flex flex-wrap items-center gap-3">
              <SearchInput className="w-full max-w-sm" value={q} onChange={setQ} placeholder="Search monitors, jobs, clients, products…" />
              <Chips value={state} onChange={setState} options={[
                { id: "all", label: "All" }, { id: "problem", label: "Needs attention" }, { id: "ok", label: "Healthy" }, { id: "pending", label: "Waiting" }, { id: "paused", label: "Paused" },
              ]} />
            </div>
            {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
              <Card pad={false}>
                <MonitorTable items={data?.items ?? []} onOpen={(m) => setOpenId(m.id)} onEdit={setEditing}
                  empty={
                    <EmptyState icon={DatabaseBackup} title={search || state !== "all" ? "No monitors match" : "No backup monitors yet"}
                      action={canWrite && !search && state === "all" ? <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New backup monitor</Button> : undefined}>
                      {search || state !== "all" ? "Try another search or filter." : "Results that arrive before a monitor exists wait under Unmatched."}
                    </EmptyState>
                  } />
              </Card>
            )}
          </>
        ) : (
          <UnmatchedList onCreate={(u) => setFromUnmatched({ id: u.id, prefill: prefillFrom(u) })} />
        )}
      </Tabs>
      <MonitorDrawer id={openId ? Number(openId) : null} onClose={() => setOpenId(null)} onEdit={(m) => setEditing(m)} />
      <MonitorForm open={editing !== undefined} monitor={editing ?? null} onClose={() => setEditing(undefined)} onSaved={(m) => editing === null && setOpenId(m.id)} />
      <MonitorForm open={!!fromUnmatched} prefill={fromUnmatched?.prefill} unmatchedId={fromUnmatched?.id} onClose={() => setFromUnmatched(null)}
        onSaved={(m) => {
          // One update for both: two param setters in a row each start from the same old URL, and the last one wins.
          const next = new URLSearchParams(params);
          next.delete("tab");
          next.set("open", String(m.id));
          setParams(next, { replace: true });
        }} />
    </>
  );
}

function prefillFrom(u: Unmatched): MonitorPrefill {
  const source = u.source || "generic";
  const p: MonitorPrefill = { source, job_match: u.job, name: u.job || u.source_name || "Backup", client_id: u.client_id };
  if (u.channel === "email") Object.assign(p, { email_enabled: true, email_from: u.sender });
  if (u.channel === "snmp") {
    Object.assign(p, { snmp_enabled: true, snmp_source: u.sender });
    // A trap an agent relayed: the same agent keeps relaying.
    if (u.device_id) Object.assign(p, { snmp_relay_device_id: u.device_id, relayDevice: { id: u.device_id, name: u.device_name ?? `Device ${u.device_id}` } });
  }
  if (u.channel === "webhook") Object.assign(p, { webhook_enabled: true });
  if ((u.channel === "agent" || u.channel === "api") && u.device_id) {
    Object.assign(p, { agent_enabled: true, agentDevice: { id: u.device_id, name: u.device_name ?? u.sender }, devices: [{ id: u.device_id, name: u.device_name ?? u.sender }] });
  }
  return p;
}

function MonitorTable({ items, onOpen, onEdit, empty, compact }: {
  items: BackupMonitor[]; onOpen: (m: BackupMonitor) => void; onEdit?: (m: BackupMonitor) => void; empty?: React.ReactNode; compact?: boolean;
}) {
  const scope = useScope();
  const canWrite = useCan("devices.manage");
  const { confirm, toast } = useFeedback();
  const invalidate = useInvalidate();
  if (items.length === 0) return <>{empty}</>;
  const pause = async (m: BackupMonitor) => {
    try {
      await api.put(`/rmm/backups/${m.id}`, { ...monitorInput(m), enabled: !m.enabled });
      toast(m.enabled ? "Monitor paused" : "Monitor resumed");
      invalidate("backups");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const remove = async (m: BackupMonitor) => {
    if (!(await confirm({ title: `Delete ${m.name}?`, message: "Its history is deleted and its open alert is resolved. Results sent to its address or URL stop being recorded.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await api.del(`/rmm/backups/${m.id}`);
      toast("Backup monitor deleted");
      invalidate("backups");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-[13.5px]">
        <thead><tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
          <th className="px-4 py-2">Backup</th>
          {!scope.clientId && !compact && <th className="hidden px-3 py-2 xl:table-cell">Client</th>}
          <th className="px-3 py-2"><span className="inline-flex items-center gap-1">Health<HelpTip>{HEALTH_HELP}</HelpTip></span></th>
          <th className="px-3 py-2">Last 14 days</th>
          {!compact && <th className="hidden px-3 py-2 min-[1400px]:table-cell">Last result</th>}
          {!compact && <th className="hidden px-3 py-2 2xl:table-cell">Received via</th>}
          {onEdit && <th className="w-12" />}
        </tr></thead>
        <tbody>
          {items.map((m) => (
            <tr key={m.id} onClick={() => onOpen(m)} className={`cursor-pointer border-b border-ink-100 align-top last:border-0 hover:bg-ink-50 ${m.enabled ? "" : "opacity-60"}`}>
              <td className="max-w-52 px-4 py-2.5 sm:max-w-64 xl:max-w-72">
                <span className="font-medium text-ink-900">{m.name}</span>
                <span className="block truncate text-[12.5px] text-ink-500">{m.source_name}{m.job_match && m.job_match !== m.name ? ` · ${m.job_match}` : ""}</span>
                {m.devices.length > 0 && !compact && <span className="block truncate text-[12px] text-ink-400">{m.devices.map((d) => d.name).join(", ")}</span>}
                {!scope.clientId && !compact && <span className="block truncate text-[12px] text-ink-500 xl:hidden">{m.client_name}</span>}
              </td>
              {!scope.clientId && !compact && (
                <td className="hidden px-3 py-2.5 whitespace-nowrap xl:table-cell">
                  <Link to={`/c/${m.client_id}/backups`} onClick={(e) => e.stopPropagation()} className="text-ink-700 hover:text-brand-700 hover:underline">{m.client_name}</Link>
                </td>
              )}
              <td className="px-3 py-2.5">
                <HealthBadge health={m.health} />
                {(m.health === "failed" || m.health === "missed" || m.health === "blocked" || m.health === "warning") && <span className="mt-0.5 block max-w-44 truncate xl:max-w-52 text-[12px] text-ink-500" title={m.health_reason}>{m.health_reason}</span>}
              </td>
              <td className="px-3 py-2.5"><DayStrip days={m.days} /></td>
              {!compact && (
                <td className="hidden px-3 py-2.5 whitespace-nowrap min-[1400px]:table-cell">
                  {m.last_result_at ? <Tooltip content={fmtDateTime(m.last_result_at)}><span className="flex items-center gap-1.5"><StatusBadge status={m.last_status} /><Ago ts={m.last_result_at} /></span></Tooltip> : dash}
                </td>
              )}
              {!compact && <td className="hidden px-3 py-2.5 2xl:table-cell"><ChannelIcons m={m} /></td>}
              {onEdit && (
                <td className="px-3 py-2.5 text-right" onClick={(e) => e.stopPropagation()}>
                  {canWrite && <RowMenu label={m.name} items={[
                    { label: "Edit", icon: Pencil, onSelect: () => onEdit(m) },
                    { label: m.enabled ? "Pause" : "Resume", icon: m.enabled ? Pause : Play, onSelect: () => void pause(m) },
                    "separator", { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(m) },
                  ]} />}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function UnmatchedList({ onCreate }: { onCreate: (u: Unmatched) => void }) {
  const scope = useScope();
  const canWrite = useCan("devices.manage");
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [open, setOpen] = useState<number | null>(null);
  const { data, error, isLoading } = useQuery({
    queryKey: ["backups", "unmatched", scope.clientId ?? 0],
    queryFn: () => api.get<List<Unmatched> & { kept_days?: number }>("/rmm/backup-unmatched", scope.query),
  });
  const dismiss = async (u: Unmatched) => {
    try {
      await api.del(`/rmm/backup-unmatched/${u.id}`);
      invalidate("backups");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  if (error) return <ErrorNote error={error} />;
  if (isLoading) return <Loading />;
  const items = data?.items ?? [];
  return (
    <>
      <p className="mb-3 text-[13px] text-ink-600">
        Results that arrived but match no monitor. A monitor created from an entry takes it as its first result.
        {data?.kept_days ? ` Entries are removed after ${plural(data.kept_days, "day")} without a repeat.` : ""}
      </p>
      <Card pad={false}>
        {items.length === 0 ? (
          <EmptyState icon={DatabaseBackup} title="Nothing unmatched" />
        ) : (
          <ul className="divide-y divide-ink-100">
            {items.map((u) => {
              const Icon = CHANNEL[u.channel]?.icon ?? DatabaseBackup;
              return (
                <li key={u.id} className="px-4 py-2.5">
                  <div className="flex flex-wrap items-start gap-3">
                    <Icon className="mt-0.5 size-4 shrink-0 text-ink-500" />
                    <div className="min-w-0 flex-1 text-[13px]">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-ink-900">{u.job || u.summary || "Backup result"}</span>
                        {u.status && <StatusBadge status={u.status} />}
                        {u.source_name && <Badge tone="purple">{u.source_name}</Badge>}
                        {u.count > 1 && <span className="text-[12px] text-ink-500">{plural(u.count, "time")}</span>}
                      </div>
                      <div className="text-[12.5px] text-ink-600">
                        {u.channel === "webhook" ? <>Sent to the webhook of {u.sender}</>
                          : u.channel === "snmp" && u.device_name ? <>SNMP trap from {u.sender}, relayed by {u.device_name}</>
                          : <>{CHANNEL[u.channel]?.label ?? u.channel} from {u.device_name ?? u.sender}</>}
                        {u.client_name && <> · {u.client_name}</>} · last seen <Ago ts={u.last_seen_at} />
                      </div>
                      {u.summary && u.job && <div className="truncate text-[12px] text-ink-500">{u.summary}</div>}
                    </div>
                    <div className="flex shrink-0 gap-1.5">
                      <Button size="sm" variant="ghost" icon={open === u.id ? ChevronDown : ChevronRight} onClick={() => setOpen(open === u.id ? null : u.id)}>What arrived</Button>
                      {canWrite && <Button size="sm" variant="secondary" icon={Plus} onClick={() => onCreate(u)}>Create monitor</Button>}
                      {canWrite && <Button size="sm" variant="ghost" icon={X} aria-label="Dismiss" onClick={() => void dismiss(u)} />}
                    </div>
                  </div>
                  {open === u.id && <pre className="mt-2 ml-7 max-h-72 overflow-auto rounded-md border border-ink-200 bg-ink-50 px-3 py-2 font-mono text-[12px] whitespace-pre-wrap text-ink-800">{u.raw}</pre>}
                </li>
              );
            })}
          </ul>
        )}
      </Card>
    </>
  );
}

/** The backups card on a device page: monitors that protect the device, collect on it, or receive traps through it. Hidden when there are none. */
export function DeviceBackupsCard({ deviceId }: { deviceId: number }) {
  const [openId, setOpenId] = useState<number | null>(null);
  const [editing, setEditing] = useState<BackupMonitor | null | undefined>(undefined);
  const { data } = useQuery({
    queryKey: ["backups", "device", deviceId],
    queryFn: () => api.get<MonitorList>("/rmm/backups", { device_id: deviceId }),
  });
  if (!data || data.items.length === 0) return null;
  return (
    <>
      <Card title="Backups" pad={false}><MonitorTable items={data.items} compact onOpen={(m) => setOpenId(m.id)} /></Card>
      <MonitorDrawer id={openId} onClose={() => setOpenId(null)} onEdit={(m) => setEditing(m)} />
      <MonitorForm open={editing !== undefined} monitor={editing ?? null} onClose={() => setEditing(undefined)} />
    </>
  );
}
