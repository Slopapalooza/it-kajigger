// Overview tab: what is wrong (with the fix inline), performance over time, volumes, key facts, running jobs, remote sessions, and recent activity.
import { useQuery } from "@tanstack/react-query";
import { AlertOctagon, BellOff, CheckCircle2, ChevronRight, Lock, RotateCw, Settings2, ShieldAlert, type LucideIcon } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router";
import { ActivityFeed, jobStatusTone, severityTone, StatusBadge, type ActivityItem } from "@/components/bits";
import type { Job } from "@/components/jobs";
import { Button, Card, cx, DL, ErrorNote, Loading } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { useCan, useCanEdit, useScope } from "@/lib/scope";
import { useDeviceConfigurations } from "@/lib/configurations";
import { fmtBytes, fmtDateTime, fmtDuration, fmtIdle, plural, titleCase } from "@/lib/format";
import { AlertActions, AlertTicket } from "../AlertActions";
import { alertHref } from "../AlertDrawer";
import { PercentChart, type Point } from "../charts";
import { useAll } from "../lists";
import { systemVolume } from "../metricFacts";
import { Ago, fmtBps } from "../parts";
import type { Alert } from "../types";
import AgentUpdateCard from "./AgentUpdate";
import { ComplianceCard } from "./ComplianceCard";
import { useDevice } from "./context";
import { DesktopPreviewCard } from "./DesktopPreview";
import { GuestLinksCard } from "../GuestLinks";
import { RemoteSessionsCard } from "./RemoteSessions";
import { failureRow, RepairButtons, useUpdateFailures } from "./UpdateFailures";
import VolumesCard, { StopMonitoringDialog } from "./Volumes";
import { DeviceBackupsCard } from "@/pages/backups";

type Sample = { ts: string; cpu: number | null; mem: number | null; disk: number | null };
const RANGES: [number, string][] = [[1, "1 h"], [24, "24 h"], [168, "7 d"]];

function IssueRow({ icon: Icon, tone, title, detail, action }: { icon: LucideIcon; tone: "red" | "yellow"; title: ReactNode; detail?: ReactNode; action?: ReactNode }) {
  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2.5">
      <span className={cx("flex size-8 shrink-0 items-center justify-center rounded-lg", tone === "red" ? "bg-red-50 text-red-600" : "bg-amber-50 text-amber-700")}>
        <Icon className="size-4" />
      </span>
      <div className="min-w-0 flex-1 basis-56">
        <p className="text-sm font-medium text-ink-900">{title}</p>
        {detail && <p className="text-[12.5px] text-ink-500">{detail}</p>}
      </div>
      {action}
    </li>
  );
}

function HealthIssues() {
  const { device, act, goToTab } = useDevice();
  const navigate = useNavigate();
  const scope = useScope();
  const canRun = useCan("devices.run");
  const canTicket = useCan("tickets.edit");
  const canManage = useCanEdit("devices.manage");
  const [stopping, setStopping] = useState<string | null>(null);
  const alerts = useAll<Alert>("rmm-device-alerts", "/rmm/alerts", { device_id: device.id }, { refetchInterval: 15_000 });
  const configs = useDeviceConfigurations(device.id, device.os_family === "windows");
  const updates = useUpdateFailures(device.id, device.os_family === "windows");
  const failedConfigs = (configs.data?.items ?? []).filter((c) => c.state === "failed");
  const open = alerts.data ?? [];
  // Conditions that normally raise their own alert are only listed separately when no such alert is open.
  const covered = new Set(open.map((a) => a.kind));
  const view = (tab: string, extra?: Record<string, string>) => (
    <Button size="sm" onClick={() => goToTab(tab, extra)}>View<ChevronRight className="size-3.5" /></Button>
  );
  const restart = canRun && (
    <Button size="sm" icon={RotateCw} onClick={() => void act("reboot", {}, { ask: { title: "Restart this device?", message: "The device restarts right away. Anyone signed in will lose unsaved work.", confirmLabel: "Restart", danger: true } })}>Restart now</Button>
  );
  /** The quickest way to act on an alert, next to the acknowledge and resolve buttons. */
  const fix = (a: Alert): ReactNode => {
    const kind = a.kind;
    // The lockdown may have been lost to a new device: the next thing to look at is that one.
    const other = kind === "lockdown" ? a.data?.other_device_id : undefined;
    if (other) return <Button size="sm" onClick={() => void navigate(scope.forClient(a.client_id, `/devices/${other}`))}>Open {a.data?.other_device_name ?? "the new device"}<ChevronRight className="size-3.5" /></Button>;
    if (kind === "threat" || kind === "lockdown" || kind === "av_health") return view("antivirus");
    if (kind === "patch_failed") return view("patches", { status: "failed" });
    if (kind === "reboot_pending") return restart;
    // A volume that is meant to fill up (a backup disk) is taken out of monitoring right here. Not offered for the
    // system drive, where the fix is to free space; the Volumes card still has the control.
    const volume = a.data?.volume;
    const system = !!volume && (/^c:$/i.test(volume) || volume === "/");
    if (kind === "disk_free" && volume && !system && canManage) {
      return <Button size="sm" variant="ghost" icon={BellOff} onClick={() => setStopping(volume)}>Stop monitoring {volume}</Button>;
    }
    return null;
  };
  const rows: ReactNode[] = [];
  if ((device.isolation_desired || device.isolation_actual) && !covered.has("lockdown")) {
    rows.push(
      <IssueRow key="lockdown" icon={Lock} tone="red" title={device.isolation_actual ? "Device is in lockdown" : "Lockdown requested"}
        detail={device.isolation_reason ?? "Network isolation limits the device to IT-Kajigger and its policy's allow list."} action={view("antivirus")} />,
    );
  }
  if (device.active_threats > 0 && !covered.has("threat")) {
    rows.push(<IssueRow key="threats" icon={ShieldAlert} tone="red" title={plural(device.active_threats, "active threat")} detail="Antivirus found threats that have not been remediated." action={view("antivirus")} />);
  }
  // Each failing Windows update with its cause and repair, also when an alert lists it: the alert has neither.
  const failing = updates.data?.items ?? [];
  for (const u of failing) {
    rows.push(
      <IssueRow key={`update-${u.id}`} icon={AlertOctagon} tone={u.status === "failed" ? "red" : "yellow"} {...failureRow(u)}
        action={<div className="flex flex-wrap items-center justify-end gap-1.5"><RepairButtons update={u} data={updates.data!} />{view("patches", { status: u.status })}</div>} />,
    );
  }
  const otherFailed = device.patches_failed - failing.filter((u) => u.status === "failed").length;
  if (otherFailed > 0 && !covered.has("patch_failed")) {
    rows.push(<IssueRow key="patches" icon={AlertOctagon} tone="red" title={`${plural(otherFailed, failing.length ? "other update" : "update")} failed to install`} detail="The Patching tab shows the reason for each failure." action={view("patches", { status: "failed" })} />);
  }
  if (failedConfigs.length > 0 && !covered.has("configuration")) {
    rows.push(
      <IssueRow key="configurations" icon={Settings2} tone="red"
        title={failedConfigs.length === 1 ? `Configuration failed: ${failedConfigs[0]!.name}` : `${plural(failedConfigs.length, "configuration")} failed`}
        detail={failedConfigs.length === 1 ? (failedConfigs[0]!.parts ?? []).find((p) => p.state === "failed")?.detail || "The Configurations tab shows why." : failedConfigs.map((c) => c.name).join(", ")}
        action={view("configurations")} />,
    );
  }
  if (device.reboot_pending && !covered.has("reboot_pending")) {
    rows.push(<IssueRow key="reboot" icon={RotateCw} tone="yellow" title="Restart pending" detail="Windows needs a restart to finish installing updates." action={restart} />);
  }
  // An update that an open alert lists too is one issue, not two.
  const alerted = new Set(open.flatMap((a) => a.data?.updates ?? []).map((u) => u.id));
  const count = rows.length + open.length - failing.filter((u) => alerted.has(u.id)).length;
  return (
    <Card title="Health issues" pad={false} actions={count > 0 ? <span className="rounded-full bg-red-50 px-2 py-0.5 text-[12px] font-semibold text-red-700 tabular-nums">{count}</span> : undefined}>
      {alerts.error ? <div className="p-4"><ErrorNote error={alerts.error} /></div> : alerts.isLoading ? <Loading /> : count === 0 ? (
        <div className="flex items-center gap-3 px-4 py-5">
          <CheckCircle2 className="size-5 text-emerald-500" />
          <p className="text-sm font-medium text-ink-900">No open issues</p>
        </div>
      ) : (
        <ul className="divide-y divide-ink-100">
          {open.map((a) => (
            <li key={a.id} className="flex flex-wrap items-center justify-end gap-x-3 gap-y-2 px-4 py-2.5">
              <div className="min-w-0 flex-1 basis-64">
                <p className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm font-medium text-ink-900">
                  <StatusBadge value={a.severity} tones={severityTone} />
                  <Link to={alertHref(a.id, a.client_id)} className="min-w-0 break-words hover:text-brand-700 hover:underline">{a.title}</Link>
                </p>
                <p className="mt-0.5 text-[12.5px] text-ink-500">
                  {a.message && <>{a.message} · </>}
                  <Ago ts={a.triggered_at} />
                  {a.status === "acknowledged" && <> · acknowledged{a.acknowledged_by_name ? ` by ${a.acknowledged_by_name}` : ""}</>}
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-end gap-1.5">
                {fix(a)}
                <AlertActions alert={a} wrap />
                {(a.ticket_id || canTicket) && <AlertTicket alert={a} />}
              </div>
            </li>
          ))}
          {rows}
        </ul>
      )}
      <StopMonitoringDialog volume={stopping} label={(device.metrics?.volumes ?? []).find((v) => v.name === stopping)?.label} onClose={() => setStopping(null)} />
    </Card>
  );
}

function Performance() {
  const { device } = useDevice();
  const [hours, setHours] = useState(24);
  const { data, error, isLoading } = useQuery({
    queryKey: ["rmm-device-metrics", device.id, hours],
    queryFn: () => api.get<List<Sample>>(`/rmm/devices/${device.id}/metrics`, { hours }),
    refetchInterval: 60_000,
  });
  const series = useMemo(() => {
    const pick = (key: "cpu" | "mem" | "disk"): Point[] => (data?.items ?? []).filter((s) => s[key] !== null && s[key] !== undefined).map((s) => ({ t: new Date(s.ts).getTime(), v: Number(s[key]) }));
    return { cpu: pick("cpu"), mem: pick("mem"), disk: pick("disk") };
  }, [data]);
  const disk = systemVolume(device.metrics);
  return (
    <Card
      title="Performance"
      actions={
        <div className="flex rounded-md bg-ink-100 p-0.5" role="group" aria-label="Time range">
          {RANGES.map(([h, label]) => (
            <button key={h} onClick={() => setHours(h)} aria-pressed={hours === h}
              className={cx("rounded px-2.5 py-0.5 text-[12.5px] font-medium transition-colors", hours === h ? "bg-white text-ink-900 shadow-sm" : "text-ink-500 hover:text-ink-800")}>
              {label}
            </button>
          ))}
        </div>
      }
    >
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
        <div className="grid gap-x-6 gap-y-5 lg:grid-cols-3">
          <PercentChart label="CPU" points={series.cpu} hours={hours} detail={device.cpu_cores ? plural(device.cpu_cores, "core") : ""} />
          <PercentChart label="Memory" points={series.mem} hours={hours} total={device.metrics?.mem_total ?? device.ram_bytes} detail="" />
          <PercentChart label={disk ? `Disk (${disk.name})` : "Disk"} points={series.disk} hours={hours} total={disk?.total} detail="" />
        </div>
      )}
    </Card>
  );
}

function RunningJobs() {
  const { device, openJob } = useDevice();
  const jobs = useAll<Job>("rmm-device-active-jobs", "/rmm/jobs", { device_id: device.id, status: "active" }, { refetchInterval: 3000 });
  if (!jobs.data?.length) return null;
  return (
    <Card title="Running jobs" pad={false}>
      <ul className="divide-y divide-ink-100">
        {jobs.data.map((j) => (
          <li key={j.id}>
            <button onClick={() => openJob(j.id)} className="flex w-full items-center gap-3 px-4 py-2.5 text-left hover:bg-ink-50">
              <div className="min-w-0 flex-1">
                <p className="truncate text-sm font-medium text-ink-900">{j.name}</p>
                <p className="text-[12px] text-ink-500">{j.created_by_name ?? titleCase(j.source)} · <Ago ts={j.created_at} /></p>
              </div>
              <StatusBadge value={j.status} tones={jobStatusTone} />
            </button>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function RecentActivity() {
  const { device, goToTab } = useDevice();
  const { data, error, isLoading } = useQuery({
    queryKey: ["rmm-device-activity", device.id],
    queryFn: () => api.get<List<ActivityItem>>("/activities", { device_id: device.id, limit: 8 }),
    refetchInterval: 30_000,
  });
  return (
    <Card title="Recent activity" actions={<button onClick={() => goToTab("activity")} className="text-[13px] font-medium text-brand-700 hover:underline">View all</button>}>
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
        <div className="-my-2"><ActivityFeed items={(data?.items ?? []).map((a) => ({ ...a, device_id: null }))} /></div>
      )}
    </Card>
  );
}

export default function OverviewTab() {
  const { device, goToTab } = useDevice();
  const scope = useScope();
  const m = device.metrics;
  // Live values (who is signed in, network rates, uptime) are only shown while the device is connected; otherwise they are stale.
  const live = device.online ? m : null;
  const ep = device.effective_policy;
  const hardware = [device.manufacturer, device.model].filter(Boolean).join(" ");
  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <div className="min-w-0 space-y-4 xl:col-span-2">
        <HealthIssues />
        <Performance />
        <VolumesCard />
        <DeviceBackupsCard deviceId={device.id} />
        <RemoteSessionsCard />
        <GuestLinksCard deviceId={device.id} clientId={device.client_id} />
        <RecentActivity />
      </div>
      <div className="min-w-0 space-y-4">
        <DesktopPreviewCard />
        <RunningJobs />
        <ComplianceCard />
        <Card title="Device information">
          <DL items={[
            ["Host name", device.hostname],
            ["Description", device.description],
            ["Role", titleCase(device.role)],
            ["Operating system", [device.os_name, device.os_version, device.os_build && `(build ${device.os_build})`].filter(Boolean).join(" ")],
            ["Hardware", hardware ? <>{hardware}{device.is_virtual ? " (virtual)" : ""}</> : null],
            ["Serial number", device.serial],
            ["Processor", device.cpu_model ? `${device.cpu_model}${device.cpu_cores ? ` · ${device.cpu_cores} cores` : ""}` : null],
            ["Memory", live?.mem_total ? `${fmtBytes(live.mem_used)} of ${fmtBytes(live.mem_total)} in use` : device.ram_bytes ? fmtBytes(device.ram_bytes) : null],
            ["Network", live ? <span className="tabular-nums">↓ {fmtBps(live.net_rx_bps)} · ↑ {fmtBps(live.net_tx_bps)}</span> : null],
            ["IP addresses", [...(device.local_ips ?? []), device.public_ip ? `${device.public_ip} (public)` : null].filter(Boolean).join(", ")],
            ["Domain", device.domain],
            ["Signed in", live ? (live.logged_in_users ?? []).join(", ") || "Nobody" : null],
            ["Idle", typeof live?.idle_seconds === "number" ? <>{fmtIdle(live.idle_seconds)} <span className="text-ink-500">at the last check-in, <Ago ts={device.last_seen_at} /></span></> : null],
            ["Uptime", live?.uptime_seconds ? fmtDuration(live.uptime_seconds) : null],
            ["Last restart", device.last_boot_at ? fmtDateTime(device.last_boot_at) : null],
            ["Folder", device.folder_id ? <Link to={scope.forClient(device.client_id, `/devices?folder_id=${device.folder_id}`)} className="font-medium text-brand-700 hover:underline">{device.folder_path}</Link> : null],
            ["Policies", ep?.id ? (
              <>
                <Link to={scope.to(`/policies/${ep.id}`)} className="font-medium text-brand-700 hover:underline">{ep.name}</Link>
                {ep.policies > 1 && <> and <button type="button" onClick={() => goToTab("settings")} className="font-medium text-brand-700 hover:underline">{plural(ep.policies - 1, "more")}</button></>}
              </>
            ) : ep ? <span className="text-amber-800">None apply</span> : null],
            ["Enrolled", fmtDateTime(device.created_at)],
            ["Tags", device.tags?.length ? device.tags.join(", ") : null],
          ]} />
          {device.notes && <p className="mt-3 border-t border-ink-100 pt-3 text-[13px] whitespace-pre-wrap text-ink-600">{device.notes}</p>}
        </Card>
        <AgentUpdateCard />
      </div>
    </div>
  );
}
