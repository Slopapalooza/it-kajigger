// Device dashboard: header with state and actions, then one tab per area. The active tab lives in the URL (?tab=).
import { useQuery } from "@tanstack/react-query";
import {
  ChevronDown, ChevronLeft, Download, ListRestart, Lock, LockOpen, Monitor, Play, Power, RefreshCcw, RotateCw, ScanSearch, ShieldAlert, ShieldCheck, Ticket,
  Trash2, UserCheck, UserX, Wrench,
  UserPlus,
} from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { healthLabel, healthTone } from "@/components/bits";
import { JobDrawer, RunScriptDialog } from "@/components/jobs";
import { Badge, Button, Checkbox, EmptyState, ErrorNote, HelpTip, Loading, Menu, MetaList, Modal, PageHeader, useFeedback, type MenuItem } from "@/components/ui";
import { api, ApiError, errorMessage, noPage } from "@/lib/api";
import { useCan, useInvalidate, useScope } from "@/lib/scope";
import { useDeviceConfigurations } from "@/lib/configurations";
import AdminAccessTab from "@/pages/jit/DeviceTab";
import { actionLabel, deviceAction } from "./actions";
import ActivityTab from "./device/Activity";
import ConfigurationsTab from "./device/Configurations";
import AntivirusTab from "./device/Antivirus";
import { DeviceContext, type DeviceOps } from "./device/context";
import DetailsTab from "./device/Details";
import EncryptionTab from "./device/Encryption";
import JobsTab from "./device/Jobs";
import OverviewTab from "./device/Overview";
import PatchesTab from "./device/Patches";
import SettingsTab from "./device/Settings";
import SoftwareTab from "./device/Software";
import { LockdownDialog, MaintenanceDialog } from "./dialogs";
import { GhostButton } from "./ghost/OpenGhost";
import { devicesListBack } from "./lists";
import { DeviceClaims } from "./DeviceClaims";
import { GuestInviteDialog } from "./GuestInviteDialog";
import { GuestLiveBanner } from "./GuestLinks";
import { RemoteControlButton, RemoteControlDialog } from "./RemoteControlDialog";
import { Ago, Banner, ClientLink, DeviceBadges, deviceTypeIcon, deviceTypeOf, TabBar } from "./parts";
import { deviceName, type DeviceDetail } from "./types";

const HEALTH_HELP = (
  <>
    Unhealthy: an active threat, lockdown, an open major or critical alert, or a server that is offline. Needs attention: an open
    minor or moderate alert, a pending restart, a failed update, or real-time protection off.
  </>
);

const TABS = ["overview", "details", "software", "patches", "antivirus", "encryption", "configurations", "admin-access", "jobs", "activity", "settings"] as const;

function DeleteDeviceDialog({ device, open, onClose }: { device: DeviceDetail; open: boolean; onClose: () => void }) {
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [uninstall, setUninstall] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const remove = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.del(`/rmm/devices/${device.id}`, uninstall ? { uninstall: 1 } : undefined);
      toast(`${deviceName(device)} deleted`);
      invalidate("list", "nav-counts", "dashboard");
      navigate(scope.to("/devices"));
    } catch (e) {
      setError(new Error(errorMessage(e)));
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title={`Delete ${deviceName(device)}?`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="danger" icon={Trash2} loading={busy} onClick={remove}>Delete device</Button>
        </>
      }
    >
      <div className="space-y-3.5 text-sm text-ink-700">
        <p>The device record, its inventory, metrics, alerts, and job history are removed. Tickets that mention the device are kept. This cannot be undone.</p>
        <Checkbox checked={uninstall} onChange={setUninstall} label="Also uninstall the agent from the device" />
        <p className="text-[13px] text-ink-500">
          {uninstall
            ? device.online ? "The agent is told to uninstall itself now." : "The device is offline, so the agent cannot be told to uninstall. It stays installed but does not enroll again on its own."
            : "If the agent stays installed, the device stops reporting and does not enroll again on its own. Running the install command on it adds it back."}
        </p>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

export default function DevicePage() {
  const { id: idParam } = useParams();
  const id = Number(idParam);
  const scope = useScope();
  // The header offers only what the role allows; each matches the permission of the route it calls.
  const canManage = useCan("devices.manage");
  const canRun = useCan("devices.run");
  const canIsolate = useCan("devices.isolate");
  const canRemote = useCan("remote.control");
  const canGuest = useCan("remote.guest");
  const canGhost = useCan("ghost.use");
  const canTicket = useCan("tickets.edit");
  const canJit = useCan("jit.view");
  const invalidate = useInvalidate();
  const navigate = useNavigate();
  const { toast, confirm } = useFeedback();
  const [sp, setSp] = useSearchParams();
  const tab = (TABS as readonly string[]).includes(sp.get("tab") ?? "") ? sp.get("tab")! : "overview";
  const [jobId, setJobId] = useState<number | null>(null);
  const [dialog, setDialog] = useState<null | "run" | "lockdown" | "maintenance" | "delete" | "remote" | "guest">(null);

  const { data: device, error, isLoading } = useQuery({
    queryKey: ["rmm-device", id],
    queryFn: () => api.get<DeviceDetail>(`/rmm/devices/${id}`),
    refetchInterval: 10_000,
    enabled: Number.isFinite(id),
  });
  // The Configurations tab's count; the tab itself reads the same query.
  const windows = device?.os_family === "windows";
  const configs = useDeviceConfigurations(id, Number.isFinite(id) && windows);
  const configCount = configs.data?.items?.length ?? 0;
  const configFailed = (configs.data?.items ?? []).filter((c) => c.state === "failed").length;

  const ops = useMemo<DeviceOps | null>(() => {
    if (!device) return null;
    const name = deviceName(device);
    const refresh = () => invalidate("list", "rmm-", "job", "nav-counts", "dashboard");
    const simple = async (fn: () => Promise<unknown>, done: string) => {
      try {
        await fn();
        toast(done);
        refresh();
      } catch (e) {
        toast(errorMessage(e), "error");
      }
    };
    return {
      device,
      refresh,
      openJob: setJobId,
      goToTab: (t, extra) => setSp({ ...(t === "overview" ? {} : { tab: t }), ...extra }),
      act: async (action, params = {}, opts = {}) => {
        if (opts.ask && !(await confirm(opts.ask))) return null;
        try {
          const res = await deviceAction(device.id, action, params);
          if (res.job_id) {
            setJobId(res.job_id);
            if (!res.online) toast(`${name} is offline. The job starts when it reconnects.`, "info");
          } else {
            toast(opts.done ?? `${actionLabel[action] ?? "Action"} requested${res.online ? "" : `. ${name} is offline, so it starts when the device reconnects`}`);
            // No job to watch (for example a patch install fans out into several jobs), so look again as the agent reports back.
            for (const ms of [2500, 6000, 12_000]) setTimeout(refresh, ms);
          }
          refresh();
          return res;
        } catch (e) {
          toast(errorMessage(e), "error");
          return null;
        }
      },
      engageLockdown: () => setDialog("lockdown"),
      releaseLockdown: async () => {
        if (!(await confirm({
          title: `Release lockdown on ${name}?`,
          message: "The device regains full network access. Only release it once you have confirmed it is clean.",
          confirmLabel: "Release lockdown", danger: true,
        }))) return;
        await simple(() => api.post(`/rmm/devices/${device.id}/release`), `Lockdown released on ${name}`);
      },
      startMaintenance: () => setDialog("maintenance"),
      endMaintenance: () => void simple(() => api.del(`/rmm/devices/${device.id}/maintenance`), "Maintenance mode ended"),
      deleteDevice: () => setDialog("delete"),
      runScript: () => setDialog("run"),
    };
  }, [device]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!Number.isFinite(id)) return <EmptyState icon={Monitor} title="Device not found" />;
  if (isLoading) return <Loading label="Loading device" />;
  if (!device || !ops || noPage(error, device)) {
    if (error instanceof ApiError && error.status === 404) {
      return (
        <EmptyState icon={Monitor} title="Device not found" action={<Link to={scope.to("/devices")}><Button>Back to devices</Button></Link>}>
          It may have been deleted, or the link is wrong.
        </EmptyState>
      );
    }
    return <ErrorNote error={error ?? new Error("The device could not be loaded.")} />;
  }

  const name = deviceName(device);
  const locked = device.isolation_desired;
  const approve = async (verb: "approve" | "reject") => {
    if (verb === "reject" && !(await confirm({ title: `Reject ${name}?`, message: "The agent stays dormant and the device is hidden from the device list.", confirmLabel: "Reject", danger: true }))) return;
    try {
      await api.post(`/rmm/devices/${device.id}/${verb}`);
      toast(verb === "approve" ? `${name} approved` : `${name} rejected`);
      ops.refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const menuSections: MenuItem[][] = [
    canRun ? [
      { label: "Restart", icon: RotateCw, onSelect: () => void ops.act("reboot", {}, { ask: { title: `Restart ${name}?`, message: "The device restarts right away. Anyone signed in will lose unsaved work.", confirmLabel: "Restart", danger: true } }) },
      { label: "Shut down", icon: Power, onSelect: () => void ops.act("shutdown", {}, { ask: { title: `Shut down ${name}?`, message: "The device powers off and cannot be managed until someone turns it back on.", confirmLabel: "Shut down", danger: true } }) },
      { label: "Refresh inventory", icon: RefreshCcw, onSelect: () => void ops.act("inventory") },
      { label: "Refresh policy", icon: ListRestart, onSelect: () => void ops.act("policy_refresh", {}, { done: `${name} applies its policy again now` }) },
    ] : [],
    canRun ? [
      { label: "Scan for updates", icon: ScanSearch, onSelect: () => void ops.act("patch_scan") },
      {
        label: "Install approved updates", icon: Download,
        onSelect: () => void ops.act("patch_install", {}, {
          ask: { title: `Install approved updates on ${name}?`, message: "Approved updates start installing now instead of waiting for the policy's install window. The device may restart if its policy allows it.", confirmLabel: "Install now" },
          done: "Installing approved updates",
        }),
      },
    ] : [],
    canRun ? [
      { label: "Antivirus quick scan", icon: ShieldCheck, onSelect: () => void ops.act("av_scan", { scan_type: "quick" }) },
      { label: "Antivirus full scan", icon: ShieldAlert, onSelect: () => void ops.act("av_scan", { scan_type: "full" }) },
      { label: "Update definitions", icon: Download, onSelect: () => void ops.act("av_update") },
    ] : [],
    [
      ...(canManage ? [device.in_maintenance
        ? { label: "End maintenance", icon: Wrench, onSelect: ops.endMaintenance }
        : { label: "Maintenance mode…", icon: Wrench, onSelect: ops.startMaintenance }] : []),
      ...(canIsolate ? [locked
        ? { label: "Release lockdown", icon: LockOpen, onSelect: ops.releaseLockdown }
        : { label: "Lockdown…", icon: Lock, danger: true, onSelect: ops.engageLockdown }] : []),
    ],
    canGuest && device.remote?.policy_enabled ? [{ label: "Invite a guest…", icon: UserPlus, onSelect: () => setDialog("guest") }] : [],
    canTicket ? [{ label: "New ticket", icon: Ticket, onSelect: () => navigate(scope.forClient(device.client_id, `/tickets?new=1&device_id=${device.id}`)) }] : [],
    canManage ? [{ label: "Delete device…", icon: Trash2, danger: true, onSelect: ops.deleteDevice }] : [],
  ];
  const menu = menuSections.filter((s) => s.length > 0).flatMap((s, i): MenuItem[] => (i ? ["separator", ...s] : s));
  const approving = device.approval === "pending" && canManage;
  const hasActions = approving || canGhost || canRemote || canRun || menu.length > 0;

  const os = [device.os_name, device.os_version].filter(Boolean).join(" ");
  const patchCount = device.patches_pending + device.patches_failed;
  return (
    <DeviceContext.Provider value={ops}>
      <Link to={devicesListBack(scope.to("/devices"))} className="mb-2 inline-flex items-center gap-1 text-[13px] font-medium text-ink-500 hover:text-ink-800">
        <ChevronLeft className="size-3.5" />Devices
      </Link>
      <PageHeader
        icon={deviceTypeIcon(deviceTypeOf(device))}
        title={
          <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <span className="truncate">{name}</span>
            <Badge tone={device.online ? "green" : "gray"} dot>{device.online ? "Online" : "Offline"}</Badge>
            {/* "Unknown" only means offline (workstations) or not approved yet, which the badge before it and the banner already say. */}
            {device.health !== "unknown" && (
              <span className="inline-flex items-center gap-1">
                <Badge tone={healthTone[device.health] ?? "gray"} dot>{healthLabel[device.health] ?? "Unknown"}</Badge>
                <HelpTip label="What decides health?">{HEALTH_HELP}</HelpTip>
              </span>
            )}
          </span>
        }
        subtitle={
          <>
            <MetaList>
              <ClientLink id={device.client_id} name={device.client_name} />
              {os && <span>{os}</span>}
              {device.last_user && <span>Last user {device.last_user}</span>}
              <span>{device.online && device.connected_since ? <>Connected <Ago ts={device.connected_since} /></> : <>Last seen <Ago ts={device.last_seen_at} empty="never" /></>}</span>
              {name !== device.hostname && <span>Host name {device.hostname}</span>}
            </MetaList>
            <DeviceBadges d={device} />
            {device.safe_mode && (
              <span className="inline-flex items-center gap-1">
                <Badge tone="yellow">Safe mode</Badge>
                <HelpTip>
                  The agent was started for development with --safe. It refuses installs, patching, restarts, antivirus and BitLocker changes, and
                  lockdown; scripts still run.
                </HelpTip>
              </span>
            )}
          </>
        }
        actions={hasActions && (
          <>
            {approving && (
              <>
                <Button variant="primary" icon={UserCheck} onClick={() => void approve("approve")}>Approve</Button>
                <Button icon={UserX} onClick={() => void approve("reject")}>Reject</Button>
              </>
            )}
            {canGhost && <GhostButton deviceId={device.id} osFamily={device.os_family} />}
            {canRemote && <RemoteControlButton device={device} onStart={() => setDialog("remote")} />}
            {/* One primary action at a time: remote control when it is available, otherwise running a script. */}
            {canRun && <Button variant={approving || (canRemote && device.remote_ready) ? "secondary" : "primary"} icon={Play} onClick={ops.runScript}>Run script</Button>}
            {menu.length > 0 && <Menu trigger={<Button>Actions<ChevronDown className="size-4 text-ink-400" /></Button>} items={menu} />}
          </>
        )}
      />
      {device.approval === "pending" && (
        <Banner tone="purple" icon={UserCheck}>This device is waiting for approval. Its agent stays dormant, so no monitoring, scripts, or patching run until you approve it.</Banner>
      )}
      <DeviceClaims device={device} canManage={canManage} onDone={ops.refresh} />
      {device.isolation_desired !== device.isolation_actual && (
        <Banner tone="yellow" icon={Lock}>
          {device.isolation_desired ? "Lockdown has been requested." : "Lockdown release has been requested."} Waiting for the agent to apply it{device.online ? "." : "; the device is offline, so it applies when the device reconnects."}
        </Banner>
      )}
      <TabBar
        value={tab}
        onChange={(t) => ops.goToTab(t)}
        tabs={[
          { id: "overview", label: "Overview", count: device.open_alerts, alert: true },
          { id: "details", label: "Details" },
          { id: "software", label: "Software", count: device.software_count },
          { id: "patches", label: "Patching", count: patchCount, alert: device.patches_failed > 0 },
          { id: "antivirus", label: "Antivirus", count: device.active_threats, alert: true },
          { id: "encryption", label: "Encryption" },
          ...(windows ? [{ id: "configurations", label: "Configurations", count: configFailed || configCount, alert: configFailed > 0 }] : []),
          ...(canJit ? [{ id: "admin-access", label: "Admin access" }] : []),
          { id: "jobs", label: "Jobs", count: device.jobs_active },
          { id: "activity", label: "Activity" },
          { id: "settings", label: "Settings" },
        ]}
      />
      <GuestLiveBanner deviceId={device.id} />
      {tab === "overview" && <OverviewTab />}
      {tab === "details" && <DetailsTab />}
      {tab === "encryption" && <EncryptionTab />}
      {tab === "configurations" && <ConfigurationsTab />}
      {tab === "admin-access" && canJit && <AdminAccessTab />}
      {tab === "software" && <SoftwareTab />}
      {tab === "patches" && <PatchesTab />}
      {tab === "antivirus" && <AntivirusTab />}
      {tab === "jobs" && <JobsTab />}
      {tab === "activity" && <ActivityTab />}
      {tab === "settings" && <SettingsTab />}

      <JobDrawer jobId={jobId} onClose={() => { setJobId(null); ops.refresh(); }} />
      <RunScriptDialog open={dialog === "run"} onClose={() => setDialog(null)} deviceIds={[device.id]} targetLabel={name} onStarted={(j) => { if (j) setJobId(j); }} />
      <LockdownDialog open={dialog === "lockdown"} onClose={() => setDialog(null)} targets={{ ids: [device.id], label: name }} />
      <MaintenanceDialog open={dialog === "maintenance"} onClose={() => setDialog(null)} targets={{ ids: [device.id], label: name }} />
      <DeleteDeviceDialog device={device} open={dialog === "delete"} onClose={() => setDialog(null)} />
      {dialog === "remote" && canRemote && <RemoteControlDialog device={device} onClose={() => { setDialog(null); ops.refresh(); }} />}
      {dialog === "guest" && canGuest && <GuestInviteDialog device={device} onClose={() => setDialog(null)} />}
    </DeviceContext.Provider>
  );
}
