// Device grid: health-first list of every managed device with URL-synced filters, saved groups, and bulk actions.
import { useQuery } from "@tanstack/react-query";
import {
  Bookmark, BookmarkPlus, ChevronDown, Download, FolderOpen, FolderPlus, ListFilter, ListRestart, Lock, LockOpen, Monitor, MoreHorizontal, Play, Power, RefreshCcw, RotateCw, ScanSearch, ScreenShare,
  ShieldCheck, SlidersHorizontal, UserCheck, UserX, Wrench,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import { useAddDevice } from "./AddDevice";
import { HealthIcon, OnlineDot } from "@/components/bits";
import { RunScriptDialog } from "@/components/jobs";
import { DataTable, type Column } from "@/components/table";
import { Button, Checkbox, EmptyState, ErrorNote, Field, HelpTip, IconButton, Input, Menu, Modal, PageHeader, Select, Textarea, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCan, useInvalidate, useMode, useScope } from "@/lib/scope";
import { bulkAction } from "./actions";
import { useBulkUpdateAgent } from "./agentUpdates";
import { BulkResultDialog, LockdownDialog, MaintenanceDialog, type BulkOutcome } from "./dialogs";
import {
  FolderDrawer, FolderIndex, FolderTree, MoveIcon, MoveToFolderDialog, NewFolderDialog, startDeviceDrag, useDropDevices, useFolders, useMoveFolder, type Folder,
} from "./folders";
import { BOOLEAN_FILTERS, DEVICE_FILTER_KEYS, filterLabel, groupFilters, type DeviceGroup } from "./deviceFilters";
import { useRememberDevicesList, useUrlList } from "./lists";
import { Ago, Banner, ClientLink, dash, DeviceBadges, DeviceTypeIcon, FilterChip, MiniMeter, Pop } from "./parts";
import { UPDATES_KNOWN_DAYS, updatesKnown } from "./patchScans";
import { RemoteControlDialog } from "./RemoteControlDialog";
import { deviceName, memPercent, worstDisk, type BulkResult, type Device, type Policy } from "./types";


/** Text input that applies its value on Enter or when it loses focus, so the list is not refetched on every keystroke. */
function CommitInput({ value, onCommit, placeholder }: { value: string; onCommit: (v: string) => void; placeholder?: string }) {
  const [draft, setDraft] = useState(value);
  useEffect(() => setDraft(value), [value]);
  return (
    <Input
      value={draft}
      placeholder={placeholder}
      onChange={(e) => setDraft(e.target.value)}
      onBlur={() => draft.trim() !== value && onCommit(draft.trim())}
      onKeyDown={(e) => { if (e.key === "Enter") onCommit(draft.trim()); }}
    />
  );
}

function SaveGroupDialog({ open, onClose, filters, onSaved }: { open: boolean; onClose: () => void; filters: Record<string, string>; onSaved: () => void }) {
  const { toast } = useFeedback();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [shared, setShared] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (open) { setName(""); setDescription(""); setShared(true); setError(null); }
  }, [open]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/rmm/groups", { name: name.trim(), description: description.trim() || null, filters, shared });
      toast(`Group "${name.trim()}" saved`);
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const summary = Object.entries(filters).map(([k, v]) => filterLabel(k, v)).join(" · ");
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title="Save as group"
      description="A group is a saved search: it always shows the devices that match right now. Unlike a folder, it applies no policies."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="group-form" loading={busy} disabled={!name.trim()}>Save group</Button>
        </>
      }
    >
      <form id="group-form" onSubmit={submit} className="space-y-3.5">
        <Field label="Name" required><Input required autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="Servers needing a restart" /></Field>
        <Field label="Description"><Textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
        <Checkbox checked={shared} onChange={setShared} label="Share with all technicians" />
        <p className="rounded-md bg-ink-50 px-3 py-2 text-[12.5px] text-ink-600"><span className="font-medium text-ink-800">Filters:</span> {summary}</p>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

export default function Devices() {
  const scope = useScope();
  const addDevice = useAddDevice();
  // Each bulk action needs the permission of its single-device route (the server checks the same).
  const canManage = useCan("devices.manage");
  const canRun = useCan("devices.run");
  const canIsolate = useCan("devices.isolate");
  const canBulk = canManage || canRun || canIsolate;
  const canRemote = useCan("remote.control");
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const list = useUrlList<Device>("/rmm/devices", scope.query, { keys: DEVICE_FILTER_KEYS, refetchInterval: 15_000 });
  useRememberDevicesList();
  const f = list.filters;
  const [selected, setSelected] = useState<Set<string | number>>(new Set());
  const [dialog, setDialog] = useState<null | "run" | "lockdown" | "maintenance" | "move" | "save-group">(null);
  const canEditFolders = useCan("automation.edit");
  // Polled with the device list, so the counts follow devices that enroll, are approved, or are removed.
  const folderList = useFolders(scope.clientId, true, 15_000);
  const { single } = useMode();
  const folders = useMemo(() => new FolderIndex(folderList.data?.items ?? [], single), [folderList.data, single]);
  const [openFolder, setOpenFolder] = useState<number | null>(null);
  const [newIn, setNewIn] = useState<Folder | null>(null);
  const folderFilter = f.folder_id ? Number(f.folder_id) : null;
  const selectedFolder = folderFilter !== null ? folders.byId.get(folderFilter) : undefined;
  const navigate = useNavigate();
  const [outcome, setOutcome] = useState<BulkOutcome | null>(null);
  const [busy, setBusy] = useState(false);
  const [remoteFor, setRemoteFor] = useState<Device | null>(null);

  // Names of every device seen, so bulk results can name the devices that failed even after the list refreshes.
  const names = useRef(new Map<number, string>());
  const clientsOf = useRef(new Map<number, number>());
  for (const d of list.rows) {
    names.current.set(d.id, deviceName(d));
    clientsOf.current.set(d.id, d.client_id);
  }

  const filterKey = JSON.stringify(f) + list.q;
  useEffect(() => setSelected(new Set()), [filterKey, scope.clientId]);

  const pending = useQuery({
    queryKey: ["list", "/rmm/devices", "pending-count", scope.query],
    queryFn: () => api.get<List<Device>>("/rmm/devices", { ...scope.query, approval: "pending", limit: 1 }),
    refetchInterval: 30_000,
  });
  const groups = useQuery({ queryKey: ["rmm-groups"], queryFn: () => api.get<List<DeviceGroup>>("/rmm/groups", { limit: 200 }), staleTime: 30_000 });
  const policies = useQuery({ queryKey: ["rmm-policies"], queryFn: () => api.get<List<Policy>>("/rmm/policies", { limit: 500 }), staleTime: 30_000 });

  const savable = useMemo(() => {
    const out: Record<string, string> = { ...f };
    if (list.q.trim()) out.q = list.q.trim();
    return out;
  }, [f, list.q]);
  const hasFilters = Object.keys(savable).length > 0;
  // Filters other than the folder, which the folder bar shows and the tree (or folder select) changes.
  const hasOtherFilters = Object.keys(savable).some((k) => k !== "folder_id");
  const activeGroup = groups.data?.items.find((g) => {
    const gf = g.filters ?? {};
    const keys = Object.keys(gf);
    return keys.length > 0 && keys.length === Object.keys(savable).length && keys.every((k) => String(gf[k]) === savable[k]);
  });

  const ids = [...selected].map(Number);
  const targets = { ids, label: plural(ids.length, "device") };
  const refresh = () => invalidate("list", "rmm-", "nav-counts", "dashboard");

  const report = (title: string, result: BulkResult) => {
    const failed = result.failed ?? [];
    if (failed.length === 0 && !result.warnings?.length) toast(`${title}: done on ${plural(result.done, "device")}`);
    else setOutcome({ title, result, names: new Map(names.current) });
    setSelected(new Set());
    refresh();
  };
  const bulk = async (title: string, action: string, params?: Record<string, unknown>, ask?: { message: string; confirmLabel: string; danger?: boolean }) => {
    if (ask && !(await confirm({ title: `${title} on ${targets.label}?`, ...ask }))) return;
    setBusy(true);
    try {
      report(title, await bulkAction(ids, action, params));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };

  const dropDevices = useDropDevices((title, r) => report(title, r));
  const moveFolder = useMoveFolder(folders);
  const updateAgent = useBulkUpdateAgent(targets, (r) => report("Update agent", r));
  const viewingPending = f.approval === "pending";
  const claimed = useQuery({
    queryKey: ["list", "/rmm/devices", "claims-count", scope.query],
    queryFn: () => api.get<List<Device>>("/rmm/devices", { ...scope.query, claims: true, approval: "all", limit: 1 }),
    refetchInterval: 60_000,
  });
  const manageItems: MenuItem[] = canManage ? [
    { label: "Maintenance mode…", icon: Wrench, onSelect: () => setDialog("maintenance") },
    { label: "End maintenance", icon: Wrench, onSelect: () => void bulk("End maintenance", "end_maintenance") },
    { label: "Move to folder…", icon: MoveIcon, onSelect: () => setDialog("move") },
    updateAgent.item,
  ] : [];
  const runItems: MenuItem[] = canRun ? [
    { label: "Refresh policy", icon: ListRestart, onSelect: () => void bulk("Refresh policy", "policy_refresh") },
    {
      label: "Turn on Defender protections…", icon: Power,
      onSelect: () => void bulk("Turn on Defender protections", "av_enable", { all: true }, {
        message: "On each device the agent turns on every Microsoft Defender protection that is off (real-time protection, behavior monitoring, " +
          "download and attachment scanning, cloud-delivered protection, potentially unwanted app blocking, and network protection) and reports what " +
          "stayed off and why. Tamper protection cannot be turned on this way.",
        confirmLabel: "Turn on",
      }),
    },
  ] : [];
  const isolateItems: MenuItem[] = canIsolate ? [
    { label: "Lock down…", icon: Lock, danger: true, onSelect: () => setDialog("lockdown") },
    {
      label: "Release lockdown", icon: LockOpen,
      onSelect: () => void bulk("Release lockdown", "release", undefined, { message: "The selected devices regain full network access. Only release devices you have confirmed are clean.", confirmLabel: "Release lockdown", danger: true }),
    },
  ] : [];
  const upper = [...manageItems, ...runItems];
  const moreItems: MenuItem[] = upper.length && isolateItems.length ? [...upper, "separator", ...isolateItems] : [...upper, ...isolateItems];
  const approving = viewingPending && canManage;
  const bulkBar = canBulk && (
    <>
      {approving && (
        <>
          <Button size="sm" variant="primary" icon={UserCheck} disabled={busy} onClick={() => void bulk("Approve", "approve")}>Approve</Button>
          <Button size="sm" icon={UserX} disabled={busy} onClick={() => void bulk("Reject", "reject", undefined, { message: "Rejected devices stay dormant and are hidden from the device list.", confirmLabel: "Reject", danger: true })}>Reject</Button>
        </>
      )}
      {canRun && (
        <>
          <Button size="sm" variant={approving ? "secondary" : "primary"} icon={Play} onClick={() => setDialog("run")}>Run script</Button>
          <Button size="sm" icon={RotateCw} disabled={busy} onClick={() => void bulk("Restart", "reboot", {}, { message: "The devices restart right away. Anyone signed in will lose unsaved work.", confirmLabel: "Restart", danger: true })}>Restart</Button>
          <Button size="sm" icon={ScanSearch} disabled={busy} onClick={() => void bulk("Scan for updates", "patch_scan")}>Scan for updates</Button>
          <Button size="sm" icon={Download} disabled={busy} onClick={() => void bulk("Install approved updates", "patch_install", {}, { message: "Approved updates start installing now instead of waiting for the policy's install window. Devices may restart if their policy allows it.", confirmLabel: "Install now" })}>Install approved updates</Button>
          <Button size="sm" icon={ShieldCheck} disabled={busy} onClick={() => void bulk("Antivirus scan", "av_scan", { scan_type: "quick" })}>Antivirus scan</Button>
        </>
      )}
      {moreItems.length > 0 && <Menu align="start" trigger={<Button size="sm" icon={MoreHorizontal}>More</Button>} items={moreItems} />}
    </>
  );

  const offline = (d: Device) => !d.online;
  const columns: Column<Device>[] = [
    { key: "health", header: "", className: "w-8 pr-0", cell: (d) => <HealthIcon health={d.health} maintenance={d.in_maintenance} /> },
    {
      key: "hostname", header: "Device", sort: true,
      cell: (d) => (
        <div className="flex min-w-0 items-center gap-2.5">
          <OnlineDot online={d.online} />
          <div className="min-w-0">
            <div className="flex max-w-56 items-center gap-1.5">
              <DeviceTypeIcon device={d} />
              <Link to={scope.forClient(d.client_id, `/devices/${d.id}`)} className="min-w-0 truncate font-medium text-ink-900 hover:text-brand-700">{deviceName(d)}</Link>
            </div>
            <div className="max-w-56 truncate text-[12px] text-ink-500">{d.os_name ?? "Unknown OS"}</div>
            {/* Below 1600px the Client column is hidden so the list fits beside the folders; the client shows here. */}
            {!scope.clientId && <div className="max-w-56 truncate text-[12px] text-ink-500 min-[1600px]:hidden">{d.client_name}</div>}
          </div>
        </div>
      ),
    },
    ...(scope.clientId ? [] : [{
      key: "client", header: "Client", sort: true, className: "hidden max-w-44 min-[1600px]:table-cell",
      cell: (d: Device) => <div className="truncate"><ClientLink id={d.client_id} name={d.client_name} /></div>,
    } satisfies Column<Device>]),
    { key: "last_user", header: "Last user", sort: true, className: "hidden min-[1800px]:table-cell max-w-40", cell: (d) => (d.last_user ? <div className="truncate text-ink-700">{d.last_user}</div> : dash) },
    {
      key: "os", header: "OS version", sort: true, className: "hidden min-[2000px]:table-cell",
      cell: (d) => (d.os_version || d.os_build ? <span className="whitespace-nowrap text-ink-700 tabular-nums">{[d.os_version, d.os_build].filter(Boolean).join(" · ")}</span> : dash),
    },
    { key: "cpu", header: "CPU", sort: true, className: "w-14", cell: (d) => <MiniMeter value={d.metrics?.cpu_percent} dim={offline(d)} /> },
    { key: "mem", header: "Memory", sort: true, className: "w-14", cell: (d) => <MiniMeter value={memPercent(d.metrics)} dim={offline(d)} /> },
    { key: "disk", header: "Disk", sort: true, className: "w-14", cell: (d) => <MiniMeter value={worstDisk(d.metrics, d.unmonitored_volumes)} dim={offline(d)} /> },
    {
      key: "patches", header: "Updates", sort: true, className: "hidden whitespace-nowrap min-[1440px]:table-cell",
      cell: (d) => {
        const p = d.patch_summary;
        if (!p?.pending && !p?.failed) {
          return updatesKnown(p) ? <span className="text-ink-300 tabular-nums">0</span>
            : <Tooltip content={`No full search for Windows updates in the last ${UPDATES_KNOWN_DAYS} days`}><span className="text-ink-500">Not known</span></Tooltip>;
        }
        return (
          <Link to={scope.forClient(d.client_id, `/devices/${d.id}?tab=patches`)} className="inline-flex items-center gap-1.5 tabular-nums hover:underline">
            {!!p.pending && <span className="font-medium text-ink-800">{p.pending} pending</span>}
            {!!p.failed && <span className="font-medium text-red-600">{p.failed} failed</span>}
          </Link>
        );
      },
    },
    {
      key: "last_seen_at", header: "Last seen", sort: true,
      cell: (d) => (d.online ? <span className="font-medium whitespace-nowrap text-emerald-700">Online</span> : <Ago ts={d.last_seen_at} className="text-ink-600" empty={<span className="text-ink-400">Never</span>} />),
    },
    { key: "state", header: "Status", className: "min-w-28", cell: (d) => <DeviceBadges d={d} compact /> },
    // Shown only on devices that can be connected to right now; the device page explains why when one cannot.
    ...(canRemote ? [{
      key: "remote", header: "", className: "w-9 pl-0",
      cell: (d: Device) => (d.remote_ready ? <IconButton size="sm" label="Remote control" icon={ScreenShare} onClick={() => setRemoteFor(d)} /> : null),
    } satisfies Column<Device>] : []),
  ];

  // Role, health, state and folder have their own controls (the folder: the tree, or the select below 1440px), so they get no chip.
  const ownControl = ["role", "health", "online", "folder_id"];
  const moreCount = Object.keys(f).filter((k) => !ownControl.includes(k)).length;
  const bool = (key: string, label: string) => (
    <Field key={key} label={label}>
      <Select value={f[key] ?? ""} onChange={(e) => list.setFilter(key, e.target.value)}>
        <option value="">Any</option>
        <option value="true">Yes</option>
        <option value="false">No</option>
      </Select>
    </Field>
  );

  const chips = Object.entries(f).filter(([k]) => !ownControl.includes(k)).map(([k, v]) => (
    <FilterChip key={k} label={filterLabel(k, v, { policies: policies.data?.items, groups: groups.data?.items, folder: (id) => folders.path(id) })} onRemove={() => list.setFilter(k, null)} />
  ));

  const groupItems: MenuItem[] = [
    ...(groups.data?.items.length ? [{ heading: "Load a group" } as MenuItem] : []),
    ...(groups.data?.items ?? []).map((g): MenuItem => ({ label: g.name, icon: Bookmark, onSelect: () => list.replaceFilters(groupFilters(g)) })),
    ...(groups.data?.items.length ? ["separator" as MenuItem] : []),
    // Saved groups are written through /rmm/groups, which needs devices.manage.
    ...(canManage ? [{ label: "Save current filters as group…", icon: BookmarkPlus, disabled: !hasFilters, onSelect: () => setDialog("save-group") } as MenuItem] : []),
    { label: canManage ? "Manage groups…" : "All groups…", icon: SlidersHorizontal, onSelect: () => navigate(scope.to("/device-groups")) },
  ];

  // Below 1440px the folder tree is hidden so the device columns fit, and the folder filter is a select in the toolbar.
  const folderPicker = (
    <Select className="w-44 min-[1440px]:hidden" aria-label="Folder" value={folderFilter ?? ""} onChange={(e) => list.setFilter("folder_id", e.target.value || null)}>
      <option value="">All folders</option>
      {folders.roots.filter((r) => !scope.clientId || r.client_id === scope.clientId).flatMap((r) => folders.flat(r.client_id!)).map(({ folder: fo, depth }) => (
        <option key={fo.id} value={fo.id}>{"\u00a0\u00a0".repeat(depth)}{fo.name}</option>
      ))}
    </Select>
  );

  const toolbar = (
    <>
      {folderPicker}
      <Select className="w-36" aria-label="Role" value={f.role ?? ""} onChange={(e) => list.setFilter("role", e.target.value)}>
        <option value="">All roles</option>
        <option value="server">Servers</option>
        <option value="workstation">Workstations</option>
      </Select>
      <Select className="w-40" aria-label="Health" value={f.health ?? ""} onChange={(e) => list.setFilter("health", e.target.value)}>
        <option value="">Any health</option>
        <option value="attention,unhealthy">Has issues</option>
        <option value="unhealthy">Unhealthy</option>
        <option value="attention">Needs attention</option>
        <option value="healthy">Healthy</option>
        <option value="unknown">Unknown</option>
      </Select>
      <Select className="w-32" aria-label="Online state" value={f.online ?? ""} onChange={(e) => list.setFilter("online", e.target.value)}>
        <option value="">Any state</option>
        <option value="true">Online</option>
        <option value="false">Offline</option>
      </Select>
      <Pop
        className="w-[30rem] max-w-[calc(100vw-2rem)]"
        trigger={
          <Button icon={ListFilter}>
            More filters
            {moreCount > 0 && <span className="rounded-full bg-brand-600 px-1.5 text-[11px] font-semibold text-white tabular-nums">{moreCount}</span>}
          </Button>
        }
      >
        <div className="grid grid-cols-2 gap-x-4 gap-y-3">
          <Field label="Approval">
            <Select value={f.approval ?? ""} onChange={(e) => list.setFilter("approval", e.target.value)}>
              <option value="">Approved</option>
              <option value="pending">Pending approval</option>
              <option value="rejected">Rejected</option>
              <option value="all">Any state</option>
            </Select>
          </Field>
          <Field label="Policy">
            <Select value={f.policy_id ?? ""} onChange={(e) => list.setFilter("policy_id", e.target.value)}>
              <option value="">Any policy</option>
              {policies.data?.items.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </Select>
          </Field>
          <Field label="Operating system contains"><CommitInput value={f.os ?? ""} onCommit={(v) => list.setFilter("os", v)} placeholder="Windows 11" /></Field>
          <Field label="Has software containing"><CommitInput value={f.software ?? ""} onCommit={(v) => list.setFilter("software", v)} placeholder="Chrome" /></Field>
          {BOOLEAN_FILTERS.map(([k, label]) => bool(k, label))}
        </div>
        <p className="mt-3 text-[12px] text-ink-500">Text filters apply when you press Enter or leave the field.</p>
      </Pop>
      {chips}
      {hasOtherFilters && <Button variant="ghost" size="sm" onClick={() => list.replaceFilters(f.folder_id ? { folder_id: f.folder_id } : {})}>Clear filters</Button>}
    </>
  );

  const pendingCount = pending.data?.total ?? 0;
  const claimedCount = claimed.data?.total ?? 0;
  return (
    <>
      <PageHeader
        icon={Monitor}
        title="Devices"
        subtitle={<><span className="tabular-nums">{plural(list.total, "device")}{hasFilters ? " match" : ""}</span><ScopeNote /></>}
        actions={
          <>
            <Menu
              trigger={<Button icon={Bookmark}>{activeGroup ? <span className="max-w-40 truncate">Group: {activeGroup.name}</span> : "Groups"}<ChevronDown className="size-3.5 text-ink-400" /></Button>}
              items={groupItems.length ? groupItems : [{ label: "No groups yet", onSelect: () => {}, disabled: true }]}
            />
            <Button icon={RefreshCcw} onClick={list.refetch}>Refresh</Button>
            {canManage && <Button variant="primary" icon={Download} onClick={addDevice}>Add device</Button>}
          </>
        }
      />
      {pendingCount > 0 && !viewingPending && (
        <Banner tone="purple" icon={UserCheck} action={<Button size="sm" onClick={() => list.replaceFilters({ approval: "pending" })}>Review</Button>}>
          <strong className="font-semibold">{plural(pendingCount, "device")}</strong> {pendingCount === 1 ? "is" : "are"} waiting for approval. The agent stays dormant until you approve it.
        </Banner>
      )}
      {claimedCount > 0 && f.claims !== "true" && (
        <Banner tone="purple" icon={UserCheck} action={<Button size="sm" onClick={() => list.replaceFilters({ claims: "true", approval: "all" })}>Review</Button>}>
          <strong className="font-semibold">{plural(claimedCount, "device")}</strong> {claimedCount === 1 ? "has" : "have"} a computer that enrolled again and could not prove that it is the same one. It gets nothing until you accept it.
        </Banner>
      )}
      <div className="flex items-start gap-4">
      <aside className="sticky top-0 hidden w-64 shrink-0 rounded-xl border border-ink-200 bg-white p-2 shadow-card min-[1440px]:block">
        <div className="flex items-center justify-between px-1.5 pb-1.5">
          <h2 className="flex items-center gap-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
            Folders
            <HelpTip side="right">
              Each device sits in one folder{single ? "" : " of its client"}. A folder's policies apply to the devices in it and in its subfolders, and the deeper
              level wins. Groups are different: saved searches that apply nothing.
              {canManage ? " Drag a device onto a folder to move it, or select several and drag them together." : ""}
              {canEditFolders ? " Drag a folder onto another to move it there." : ""}
            </HelpTip>
          </h2>
          {canEditFolders && (scope.clientId || selectedFolder) && (
            <Button size="sm" variant="ghost" icon={FolderPlus} onClick={() => setNewIn(selectedFolder ?? (scope.clientId ? folders.root(scope.clientId) ?? null : null))}>New</Button>
          )}
        </div>
        {folderList.error ? <ErrorNote error={folderList.error} /> : (
          <FolderTree
            folders={folders} clientId={scope.clientId} selected={folderFilter}
            onSelect={(id) => list.setFilter("folder_id", id === null ? null : String(id))}
            onOpen={(fo) => setOpenFolder(fo.id)} onNewFolder={canEditFolders ? setNewIn : undefined}
            onDropDevices={dropDevices} onMoveFolder={moveFolder}
          />
        )}
      </aside>
      <div className="min-w-0 flex-1">
      {selectedFolder && (
        <div className="mb-3 flex flex-wrap items-center gap-2 rounded-xl border border-ink-200 bg-white px-3 py-2 text-[13px] shadow-card">
          <FolderOpen className="size-4 text-brand-600" />
          <span className="font-medium text-ink-900">{folders.path(selectedFolder.id)}</span>
          <span className="text-ink-500">· {selectedFolder.policies.length ? selectedFolder.policies.map((p) => p.name).join(", ") : "no policies at this level"}</span>
          <Button size="sm" variant="ghost" icon={SlidersHorizontal} className="ml-auto" onClick={() => setOpenFolder(selectedFolder.id)}>Policies and settings</Button>
        </div>
      )}
      <DataTable
        columns={columns}
        list={list}
        onRowDragStart={dropDevices ? (d, e) => startDeviceDrag(e, selected.has(d.id) ? [...selected].map(Number) : [d.id], clientsOf.current) : undefined}
        rowHref={(d) => scope.forClient(d.client_id, `/devices/${d.id}`)}
        searchPlaceholder="Search devices…"
        toolbar={toolbar}
        selected={canBulk ? selected : undefined}
        onSelect={canBulk ? setSelected : undefined}
        bulk={bulkBar}
        empty={
          hasOtherFilters ? (
            <EmptyState icon={ListFilter} title="No devices match these filters" action={<Button onClick={() => list.replaceFilters(f.folder_id ? { folder_id: f.folder_id } : {})}>Clear filters</Button>} />
          ) : selectedFolder ? (
            <EmptyState icon={FolderOpen} title="No devices in this folder">{canManage ? "Select devices, then choose More › Move to folder." : null}</EmptyState>
          ) : (
            <EmptyState icon={Monitor} title="No devices yet" action={canManage && <Button variant="primary" icon={Download} onClick={addDevice}>Add device</Button>}>
              Install the agent on a computer to start monitoring it.
            </EmptyState>
          )
        }
      />
      </div>
      </div>
      <FolderDrawer folder={openFolder !== null ? folders.byId.get(openFolder) ?? null : null} folders={folders} onClose={() => setOpenFolder(null)} onNewFolder={canEditFolders ? setNewIn : undefined} />
      <NewFolderDialog parent={newIn} folders={folders} onClose={() => setNewIn(null)} onCreated={(id) => list.setFilter("folder_id", String(id))} />
      <MoveToFolderDialog open={dialog === "move"} onClose={() => setDialog(null)} targets={targets} clientsOf={clientsOf.current} onDone={(r) => report("Move to folder", r)} />
      <RunScriptDialog open={dialog === "run"} onClose={() => setDialog(null)} deviceIds={ids} targetLabel={targets.label} onStarted={() => { setSelected(new Set()); refresh(); }} />
      <LockdownDialog open={dialog === "lockdown"} onClose={() => setDialog(null)} targets={targets} onDone={(r) => (r ? report("Lockdown", r) : setSelected(new Set()))} />
      <MaintenanceDialog open={dialog === "maintenance"} onClose={() => setDialog(null)} targets={targets} onDone={(r) => (r ? report("Maintenance mode", r) : setSelected(new Set()))} />
      <SaveGroupDialog open={dialog === "save-group"} onClose={() => setDialog(null)} filters={savable} onSaved={() => invalidate("rmm-groups")} />
      {updateAgent.dialog}
      <BulkResultDialog outcome={outcome} onClose={() => setOutcome(null)} />
      {remoteFor && canRemote && <RemoteControlDialog device={remoteFor} onClose={() => setRemoteFor(null)} />}
    </>
  );
}
