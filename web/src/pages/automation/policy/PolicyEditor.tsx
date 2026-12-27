// Policy editor: header fields, a section list on the left, and the selected section on the right.
// The policy's own `config` is edited here; inherited values come from the parent's merged settings.
import { useQuery } from "@tanstack/react-query";
import {
  Activity, AppWindow, ArrowLeft, BellRing, CalendarClock, FileDown, Settings2, Folder, Ghost, GitBranch, Globe2, ListRestart, Lock, Monitor, PackagePlus, RefreshCcw, Save, ScreenShare, ShieldAlert, SlidersHorizontal,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { OnlineDot } from "@/components/bits";
import { Badge, Button, Card, cx, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, MetaList, PageHeader, Select, Switch, Tabs, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage, type List } from "@/lib/api";
import { plural, timeAgo } from "@/lib/format";
import { useCan, useCanWrite, useInvalidate, useMode, useScope } from "@/lib/scope";
import { validateSchedule, type Schedule } from "../ScheduleEditor";
import { isJsonEqual, SaveBar, useUnsavedGuard } from "../shared";
import { chocoProxyProblem, type ChocoProxy } from "./chocoProxy";
import { PolicyProvider } from "./frame";
import { getPath, isObj, listEntries, mergeConfig, type Obj } from "./inherit";
import AdminAccessSection, { AdminAccessIcon } from "./sections/AdminAccess";
import AgentTraySection from "./sections/AgentTray";
import AgentUpdateSection, { AgentUpdateIcon } from "./sections/AgentUpdate";
import AntivirusSection from "./sections/Antivirus";
import ConditionsSection from "./sections/Conditions";
import ConfigurationsSection from "./sections/Configurations";
import DesktopPreviewSection, { DesktopPreviewIcon } from "./sections/DesktopPreview";
import FilesSection from "./sections/Files";
import GhostShellSection from "./sections/GhostShell";
import LockdownSection from "./sections/Lockdown";
import PatchingSection from "./sections/Patching";
import RemoteSection from "./sections/Remote";
import ScheduledScriptsSection from "./sections/ScheduledScripts";
import SoftwareSection from "./sections/Software";
import ThirdPartySection from "./sections/ThirdParty";
import { classLabel, descendantIds, DEVICE_CLASSES, usePolicies, type DeviceClass, type PolicyAssignment, type PolicyDetail } from "./types";

type SectionDef = {
  id: string; label: string; icon: LucideIcon; component: () => ReactNode;
  /** Top-level object keys of the config this section edits. */
  keys?: string[];
  /** Path of the id-keyed list this section edits. */
  list?: string[];
};

const SECTIONS: SectionDef[] = [
  { id: "conditions", label: "Conditions", icon: BellRing, component: ConditionsSection, list: ["conditions"] },
  { id: "scripts", label: "Scheduled scripts", icon: CalendarClock, component: ScheduledScriptsSection, list: ["scripts"] },
  { id: "software", label: "Software deployment", icon: PackagePlus, component: SoftwareSection, list: ["software", "packages"] },
  { id: "files", label: "Files", icon: FileDown, component: FilesSection, list: ["files"] },
  { id: "configurations", label: "Configurations", icon: Settings2, component: ConfigurationsSection, list: ["configurations"] },
  { id: "third-party", label: "Third-party updates", icon: AppWindow, component: ThirdPartySection, keys: ["third_party"] },
  { id: "patching", label: "Windows updates", icon: RefreshCcw, component: PatchingSection, keys: ["patching"] },
  { id: "antivirus", label: "Antivirus", icon: ShieldAlert, component: AntivirusSection, keys: ["antivirus"] },
  { id: "lockdown", label: "Lockdown", icon: Lock, component: LockdownSection, keys: ["lockdown"] },
  { id: "remote", label: "Remote access", icon: ScreenShare, component: RemoteSection, keys: ["remote"] },
  { id: "ghost", label: "Ghost Shell", icon: Ghost, component: GhostShellSection, keys: ["ghost"] },
  { id: "admin-access", label: "Admin access", icon: AdminAccessIcon, component: AdminAccessSection, keys: ["jit"] },
  { id: "desktop-preview", label: "Desktop previews", icon: DesktopPreviewIcon, component: DesktopPreviewSection, keys: ["desktop_preview"] },
  { id: "agent", label: "Agent and tray", icon: Activity, component: AgentTraySection, keys: ["agent", "tray"] },
  { id: "agent-update", label: "Agent updates", icon: AgentUpdateIcon, component: AgentUpdateSection, keys: ["agent_update"] },
];

type Header = { name: string; description: string; device_class: DeviceClass; parent_id: number | null; enabled: boolean };

const headerOf = (p: PolicyDetail): Header => ({ name: p.name, description: p.description ?? "", device_class: p.device_class, parent_id: p.parent_id, enabled: p.enabled });

/** Client-side checks that mirror the server's, so the message can name the section. The server remains the authority. */
function validateConfig(config: Obj): string | null {
  const schedules: [string, string[]][] = [
    ["Windows updates, scan schedule", ["patching", "scan_schedule"]],
    ["Windows updates, install window", ["patching", "install_schedule"]],
    ["Third-party updates, install window", ["third_party", "schedule"]],
  ];
  for (const [what, path] of schedules) {
    const s = getPath(config, path);
    if (isObj(s) && s.type) {
      const problem = validateSchedule(s as Schedule);
      if (problem) return `${what}: ${problem}`;
    }
  }
  const proxy = chocoProxyProblem(getPath(config, ["third_party", "proxy"]) as ChocoProxy | undefined);
  return proxy ? `Third-party updates, HTTP proxy: ${proxy}` : null;
}

function Editor({ id }: { id: number }) {
  const scope = useScope();
  const writable = useCanWrite();
  const canWrite = useCan("automation.edit") && writable;
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [params, setParams] = useSearchParams();
  const policies = usePolicies();
  const { data, error, isLoading, refetch } = useQuery({ queryKey: ["policy", id], queryFn: () => api.get<PolicyDetail>(`/rmm/policies/${id}`) });

  const [header, setHeader] = useState<Header | null>(null);
  const [config, setConfig] = useState<Obj>({});
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const reload = useRef(true);

  // Load from the server on first fetch and after each save. Background refetches never replace edits in progress.
  useEffect(() => {
    if (data && reload.current) {
      reload.current = false;
      setHeader(headerOf(data));
      setConfig(data.config ?? {});
    }
  }, [data]);

  // When the parent is changed in the editor, inherited values come from the newly chosen parent.
  const parentChanged = !!data && !!header && header.parent_id !== data.parent_id;
  const newParent = useQuery({
    queryKey: ["policy", header?.parent_id],
    queryFn: () => api.get<PolicyDetail>(`/rmm/policies/${header!.parent_id}`),
    enabled: parentChanged && header?.parent_id != null,
  });

  const rows = policies.data?.items ?? [];
  const row = rows.find((r) => r.id === id);
  const dirty = !!data && !!header && (!isJsonEqual(header, headerOf(data)) || !isJsonEqual(config, data.config ?? {}));
  useUnsavedGuard(dirty && canWrite);

  const tab = params.get("tab") === "devices" ? "devices" : "settings";
  const sectionId = SECTIONS.some((s) => s.id === params.get("section")) ? params.get("section")! : SECTIONS[0]!.id;
  const setParam = (patch: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v === null) next.delete(k);
      else next.set(k, v);
    }
    setParams(next, { replace: true });
  };

  const parentEffective: Obj | null = useMemo(() => {
    if (!data || !header || header.parent_id === null) return null;
    if (!parentChanged) return data.parent_effective ?? {};
    return newParent.data?.effective ?? null;
  }, [data, header, parentChanged, newParent.data]);
  const parentName = header?.parent_id == null ? "" : rows.find((r) => r.id === header.parent_id)?.name ?? data?.parent_name ?? "the parent policy";

  if (noPage(error, data)) {
    return (
      <>
        <BackLink to={scope.to("/policies")} />
        <ErrorNote error={error} />
      </>
    );
  }
  if (isLoading || !data || !header) return <Loading />;

  const waitingForParent = header.parent_id !== null && parentEffective === null;
  const hasChildren = (row?.children ?? 0) > 0;
  const blocked = descendantIds(rows, id);
  const parentOptions = rows.filter((r) => r.device_class === header.device_class && !blocked.has(r.id));

  const save = async () => {
    if (!header.name.trim()) {
      setSaveError("Give the policy a name.");
      return;
    }
    const problem = validateConfig(parentEffective ? mergeConfig(parentEffective, config) : config);
    if (problem) {
      setSaveError(problem);
      return;
    }
    setSaving(true);
    setSaveError(null);
    try {
      await api.patch(`/rmm/policies/${id}`, {
        name: header.name.trim(),
        description: header.description.trim(),
        device_class: header.device_class,
        enabled: header.enabled,
        config,
        ...(header.parent_id === null ? { clear_parent: true } : { parent_id: header.parent_id }),
      });
      reload.current = true;
      await refetch();
      invalidate("list");
      toast("Policy saved");
    } catch (e) {
      reload.current = false;
      setSaveError(errorMessage(e));
    } finally {
      setSaving(false);
    }
  };
  const discard = () => {
    setHeader(headerOf(data));
    setConfig(data.config ?? {});
    setSaveError(null);
  };

  /**
   * Short status for the section list: how many items a list has, and whether a child policy changes the section.
   * Sections a child inherits unchanged show nothing; the note under the list says the rest follow the parent.
   */
  const status = (s: SectionDef): { text: string; changed: boolean } | null => {
    if (s.list) {
      const own = getPath(config, s.list);
      const inherited = parentEffective ? getPath(parentEffective, s.list) : undefined;
      const entries = listEntries(Array.isArray(inherited) ? (inherited as { id: string }[]) : undefined, Array.isArray(own) ? (own as { id: string }[]) : undefined);
      const mine = entries.filter((e) => e.origin !== "inherited").length;
      return { text: String(entries.length), changed: parentEffective !== null && mine > 0 };
    }
    if (!parentEffective) return null;
    return (s.keys ?? []).some((k) => k in config) ? { text: "Overridden", changed: true } : null;
  };

  const active = SECTIONS.find((s) => s.id === sectionId)!;
  const ActiveSection = active.component;
  const set = <K extends keyof Header>(k: K, v: Header[K]) => setHeader({ ...header, [k]: v });

  return (
    <>
      <BackLink to={scope.to("/policies")} />
      <PageHeader
        icon={SlidersHorizontal}
        title={data.name}
        subtitle={
          <MetaList>
            <span>{classLabel(data.device_class)} policy</span>
            {!data.enabled && <Badge tone="yellow">Disabled</Badge>}
            {data.parent_id && (
              <Link to={scope.to(`/policies/${data.parent_id}`)} className="hover:opacity-80">
                <Badge><GitBranch className="size-3" />Inherits from {data.parent_name}</Badge>
              </Link>
            )}
            <span>Updated {timeAgo(data.updated_at)}</span>
          </MetaList>
        }
        actions={canWrite && <Button variant="primary" icon={Save} loading={saving} disabled={!dirty} onClick={save}>Save</Button>}
      />

      <Card className="mb-4">
        <fieldset disabled={!canWrite} className="grid gap-x-4 gap-y-3.5 md:grid-cols-2 xl:grid-cols-12">
          <Field label="Name" required className="xl:col-span-4">
            <Input value={header.name} maxLength={120} onChange={(e) => set("name", e.target.value)} />
          </Field>
          <Field
            label="Device class"
            className="xl:col-span-3"
            help="The devices this policy applies to. On a folder, it applies only to that folder's devices of this class; All devices applies to every device."
            hint={header.parent_id !== null ? "Set by the parent policy." : hasChildren ? "Fixed while other policies inherit from this one." : undefined}
          >
            <Select value={header.device_class} disabled={!canWrite || header.parent_id !== null || hasChildren} onChange={(e) => set("device_class", e.target.value as DeviceClass)}>
              {DEVICE_CLASSES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
            </Select>
          </Field>
          <Field
            label="Inherits from"
            className="xl:col-span-3"
            help="The parent policy. This policy follows the parent's settings except the sections and items it overrides, and picks up the parent's later changes."
          >
            <Select value={header.parent_id ?? ""} disabled={!canWrite} onChange={(e) => set("parent_id", e.target.value ? Number(e.target.value) : null)}>
              <option value="">No parent</option>
              {parentOptions.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </Select>
          </Field>
          <div className="xl:col-span-2">
            <span className="mb-1 flex items-center gap-1 text-[13px] font-medium text-ink-700">Status<HelpTip>A disabled policy applies to no device, but keeps its settings and its place in the device folders.</HelpTip></span>
            <div className="flex h-9 items-center">
              <Switch checked={header.enabled} disabled={!canWrite} onChange={(v) => set("enabled", v)} label={header.enabled ? "Enabled" : "Disabled"} />
            </div>
          </div>
          <Field label="Description" className="md:col-span-2 xl:col-span-12">
            <Textarea rows={2} value={header.description} placeholder="Who this policy is for and how it differs from the others." onChange={(e) => set("description", e.target.value)} />
          </Field>
        </fieldset>
        {!header.enabled && (
          <p className="mt-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            While it is disabled, its settings apply to no device. Devices keep the other policies of their folders.
          </p>
        )}
        {parentChanged && (
          <p className="mt-3 rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[13px] text-sky-900">
            {header.parent_id === null
              ? "Without a parent, this policy keeps only the settings it overrides today. Everything it inherited is dropped when you save, so review each section."
              : `Inherited values now come from ${parentName}. Review each section before saving.`}
          </p>
        )}
      </Card>

      <Tabs
        value={tab}
        onChange={(v) => setParam({ tab: v === "devices" ? "devices" : null })}
        tabs={[{ id: "settings", label: "Settings" }, { id: "devices", label: "Devices using this policy", count: row?.devices ?? null }]}
      />

      {tab === "settings" ? (
        waitingForParent ? (newParent.error ? <ErrorNote error={newParent.error} /> : <Loading label="Loading inherited settings" />) : (
          <div className="grid items-start gap-4 lg:grid-cols-[280px_minmax(0,1fr)]">
            {/* On narrow screens the section list would push the settings far down, so it becomes a select. */}
            <Select aria-label="Policy section" className="lg:hidden" value={sectionId} onChange={(e) => setParam({ section: e.target.value })}>
              {SECTIONS.map((s) => {
                const st = status(s);
                return <option key={s.id} value={s.id}>{s.label}{st ? ` (${st.changed && s.list ? `${st.text}, changed here` : st.text})` : ""}</option>;
              })}
            </Select>
            <nav aria-label="Policy sections" className="rounded-xl border border-ink-200 bg-white p-1.5 shadow-card max-lg:hidden lg:sticky lg:top-0">
              {SECTIONS.map((s) => {
                const st = status(s);
                const on = s.id === sectionId;
                return (
                  <button
                    key={s.id}
                    type="button"
                    aria-current={on ? "page" : undefined}
                    onClick={() => setParam({ section: s.id })}
                    className={cx(
                      "flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13.5px] transition-colors",
                      on ? "bg-brand-50 font-medium text-brand-800" : "text-ink-700 hover:bg-ink-50",
                    )}
                  >
                    <s.icon className={cx("size-4 shrink-0", on ? "text-brand-600" : "text-ink-400")} />
                    <span className="min-w-0 flex-1 truncate">{s.label}</span>
                    {st && (
                      <span className={cx("flex shrink-0 items-center gap-1 text-[11.5px]", st.changed ? "font-medium text-brand-700" : "text-ink-400")}>
                        {st.changed && <span className="size-1.5 rounded-full bg-brand-500" />}
                        {st.text}
                      </span>
                    )}
                  </button>
                );
              })}
              {parentEffective && (
                <p className="mt-1.5 border-t border-ink-100 px-2.5 pt-2 pb-1 text-[11.5px] leading-snug text-ink-500">
                  <span className="mr-1 inline-block size-1.5 rounded-full bg-brand-500 align-middle" />
                  marks sections this policy changes. The rest follow {parentName}.
                </p>
              )}
            </nav>
            <div className="min-w-0">
              <PolicyProvider value={{ config, setConfig: (fn) => setConfig((c) => fn(c)), parentEffective, parentName, canWrite, deviceClass: header.device_class }}>
                <ActiveSection />
              </PolicyProvider>
            </div>
          </div>
        )
      ) : (
        <DevicesTab id={id} enabled={data.enabled} row={row} assignments={data.assignments ?? []} />
      )}

      {canWrite && <SaveBar dirty={dirty} saving={saving} error={saveError} onSave={save} onDiscard={discard} />}
    </>
  );
}

type PolicyDevice = { id: number; hostname: string; display_name: string | null; client_id: number; client_name: string; online: boolean; os_name: string | null };

function DevicesTab({ id, enabled, row, assignments }: {
  id: number; enabled: boolean; row: { devices: number; assignments: number } | undefined; assignments: PolicyAssignment[];
}) {
  const scope = useScope();
  const { single } = useMode();
  const { toast } = useFeedback();
  const canRun = useCan("devices.run");
  const canManage = useCan("devices.manage");
  const canEdit = useCan("automation.edit");
  const [refreshing, setRefreshing] = useState(false);
  const refreshPolicy = async () => {
    setRefreshing(true);
    try {
      const r = await api.post<{ sent: number; offline: number }>(`/rmm/policies/${id}/refresh`);
      const rest = r.offline > 0 ? ` ${plural(r.offline, "offline device")} will get it on connecting.` : "";
      if (r.sent > 0) toast(`${plural(r.sent, "online device")} ${r.sent === 1 ? "applies" : "apply"} the policy again now.${rest}`);
      else toast(`No device of this policy is online.${rest}`, "info");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setRefreshing(false);
    }
  };
  const devices = useQuery({
    queryKey: ["list", "/rmm/devices", "policy-devices", id],
    queryFn: () => api.get<List<PolicyDevice>>("/rmm/devices", { policy_id: id, limit: 25, sort: "hostname" }),
  });
  const tile = (label: string, value: number | undefined, help: string) => (
    <div className="rounded-xl border border-ink-200 bg-white px-4 py-3 shadow-card">
      <div className="flex items-center gap-1 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">{label}<HelpTip>{help}</HelpTip></div>
      <div className="mt-1 text-[26px] leading-none font-semibold text-ink-900 tabular-nums">{value ?? "—"}</div>
    </div>
  );
  const folderHref = (a: PolicyAssignment) => (a.kind === "global" ? scope.to("/devices") : scope.forClient(a.client_id!, `/devices?folder_id=${a.folder_id}`));
  return (
    <div className="space-y-4">
      {!enabled && <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">This policy is disabled, so its settings apply nowhere until it is enabled again.</div>}
      <div className="grid gap-3 md:grid-cols-2">
        {tile("Devices", row?.devices, "Approved devices it applies to now: devices of its class in the folders that list it, unless a deeper folder replaces the policies above it.")}
        {tile("Assigned to", row?.assignments, `Folder levels that list this policy: ${single ? "all devices or a folder" : "all clients, a client, or a folder"}. Change them from the folder tree on the Devices page.`)}
      </div>
      <Card title="Where it is assigned" pad={false}>
        {assignments.length === 0 ? (
          <EmptyState icon={Folder} title="Not assigned to any folder">Open a folder on the Devices page and add this policy to its list.</EmptyState>
        ) : (
          <ul className="divide-y divide-ink-100">
            {assignments.map((a) => (
              <li key={a.folder_id} className="flex items-center gap-3 px-4 py-2.5 text-[13.5px]">
                {a.kind === "global" ? <Globe2 className="size-4 text-ink-400" /> : <Folder className="size-4 text-ink-400" />}
                <Link to={folderHref(a)} className="font-medium text-ink-900 hover:text-brand-700">{a.kind === "global" ? (single ? "All devices" : "All clients") : a.folder_name}</Link>
                <span className="ml-auto text-[12.5px] text-ink-500">{a.level_policies > 1 ? `Number ${a.position + 1} of ${a.level_policies}` : "Only policy at this level"}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card
        title="Devices it applies to"
        pad={false}
        actions={
          <div className="flex items-center gap-3">
            {enabled && (canRun || canManage || canEdit) && (
              <>
                <Button size="sm" icon={ListRestart} loading={refreshing} onClick={() => void refreshPolicy()}>Refresh online devices</Button>
                <HelpTip>Changes to a policy reach online devices as soon as you save them. This has the devices apply all of it again now, for example after you fixed what a device reported: configurations run again, and BitLocker is tried without waiting.</HelpTip>
              </>
            )}
            <Link to={scope.to(`/devices?policy_id=${id}`)} className="text-[13px] font-medium text-brand-700 hover:underline">Open in the device grid</Link>
          </div>
        }
      >
        {devices.error ? <div className="p-4"><ErrorNote error={devices.error} /></div> : devices.isLoading ? <Loading /> : (devices.data?.items.length ?? 0) === 0 ? (
          <EmptyState icon={Monitor} title="It applies to no devices" />
        ) : (
          <>
            <ul className="divide-y divide-ink-100">
              {devices.data!.items.map((d) => (
                <li key={d.id} className="flex items-center gap-3 px-4 py-2.5 text-[13.5px]">
                  <OnlineDot online={d.online} />
                  <Link to={`/c/${d.client_id}/devices/${d.id}`} className="font-medium text-ink-900 hover:text-brand-700">{d.display_name || d.hostname}</Link>
                  <span className="text-ink-500">{d.client_name}</span>
                  {d.os_name && <span className="ml-auto hidden text-[12.5px] text-ink-400 md:block">{d.os_name}</span>}
                </li>
              ))}
            </ul>
            {devices.data!.total > devices.data!.items.length && (
              <p className="border-t border-ink-100 px-4 py-2 text-[12.5px] text-ink-500">Showing {devices.data!.items.length} of {plural(devices.data!.total, "device")}. Open the device grid for the full list.</p>
            )}
          </>
        )}
      </Card>
    </div>
  );
}

function BackLink({ to }: { to: string }) {
  return (
    <Link to={to} className="mb-3 inline-flex items-center gap-1.5 text-[13px] font-medium text-ink-500 hover:text-ink-900">
      <ArrowLeft className="size-3.5" /> Policies
    </Link>
  );
}

export default function PolicyEditor() {
  const { id } = useParams();
  const numeric = Number(id);
  if (!Number.isInteger(numeric) || numeric <= 0) {
    return <EmptyState icon={SlidersHorizontal} title="Policy not found">The address does not point to a policy.</EmptyState>;
  }
  return <Editor key={numeric} id={numeric} />;
}
