// Settings tab: how the device is named and classified, its folder and the policies that apply and what they set, maintenance mode, the
// NetBox record, and deletion.
import { useQueryClient } from "@tanstack/react-query";
import { ExternalLink, Info, RefreshCcw, Save, SlidersHorizontal, Trash2, Wrench } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { TagsInput } from "@/components/form";
import { Badge, Button, Card, DL, ErrorNote, Field, HelpTip, Input, Loading, Select, Textarea, useFeedback } from "@/components/ui";
import { api, ApiError, errorMessage } from "@/lib/api";
import { fmtDateTime, plural } from "@/lib/format";
import { useCan, useScope } from "@/lib/scope";
import { chocoProxyLabel } from "@/pages/automation/policy/chocoProxy";
import { describeSchedule } from "@/pages/automation/ScheduleEditor";
import { describeUpdateSettings } from "../agentUpdates";
import { updateKindLabel } from "../patchTerms";
import { DeviceSettingsDialog } from "./AgentUpdate";
import { useDevice } from "./context";
import { devicePolicyKey, policySection, sectionPolicy, sourcesOf, useDevicePolicy } from "./policy";
import { FolderIndex, FolderSelect, useFolders } from "../folders";
import { DEVICE_TYPES, deviceTypeLabel } from "../parts";

/** type_override: "" follows what the agent detects. */
type Form = { display_name: string; description: string; role: string; type_override: string; tags: string[]; notes: string };

const TYPE_HELP =
  "The icon shown for this device, and {type} in a Device name configuration. Automatic follows what the agent detects: a virtual machine, a server by its role, " +
  "else a laptop, tablet, or desktop by the computer's chassis. Choose a type when that is wrong. The role, not the type, decides which policies apply.";

const netboxTypeLabel: Record<string, string> = { "dcim.device": "Device", "virtualization.virtualmachine": "Virtual machine" };
// The policy's Third-party updates approval options, as the policy section names them.
const thirdPartyMode: Record<string, string> = { all: "Approve all", managed: "Approve managed packages", manual: "Manual" };
const remoteAccess: Record<string, string> = { unattended: "Unattended", prompt: "Asks the signed-in user", prompt_if_signed_in: "Asks if someone is signed in" };

function NetBoxCard() {
  const { device, refresh } = useDevice();
  // Syncing writes the device record (POST /rmm/devices/{id}/netbox-sync), which needs devices.manage.
  const canManage = useCan("devices.manage");
  const scope = useScope();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const [unavailable, setUnavailable] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const linked = !!device.netbox_object_type && !!device.netbox_object_id;

  const sync = async () => {
    setBusy(true);
    setError(null);
    setUnavailable(null);
    try {
      await api.post(`/rmm/devices/${device.id}/netbox-sync`);
      toast("Synced to NetBox");
      refresh();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) setUnavailable(e.message);
      else setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="NetBox">
      {linked ? (
        <DL items={[
          ["Linked record", (
            <span className="inline-flex flex-wrap items-center gap-2">
              <Badge tone="blue" dot>{netboxTypeLabel[device.netbox_object_type!] ?? device.netbox_object_type} #{device.netbox_object_id}</Badge>
              {device.netbox_url && (
                <a href={device.netbox_url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 font-medium text-brand-700 hover:underline">
                  Open in NetBox<ExternalLink className="size-3" />
                </a>
              )}
            </span>
          )],
        ]} />
      ) : (
        <p className="text-[13px] text-ink-600">Not linked{canManage ? ". Syncing finds or creates a record in the client's NetBox tenant." : " to a NetBox record."}</p>
      )}
      {unavailable && (
        <div className="mt-3 flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
          <Info className="mt-0.5 size-4 shrink-0" />
          <div>
            <p className="font-medium">NetBox sync is not available for this device</p>
            <p className="mt-0.5">{unavailable}</p>
            <p className="mt-1">
              Check the <Link className="font-medium underline" to="/admin/netbox">NetBox integration</Link> and make sure the client is linked to a tenant in its{" "}
              <Link className="font-medium underline" to={scope.forClient(device.client_id, "/settings")}>client settings</Link>.
            </p>
          </div>
        </div>
      )}
      <ErrorNote error={error} className="mt-3" />
      {canManage && (
        <div className="mt-4">
          <Button icon={RefreshCcw} loading={busy} onClick={sync}>{linked ? "Sync again" : "Sync to NetBox"}</Button>
        </div>
      )}
    </Card>
  );
}

function MaintenanceCard() {
  const { device, startMaintenance, endMaintenance } = useDevice();
  // POST and DELETE /rmm/devices/{id}/maintenance need devices.manage.
  const canManage = useCan("devices.manage");
  const on = device.in_maintenance;
  return (
    <Card
      title="Maintenance mode"
      help="While on, the device raises no alerts, and nothing scheduled runs on it: policy and scheduled scripts, update scans and installs, and policy software installs. Actions started by hand still run."
      actions={<Badge tone={on ? "blue" : "gray"} dot>{on ? "On" : "Off"}</Badge>}
    >
      {on ? (
        <DL items={[
          ["Until", device.maintenance_until ? fmtDateTime(device.maintenance_until) : "No end set"],
          ["Reason", device.maintenance_reason],
        ]} />
      ) : (
        <p className="text-[13px] text-ink-600">No alerts and no scheduled work while on.</p>
      )}
      {canManage && (
        <div className="mt-4">
          {on ? <Button icon={Wrench} onClick={endMaintenance}>End maintenance</Button> : <Button icon={Wrench} onClick={startMaintenance}>Start maintenance…</Button>}
        </div>
      )}
    </Card>
  );
}

/** One line of what the policies set, linked to the section of the policy that sets it. */
type Row = { section: string; keys: string[]; label: string; value: ReactNode; own?: ReactNode };

const layerReason: Record<string, string> = { disabled: "Disabled", other_class: "For another device class", replaced: "Replaced by a deeper folder" };

function PolicyCard() {
  const { device, refresh, goToTab } = useDevice();
  // Moving the device (PATCH /rmm/devices/{id} {folder_id}) needs devices.manage.
  const canManage = useCan("devices.manage");
  const scope = useScope();
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const current = device.folder_id ? String(device.folder_id) : "";
  const [choice, setChoice] = useState(current);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [updateSettings, setUpdateSettings] = useState(false);
  useEffect(() => setChoice(current), [current]);

  const folderList = useFolders(device.client_id);
  const folders = useMemo(() => new FolderIndex(folderList.data?.items ?? []), [folderList.data]);
  const effective = useDevicePolicy(device.id);
  const ep = device.effective_policy;

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.patch(`/rmm/devices/${device.id}`, { folder_id: Number(choice) });
      toast(`Moved to ${folders.path(Number(choice))}`);
      await qc.invalidateQueries({ queryKey: devicePolicyKey(device.id) });
      refresh();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const windows = device.os_family === "windows";
  const cfg = effective.data?.config ?? {};
  const own = effective.data?.overrides ?? {};
  const ghost = effective.data?.resolved?.ghost;
  const preview = effective.data?.resolved?.desktop_preview;
  const au = device.agent_update?.policy;
  const ownAsr = Object.keys(own.antivirus?.asr_rules ?? {}).length;
  const ownUpdate = Object.keys(own.agent_update ?? {}).length > 0;
  const off = <span className="text-ink-500">Off</span>;
  const chocoProxy = chocoProxyLabel(cfg.third_party?.proxy);
  const count = (n: number, one: string, many?: string) => (n ? plural(n, one, many) : <span className="text-ink-500">None</span>);
  const rows: Row[] = [
    { section: "conditions", keys: ["conditions"], label: "Monitoring", value: count((cfg.conditions ?? []).length, "alert condition") },
    { section: "scripts", keys: ["scripts"], label: "Scheduled scripts", value: count((cfg.scripts ?? []).filter((s: any) => !s.disabled).length, "script") },
    { section: "software", keys: ["software"], label: "Software deployment", value: count((cfg.software?.packages ?? []).length, "package") },
    ...(windows ? [
      { section: "files", keys: ["files"], label: "Files", value: count((cfg.files ?? []).filter((f: any) => !f.disabled).length, "library file") },
      { section: "configurations", keys: ["configurations"], label: "Configurations", value: count((cfg.configurations ?? []).filter((c: any) => !c.disabled).length, "configuration") },
      { section: "patching", keys: ["patching"], label: updateKindLabel.os, value: cfg.patching?.enabled ? `Install window: ${describeSchedule(cfg.patching.install_schedule)}` : off },
      {
        section: "third-party", keys: ["third_party"], label: updateKindLabel.software,
        value: <>{cfg.third_party?.enabled ? `${thirdPartyMode[cfg.third_party.mode] ?? cfg.third_party.mode}; install window: ${describeSchedule(cfg.third_party.schedule)}` : off}{chocoProxy && `; proxy ${chocoProxy}`}</>,
      },
      {
        section: "antivirus", keys: ["antivirus"], label: "Antivirus", value: cfg.antivirus?.manage ? "Manages Microsoft Defender" : <span className="text-ink-500">Defender not managed</span>,
        own: ownAsr > 0 && <button type="button" onClick={() => goToTab("antivirus")} className="hover:underline"><Badge tone="brand" dot>{plural(ownAsr, "rule")} set on this device</Badge></button>,
      },
    ] : []),
    { section: "lockdown", keys: ["lockdown"], label: "Lockdown", value: (cfg.lockdown?.allow ?? []).length ? `${plural(cfg.lockdown.allow.length, "address", "addresses")} allowed` : "Only IT-Kajigger allowed" },
    { section: "remote", keys: ["remote"], label: "Remote access", value: cfg.remote?.enabled ? remoteAccess[cfg.remote.access] ?? cfg.remote.access : off },
    ...(windows ? [
      { section: "ghost", keys: ["ghost"], label: "Ghost Shell", value: ghost ? (ghost.enabled ? `${ghost.hours}-hour workspaces, terminal ${ghost.terminal === "system" ? "on" : "off"}${ghost.require_code ? ", code required" : ""}${ghost.nightly_scan && ghost.read.includes("files") ? `, disk scan at ${ghost.nightly_scan_time}` : ""}` : off) : null },
      { section: "desktop-preview", keys: ["desktop_preview"], label: "Desktop previews", value: preview ? (preview.enabled ? `Every ${plural(preview.interval_minutes, "minute")}` : off) : null },
    ] : []),
    {
      section: "agent", keys: ["agent", "tray"], label: "Agent and tray",
      value: [cfg.tray?.enabled === false ? "No tray icon" : "Tray icon", ...(windows ? [cfg.agent?.escrow_recovery_keys ? "stores recovery keys" : "keeps no recovery keys"] : [])].join(", "),
    },
    {
      section: "agent-update", keys: ["agent_update"], label: "Agent updates",
      value: au ? (au.auto ? describeUpdateSettings(au) : off) : null,
      own: (ownUpdate || canManage) && (
        <span className="inline-flex items-center gap-1.5">
          {ownUpdate && <Badge tone="brand" dot>Set on this device</Badge>}
          {canManage && <Button size="sm" variant="ghost" icon={SlidersHorizontal} onClick={() => setUpdateSettings(true)}>Change</Button>}
        </span>
      ),
    },
  ];
  const layers = (effective.data?.layers ?? []).filter((l) => l.kind !== "overrides");

  return (
    <Card title="Folder and policies">
      <form onSubmit={save} className="flex flex-wrap items-end gap-x-3 gap-y-2">
        <Field label="Folder" help="The device gets the policies of this folder and of every folder above it." className="min-w-0 max-w-md flex-1 basis-72">
          <FolderSelect folders={folders} clientId={device.client_id} value={choice} onChange={setChoice} disabled={!canManage} />
        </Field>
        {canManage && choice !== current && choice && (
          <div className="flex gap-2">
            <Button variant="primary" icon={Save} type="submit" loading={busy}>Move</Button>
            <Button variant="ghost" onClick={() => setChoice(current)}>Discard</Button>
          </div>
        )}
      </form>
      <ErrorNote error={error} className="mt-2" />
      {effective.error ? <ErrorNote error={effective.error} className="mt-3" /> : effective.isLoading ? <Loading /> : (
        <>
          <h3 className="mt-4 flex items-center gap-1.5 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">
            Policies, strongest first
            <HelpTip>
              Where two policies set the same thing, the one on the deeper folder wins. Crossed-out policies are on the folder path but do
              not apply to this device. Anything no policy sets uses the built-in default.
            </HelpTip>
          </h3>
          {layers.length === 0 ? (
            <p className="mt-1 text-[13px] text-amber-800">No policy is assigned on this device's folders, so no monitoring, patching, or antivirus settings reach it.</p>
          ) : (
            <ol className="mt-1.5 space-y-1 text-[13px]">
              {Object.keys(own).length > 0 && (
                <li className="flex flex-wrap items-center gap-2"><Badge tone="brand" dot>This device's overrides</Badge><span className="text-ink-500">win over every policy</span></li>
              )}
              {layers.map((l, i) => (
                <li key={i} className={l.applied ? "flex flex-wrap items-center gap-x-2" : "flex flex-wrap items-center gap-x-2 text-ink-400"}>
                  <Link to={scope.to(`/policies/${l.policy_id}`)} className={l.applied ? "font-medium text-brand-700 hover:underline" : "line-through hover:underline"}>{l.policy_name}</Link>
                  <span className={l.applied ? "text-ink-500" : ""}>from {l.folder_name}</span>
                  {!l.applied && <Badge>{layerReason[l.reason ?? ""] ?? l.reason}</Badge>}
                </li>
              ))}
            </ol>
          )}
          {ep?.id && (
            <ul className="-mx-4 mt-3 divide-y divide-ink-100 border-t border-ink-100 text-[13px]">
              {rows.map((r) => {
                const from = sectionPolicy(effective.data, r.keys);
                const srcs = sourcesOf(effective.data, r.keys);
                const names = srcs.map((l) => (l.kind === "overrides" ? "this device" : l.policy_name ?? ""));
                return (
                  // Label and value side by side; where they come from goes under the value on a phone and to the right on wider screens.
                  <li key={r.section} className="grid grid-cols-[7.5rem_minmax(0,1fr)] items-center gap-x-3 gap-y-0.5 px-4 py-2 sm:grid-cols-[10rem_minmax(0,1fr)_auto]">
                    {from
                      ? <Link to={scope.to(policySection(from.id, r.section))} className="font-medium text-brand-700 hover:underline max-sm:row-span-2">{r.label}</Link>
                      : <span className="font-medium text-ink-700 max-sm:row-span-2">{r.label}</span>}
                    <span className="min-w-0 text-ink-800">{r.value ?? <span className="text-ink-300">—</span>}</span>
                    <span className="col-start-2 flex flex-wrap items-center justify-start gap-x-2 gap-y-1 sm:col-start-3 sm:justify-end">
                      {names.length > 0
                        ? <span className="text-[12px] text-ink-500">from {names.length > 2 ? `${names.slice(0, 2).join(", ")} and ${plural(names.length - 2, "more")}` : names.join(" and ")}</span>
                        : <span className="text-[12px] text-ink-400">defaults</span>}
                      {r.own}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
      <DeviceSettingsDialog open={updateSettings} onClose={() => setUpdateSettings(false)} />
    </Card>
  );
}

export default function SettingsTab() {
  const { device, refresh, deleteDevice } = useDevice();
  // Saving (PATCH /rmm/devices/{id}) and deleting both need devices.manage.
  const canManage = useCan("devices.manage");
  const { toast } = useFeedback();
  const initial = useMemo<Form>(() => ({
    display_name: device.display_name ?? "", description: device.description ?? "", role: device.role, type_override: device.type_override ?? "",
    tags: device.tags ?? [], notes: device.notes ?? "",
  }), [device.display_name, device.description, device.role, device.type_override, device.tags, device.notes]);
  const [form, setForm] = useState<Form>(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [touched, setTouched] = useState(false);
  // Follow server changes until the technician starts editing.
  useEffect(() => { if (!touched) setForm(initial); }, [initial, touched]);

  const set = <K extends keyof Form>(key: K, value: Form[K]) => { setTouched(true); setForm((f) => ({ ...f, [key]: value })); };
  const dirty = JSON.stringify(form) !== JSON.stringify(initial);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.patch(`/rmm/devices/${device.id}`, {
        display_name: form.display_name.trim() || null, description: form.description.trim() || null, role: form.role, tags: form.tags,
        notes: form.notes.trim() || null, type_override: form.type_override || null,
      });
      toast("Device settings saved");
      setTouched(false);
      refresh();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
      <div className="min-w-0 space-y-4 xl:col-span-2">
        <Card title="General">
          <form onSubmit={save} className="space-y-3.5">
            <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
              <Field label="Display name" className="sm:col-span-2">
                <Input value={form.display_name} disabled={!canManage} onChange={(e) => set("display_name", e.target.value)} placeholder={device.hostname} />
              </Field>
              <Field label="Role" help="Policies are written for workstations or for servers, so the role decides which ones apply. A server that goes offline counts as unhealthy.">
                <Select value={form.role} disabled={!canManage} onChange={(e) => set("role", e.target.value)}>
                  <option value="workstation">Workstation</option>
                  <option value="server">Server</option>
                </Select>
              </Field>
              <Field label="Type" help={TYPE_HELP}>
                <Select value={form.type_override} disabled={!canManage} onChange={(e) => set("type_override", e.target.value)}>
                  <option value="">Automatic{device.device_type_detected ? ` (${deviceTypeLabel(device.device_type_detected)})` : ""}</option>
                  {DEVICE_TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
                </Select>
              </Field>
              <Field label="Description" className="sm:col-span-2">
                <Input value={form.description} disabled={!canManage} onChange={(e) => set("description", e.target.value)} placeholder="Front desk PC" />
              </Field>
              <Field label="Tags" className="sm:col-span-2">
                {canManage ? <TagsInput value={form.tags} onChange={(t) => set("tags", t)} /> : <div className="flex min-h-9 flex-wrap items-center gap-1.5">{form.tags.length ? form.tags.map((t) => <Badge key={t}>{t}</Badge>) : <span className="text-[13px] text-ink-400">No tags</span>}</div>}
              </Field>
              <Field label="Notes" className="sm:col-span-2">
                <Textarea rows={4} value={form.notes} disabled={!canManage} onChange={(e) => set("notes", e.target.value)} />
              </Field>
            </div>
            <ErrorNote error={error} />
            {canManage && (
              <div className="flex items-center gap-2 pt-1">
                <Button variant="primary" icon={Save} type="submit" loading={busy} disabled={!dirty}>Save changes</Button>
                {dirty && <Button variant="ghost" onClick={() => { setTouched(false); setForm(initial); setError(null); }}>Discard</Button>}
              </div>
            )}
          </form>
        </Card>
        <PolicyCard />
      </div>
      <div className="min-w-0 space-y-4">
        <MaintenanceCard />
        <NetBoxCard />
        {canManage && (
          <Card title="Delete device">
            <p className="text-[13px] text-ink-600">Removes the device and its history, and optionally uninstalls the agent.</p>
            <div className="mt-4"><Button variant="danger" icon={Trash2} onClick={deleteDevice}>Delete device…</Button></div>
          </Card>
        )}
      </div>
    </div>
  );
}
