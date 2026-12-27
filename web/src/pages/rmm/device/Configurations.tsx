// Configurations tab: every configuration (bundle) the device's policies or its own overrides apply, how each is
// doing (its worst part, with a row per part), where it comes from, and what a stronger configuration set instead.
// Failing ones come first. A configuration can be added for this device alone, or switched off here.
import { useQueryClient } from "@tanstack/react-query";
import { MonitorX, Plus, RotateCw, Settings2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { SearchInput } from "@/components/table";
import { Badge, Button, Card, cx, EmptyState, ErrorNote, Loading, Modal, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtDateTime, plural, timeAgo } from "@/lib/format";
import {
  bundleSummary, CONFIG_AGENT, DEVICE_CLASS_LABEL, deviceConfigsKey, isWaiting, useConfigurationList, useDeviceConfigurations, type Configuration, type DeviceConfigItem,
} from "@/lib/configurations";
import { useCanEdit, useScope } from "@/lib/scope";
import { applyOnDevice, removeOnDevice } from "@/pages/automation/configurations/overrides";
import { useAcknowledge } from "@/pages/automation/configurations/acknowledge";
import { ConfigStateBadge, PartStates, SourcesText, TypeChips, type AckActions } from "@/pages/automation/configurations/parts";
import { devicePolicyKey } from "./policy";
import { useDevice } from "./context";

/** Failing first, then differing, then waiting, then the rest, each by name. */
const rank = (s: string) => (s === "failed" ? 0 : s === "differs" ? 1 : isWaiting(s) ? 2 : s === "applied" ? 3 : 4);

function Row({ item, ack, canEdit, canRetry, online, busy, onRetry, onRemove }: {
  item: DeviceConfigItem; ack?: AckActions; canEdit: boolean; canRetry: boolean; online: boolean; busy: boolean; onRetry: () => void; onRemove: () => void;
}) {
  const scope = useScope();
  const older = item.revision !== null && item.revision !== item.current_revision;
  const parts = item.parts ?? [];
  const checked = parts.map((p) => p.checked_at).filter(Boolean).sort().pop();
  return (
    <li className="flex flex-wrap items-start gap-x-3 gap-y-2 px-4 py-3">
      <span className="mt-0.5 flex size-8 shrink-0 items-center justify-center rounded-lg bg-brand-50 text-brand-700"><Settings2 className="size-4" aria-hidden /></span>
      <div className="min-w-0 flex-1 basis-72">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <Link to={scope.to(`/configurations/${item.configuration_id}`)} className="text-sm font-medium text-ink-900 hover:text-brand-700">{item.name}</Link>
          <ConfigStateBadge state={item.state} report={item.mode === "report"} />
          {item.mode === "report" && item.state !== "differs" && <Badge tone="yellow">Report only</Badge>}
          {item.pilot && <Badge tone="blue">Pilot</Badge>}
          <TypeChips parts={parts} />
        </div>
        <PartStates parts={parts} report={item.mode === "report"} ack={ack} />
        <p className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-[12px] text-ink-500">
          <span>From <SourcesText sources={item.sources} /></span>
          {item.revision !== null && (
            <span className={older ? "text-amber-700" : undefined}>Revision {item.revision}{older ? ` (current is ${item.current_revision})` : ""}</span>
          )}
          {checked && <Tooltip content={fmtDateTime(checked)}><span>Checked {timeAgo(checked)}</span></Tooltip>}
        </p>
      </div>
      {(canEdit || canRetry) && (
        <div className="flex shrink-0 flex-wrap items-center gap-1.5">
          {canRetry && (item.state === "failed" || item.state === "waiting_secret") && (
            <Tooltip content={online ? "Try every part again now" : "The device is offline; it tries again when it reconnects"}>
              <span><Button size="sm" icon={RotateCw} loading={busy} disabled={!online} onClick={onRetry}>Retry</Button></span>
            </Tooltip>
          )}
          {canEdit && item.state !== "removing" && <Button size="sm" variant="ghost" icon={MonitorX} onClick={onRemove}>Not on this device</Button>}
        </div>
      )}
    </li>
  );
}

/** Picks a configuration to apply on this device alone. Ones it already has, and ones not available to its client, cannot be picked. */
function AddDialog({ open, onClose, have, clientId, clientName, onPick }: {
  open: boolean; onClose: () => void; have: Set<number>; clientId: number; clientName: string; onPick: (c: Configuration) => void;
}) {
  const scope = useScope();
  const all = useConfigurationList(open);
  const [q, setQ] = useState("");
  const [chosen, setChosen] = useState<Configuration | null>(null);
  useEffect(() => { if (open) { setQ(""); setChosen(null); } }, [open]);
  const needle = q.trim().toLowerCase();
  const items = (all.data?.items ?? []).filter((c) => !needle || `${c.name} ${c.description ?? ""} ${bundleSummary(c.parts)}`.toLowerCase().includes(needle));
  const reason = (c: Configuration) => (have.has(c.id) ? "Already on this device" : !c.all_clients && !c.clients.some((x) => x.id === clientId) ? `Not available to ${clientName}` : "");
  return (
    <Modal open={open} onClose={onClose} size="lg" title="Add a configuration to this device"
      description="The device applies it through its own overrides, whatever its policies say. Other devices are not affected."
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!chosen} onClick={() => chosen && onPick(chosen)}>Add to this device</Button></>}>
      <div className="space-y-3">
        <SearchInput value={q} onChange={setQ} placeholder="Search configurations…" className="w-full" />
        {all.error ? <ErrorNote error={all.error} /> : all.isLoading ? <Loading /> : (all.data?.items ?? []).length === 0 ? (
          <p className="py-8 text-center text-[13px] text-ink-500">
            There are no configurations yet. <Link to={scope.to("/configurations/new")} className="font-medium text-brand-700 hover:underline">Create one</Link> first.
          </p>
        ) : (
          <div className="max-h-[46vh] overflow-y-auto rounded-lg border border-ink-200">
            {items.length === 0 ? <p className="px-3 py-6 text-center text-[13px] text-ink-500">No configurations match.</p> : (
              <ul className="divide-y divide-ink-100">
                {items.map((c) => {
                  const why = reason(c);
                  const on = chosen?.id === c.id;
                  return (
                    <li key={c.id}>
                      <button type="button" disabled={!!why} aria-pressed={on} onClick={() => setChosen(c)}
                        className={cx("flex w-full items-start gap-3 px-3 py-2 text-left", why ? "cursor-not-allowed opacity-50" : "hover:bg-ink-50", on && "bg-brand-50 hover:bg-brand-50")}>
                        <span className={cx("mt-1 flex size-4 shrink-0 items-center justify-center rounded-full border", on ? "border-brand-600" : "border-ink-300")}>
                          {on && <span className="size-2 rounded-full bg-brand-600" />}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                            <span className="text-sm font-medium text-ink-900">{c.name}</span>
                            <TypeChips parts={c.parts} />
                            {why && <span className="text-[12px] text-ink-500">{why}</span>}
                          </span>
                          <span className="block truncate text-[12.5px] text-ink-500">{bundleSummary(c.parts)}{c.device_class !== "all" ? ` · ${DEVICE_CLASS_LABEL[c.device_class]} only` : ""}</span>
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}

export default function ConfigurationsTab() {
  const { device } = useDevice();
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  // Overrides change the device's policy: the same permission as editing policies.
  const canEdit = useCanEdit("automation.edit");
  // Retry has its own server rule: technicians who manage devices may retry on their clients' devices.
  const canRetry = useCanEdit(["automation.edit", "devices.manage"]);
  const { data, error, isLoading } = useDeviceConfigurations(device.id);
  const [busy, setBusy] = useState<number | null>(null);
  const [adding, setAdding] = useState(false);

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: deviceConfigsKey(device.id) });
    void qc.invalidateQueries({ queryKey: devicePolicyKey(device.id) });
  };
  const acknowledge = useAcknowledge(() => {
    refresh();
    void qc.invalidateQueries({ queryKey: ["rmm-device-alerts"] });
  });
  const retry = async (item: DeviceConfigItem) => {
    setBusy(item.configuration_id);
    try {
      await api.post(`/rmm/configurations/${item.configuration_id}/retry`, { device_ids: [device.id] });
      toast(`${item.name}: the device tries again now`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const remove = async (item: DeviceConfigItem) => {
    if (!(await confirm({
      title: `Stop ${item.name} on this device?`, confirmLabel: "Not on this device", danger: true,
      message: "The device undoes every part of it at its next policy refresh, whatever its policies say: values go back to what they were, and Wi-Fi networks it added are removed. Other devices are not affected.",
    }))) return;
    try {
      await removeOnDevice(device.id, item.configuration_id);
      toast(`${item.name} is switched off on this device`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const add = async (c: Configuration) => {
    setAdding(false);
    try {
      const changed = await applyOnDevice(device.id, c.id);
      toast(changed ? `${c.name}: the device applies it at its next policy refresh.` : `${c.name}: the device already gets it from its policies.`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  if (device.os_family !== "windows") {
    return <EmptyState icon={Settings2} title="Windows only">Configurations are applied by the Windows agent.</EmptyState>;
  }
  if (error) return <ErrorNote error={error} />;
  if (isLoading || !data) return <Loading />;
  const items = [...(data.items ?? [])].sort((a, b) => rank(a.state) - rank(b.state) || a.name.localeCompare(b.name));
  const failed = items.filter((i) => i.state === "failed").length;
  const addButton = canEdit && <Button size="sm" icon={Plus} onClick={() => setAdding(true)}>Add configuration…</Button>;

  return (
    <div className="space-y-4">
      {!data.supported && (
        <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
          This device's agent is older than {CONFIG_AGENT} and applies no configurations. It gets them after the agent updates.
        </p>
      )}
      <Card
        title="Configurations"
        help="Configurations this device's policies apply, and any added on the device itself. The device checks them every hour and puts back what changed."
        actions={
          <span className="flex flex-wrap items-center gap-2 text-[12.5px] text-ink-500">
            {failed > 0 && <span className="rounded-full bg-red-50 px-2 py-0.5 font-semibold text-red-700 tabular-nums">{failed} failed</span>}
            {data.reported_at && <Tooltip content={fmtDateTime(data.reported_at)}><span>Reported {timeAgo(data.reported_at)}</span></Tooltip>}
            {addButton}
          </span>
        }
        pad={false}
      >
        {items.length === 0 ? (
          <div className="px-6 py-8 text-center">
            <p className="text-[13px] text-ink-500">No configuration applies to this device. Add one to a policy of its folder, or to this device alone.</p>
            {canEdit && <Button className="mt-3" variant="primary" icon={Plus} onClick={() => setAdding(true)}>Add configuration…</Button>}
          </div>
        ) : (
          <ul className="divide-y divide-ink-100">
            {items.map((item) => (
              <Row key={item.configuration_id} item={item} ack={canRetry ? acknowledge.actions(item.configuration_id, { id: device.id, name: device.display_name || device.hostname }) : undefined} canEdit={canEdit} canRetry={canRetry} online={device.online} busy={busy === item.configuration_id}
                onRetry={() => void retry(item)} onRemove={() => void remove(item)} />
            ))}
          </ul>
        )}
      </Card>
      {items.length > 0 && <p className="text-[12.5px] text-ink-500">{plural(items.length, "configuration")} apply here. Adding or switching one off here changes only this device.</p>}
      {acknowledge.dialog}
      <AddDialog open={adding} onClose={() => setAdding(false)} have={new Set(items.filter((i) => i.state !== "removing").map((i) => i.configuration_id))}
        clientId={device.client_id} clientName={device.client_name} onPick={(c) => void add(c)} />
    </div>
  );
}
