// One configuration: its settings, the devices it applies to (and how each is doing), the policies that apply it, and
// its revisions. Tabs live in the URL (?tab=).
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, History, MonitorSmartphone, MoreHorizontal, Plus, RotateCcw, RotateCw, Settings2, SlidersHorizontal, Trash2, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import {
  Badge, Button, Card, EmptyState, ErrorNote, Field, Input, Loading, Menu, MetaList, Modal, PageHeader, Select, Tabs, Tooltip, useFeedback, type MenuItem,
} from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { errorData, errorIs } from "@/lib/library";
import { fmtDateTime, plural, timeAgo } from "@/lib/format";
import {
  CONFIG_AGENT, CONFIG_TYPES, DEVICE_CLASS_LABEL, summarize, useCanEditConfigurations, type ConfigDevice, type ConfigRevision, type ConfigurationDetail,
} from "@/lib/configurations";
import { useCanEdit, useInvalidate, useMode, useScope } from "@/lib/scope";
import { Chips, DeviceWithClient } from "@/pages/rmm/parts";
import { DevicePickerDialog, type PickedDevice } from "../DevicePicker";
import { usePolicies } from "../policy/types";
import { isJsonEqual, SaveBar, useUnsavedGuard } from "../shared";
import { CommonFields, formOf, payloadOf, problemsOf, SettingsFields, type ConfigForm, type SetForm } from "./forms";
import { applyOnDevice } from "./overrides";
import { ConfigStateBadge, DeviceCountsLine, driftText, KeysList, SourcesText, TypeIcon, UsersList, Warnings } from "./parts";

const TABS = ["settings", "devices", "used-by", "history"] as const;
type Tab = (typeof TABS)[number];

// ---------------------------------------------------------------- settings

function SettingsTab({ c, canEdit, onSaved }: { c: ConfigurationDetail; canEdit: boolean; onSaved: () => void }) {
  const { single } = useMode();
  const { toast } = useFeedback();
  const initial = useMemo(() => formOf(c), [c]);
  const [form, setFormState] = useState<ConfigForm>(initial);
  const [showErrors, setShowErrors] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // A save (or a change elsewhere) brings the stored configuration back in.
  useEffect(() => { setFormState(initial); setShowErrors(false); setError(null); }, [initial]);
  const set: SetForm = (fn) => setFormState(fn);
  const dirty = !isJsonEqual({ ...form, note: "" }, { ...initial, note: "" });
  useUnsavedGuard(dirty);
  const problems = problemsOf(form, { single, hasPassword: !!c.has_secrets?.password });

  const save = async () => {
    setShowErrors(true);
    if (Object.keys(problems).length) return setError("Fix the highlighted fields first.");
    setSaving(true);
    setError(null);
    try {
      await api.patch(`/rmm/configurations/${c.id}`, payloadOf(form, { single, create: false }));
      toast("Saved. Devices apply the new revision at their next policy refresh.");
      onSaved();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <fieldset disabled={!canEdit} className="min-w-0">
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_380px]">
          <Card title="Settings" className="min-w-0">
            <SettingsFields form={form} set={set} problems={showErrors ? problems : {}} storedPassword={!!c.has_secrets?.password} />
          </Card>
          <div className="min-w-0 space-y-4">
            <Card title="General">
              <CommonFields form={form} set={set} problems={showErrors ? problems : {}} editing={c} />
            </Card>
            {dirty && (
              <Card title="Note for the history">
                <Field hint="Optional. Shown with this revision on the History tab.">
                  <Input value={form.note} maxLength={500} placeholder="Why it changed" onChange={(e) => { const note = e.target.value; setFormState((f) => ({ ...f, note })); }} />
                </Field>
              </Card>
            )}
          </div>
        </div>
      </fieldset>
      {canEdit && (
        <SaveBar dirty={dirty} saving={saving} error={error} onSave={() => void save()} onDiscard={() => setFormState(initial)}
          note="Saving makes a new revision. Devices follow at their next policy refresh." />
      )}
    </>
  );
}

// ---------------------------------------------------------------- devices

function DevicesTab({ c, canRetry }: { c: ConfigurationDetail; canRetry: boolean }) {
  const scope = useScope();
  const { toast } = useFeedback();
  const [params, setParams] = useSearchParams();
  const state = params.get("state") ?? "";
  const setState = (s: string) => setParams((p) => { const n = new URLSearchParams(p); if (s) n.set("state", s); else n.delete("state"); return n; }, { replace: true });
  const list = useList<ConfigDevice>(`/rmm/configurations/${c.id}/devices`, { ...scope.query, state: state || undefined }, { pageSize: 50, refetchInterval: 30_000 });
  const [busy, setBusy] = useState<number | "all" | null>(null);

  const retry = async (deviceIds: number[]) => {
    setBusy(deviceIds.length === 1 ? deviceIds[0]! : "all");
    try {
      const res = await api.post<{ sent: number; skipped: { device_id: number; device_name: string; reason: string }[] }>(`/rmm/configurations/${c.id}/retry`, { device_ids: deviceIds });
      if (res.skipped?.length) toast(`Sent to ${plural(res.sent, "device")}. Skipped ${res.skipped.map((s) => `${s.device_name}: ${s.reason}`).join("; ")}`, res.sent ? "success" : "error");
      else toast(res.sent ? `Sent to ${plural(res.sent, "device")}. Each tries again now.` : "No failing device is online.");
      list.refetch();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };

  const columns: Column<ConfigDevice>[] = [
    {
      key: "device", header: "Device",
      cell: (d) => <DeviceWithClient id={d.device_id} clientId={d.client_id} name={d.device_name} online={d.online} clientName={scope.clientId ? null : d.client_name} tab="configurations" />,
    },
    {
      key: "state", header: "State", wide: true,
      cell: (d) => (d.agent_supported === false ? (
        <Tooltip content={`Devices need agent ${CONFIG_AGENT} or later for configurations.`}><span><Badge tone="yellow">Agent too old</Badge></span></Tooltip>
      ) : (
        <div className="min-w-0 max-w-xl">
          <ConfigStateBadge state={d.state} />
          {d.detail && <p className={`mt-0.5 text-[12.5px] break-words ${d.state === "failed" ? "text-red-700" : "text-ink-600"}`}>{d.detail}</p>}
          <Warnings warnings={d.warnings} />
          <KeysList keys={d.keys} />
          <UsersList users={d.users} />
        </div>
      )),
    },
    {
      key: "revision", header: "Revision", className: "whitespace-nowrap max-md:hidden",
      cell: (d) => (d.revision ? (
        <span className="tabular-nums">{d.revision}{d.revision !== c.revision && <span className="ml-1 text-[12px] text-amber-700">older</span>}</span>
      ) : <span className="text-ink-300">—</span>),
    },
    { key: "sources", header: "From", className: "max-lg:hidden", cell: (d) => <SourcesText sources={d.sources} /> },
    {
      key: "checked_at", header: "Checked", className: "whitespace-nowrap max-xl:hidden",
      cell: (d) => (
        <div>
          {d.checked_at ? <Tooltip content={fmtDateTime(d.checked_at)}><span className="text-ink-600">{timeAgo(d.checked_at)}</span></Tooltip> : <span className="text-ink-300">Never</span>}
          {d.drift_corrections > 0 && (
            <Tooltip content={d.last_drift_at ? `Last ${fmtDateTime(d.last_drift_at)}` : ""}><span className="block text-[12px] text-amber-700">{driftText(d.drift_corrections)}</span></Tooltip>
          )}
        </div>
      ),
    },
    ...(canRetry ? [{
      key: "actions", header: "", className: "w-24 text-right",
      cell: (d: ConfigDevice) => (d.state === "failed" || d.state === "waiting_secret" ? (
        <span data-noclick><Button size="sm" icon={RotateCw} loading={busy === d.device_id} disabled={!d.online} onClick={() => void retry([d.device_id])}>Retry</Button></span>
      ) : null),
    } satisfies Column<ConfigDevice>] : []),
  ];
  const n = c.devices ?? { applied: 0, waiting: 0, failed: 0, other: 0 };
  return (
    <DataTable
      columns={columns}
      list={list}
      rowKey={(d) => d.device_id}
      searchPlaceholder="Search devices…"
      dense
      toolbar={
        <>
          <Chips
            value={state}
            onChange={setState}
            options={[
              { id: "", label: "All" },
              { id: "failed", label: "Failed", count: scope.clientId ? null : n.failed, tone: "red" },
              { id: "waiting", label: "Waiting", count: scope.clientId ? null : n.waiting },
              { id: "applied", label: "Applied", count: scope.clientId ? null : n.applied },
              { id: "other", label: "Other", count: scope.clientId ? null : n.other },
            ]}
          />
          {canRetry && n.failed > 0 && <Button size="sm" icon={RotateCw} loading={busy === "all"} onClick={() => void retry([])} className="ml-auto">Retry all failing</Button>}
        </>
      }
      empty={
        <EmptyState title={state ? "No devices in this state" : "No device has it yet"}>
          {state ? undefined : "Add it to a policy to apply it to that policy's devices, or try it on one device first."}
        </EmptyState>
      }
    />
  );
}

// ---------------------------------------------------------------- used by

function AddToPolicyDialog({ c, open, onClose, onDone }: { c: ConfigurationDetail; open: boolean; onClose: () => void; onDone: () => void }) {
  const policies = usePolicies(open);
  const { toast } = useFeedback();
  const [policyId, setPolicyId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (open) { setPolicyId(""); setError(null); } }, [open]);
  const listed = new Set(c.used_by.filter((u) => !u.disabled).map((u) => u.policy_id));
  const rows = (policies.data?.items ?? []).filter((p) => !listed.has(p.id));
  const submit = async () => {
    if (!policyId) return setError(new Error("Choose a policy."));
    setBusy(true);
    setError(null);
    try {
      await api.post(`/rmm/configurations/${c.id}/policies`, { policy_id: Number(policyId) });
      toast("Added. The policy's devices apply it at their next policy refresh.");
      onDone();
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title={`Add ${c.name} to a policy`}
      description="It goes last in the policy's Configurations list, so another configuration of that policy that sets the same thing wins over it."
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={() => void submit()}>Add to policy</Button></>}>
      {policies.error ? <ErrorNote error={policies.error} /> : policies.isLoading ? <Loading /> : (
        <div className="space-y-3">
          <Field label="Policy">
            <Select value={policyId} onChange={(e) => setPolicyId(e.target.value)}>
              <option value="">Choose a policy…</option>
              {rows.map((p) => <option key={p.id} value={p.id}>{p.name}{p.enabled ? "" : " (off)"} · {plural(p.devices, "device")}</option>)}
            </Select>
          </Field>
          {rows.length === 0 && <p className="text-[13px] text-ink-500">Every policy already applies it.</p>}
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}

function UsedByTab({ c, canEdit, onChanged, onTry }: { c: ConfigurationDetail; canEdit: boolean; onChanged: () => void; onTry: () => void }) {
  const scope = useScope();
  const { toast, confirm } = useFeedback();
  const [adding, setAdding] = useState(false);
  const remove = async (policyId: number, name: string) => {
    if (!(await confirm({
      title: `Remove it from ${name}?`, confirmLabel: "Remove", danger: true,
      message: "Devices that get it only from this policy undo it at their next policy refresh: values go back to what they were, and Wi-Fi networks it added are removed.",
    }))) return;
    try {
      await api.del(`/rmm/configurations/${c.id}/policies/${policyId}`);
      toast(`Removed from ${name}`);
      onChanged();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <div className="grid items-start gap-4 lg:grid-cols-2">
      <Card title="Policies" help="Policies that list it, in their Configurations section. A policy can also switch off one it inherits."
        actions={canEdit && <Button size="sm" icon={Plus} onClick={() => setAdding(true)}>Add to policy</Button>}>
        {c.used_by.length === 0 ? (
          <div className="py-4 text-center">
            <p className="text-[13px] text-ink-500">No policy applies it yet, so no device has it.</p>
            {canEdit && <Button className="mt-3" variant="primary" icon={Plus} onClick={() => setAdding(true)}>Add to policy</Button>}
          </div>
        ) : (
          <ul className="divide-y divide-ink-100">
            {c.used_by.map((u) => (
              <li key={u.policy_id} className="flex items-center gap-2.5 py-2 text-[13px] first:pt-0 last:pb-0">
                <SlidersHorizontal className="size-4 shrink-0 text-ink-400" aria-hidden />
                <span className="min-w-0 flex-1">
                  <Link to={scope.to(`/policies/${u.policy_id}?section=configurations`)} className="font-medium text-ink-900 hover:text-brand-700">{u.policy_name}</Link>
                  {u.disabled && <Badge tone="yellow" className="ml-2">Switched off there</Badge>}
                </span>
                {canEdit && !u.disabled && <Button size="sm" variant="ghost" icon={X} onClick={() => void remove(u.policy_id, u.policy_name)}>Remove</Button>}
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card title="Single devices" help="Devices that apply it on their own, or where it is switched off, through the device's overrides."
        actions={canEdit && <Button size="sm" icon={MonitorSmartphone} onClick={onTry}>Try on one device</Button>}>
        {c.overrides.length === 0 ? (
          <p className="text-[13px] text-ink-500">No device sets it on its own. Try it on one device before you add it to a policy.</p>
        ) : (
          <ul className="divide-y divide-ink-100">
            {c.overrides.map((o) => (
              <li key={o.device_id} className="flex items-center gap-2.5 py-2 text-[13px] first:pt-0 last:pb-0">
                <MonitorSmartphone className="size-4 shrink-0 text-ink-400" aria-hidden />
                <Link to={scope.to(`/devices/${o.device_id}?tab=configurations`)} className="min-w-0 flex-1 font-medium text-ink-900 hover:text-brand-700">{o.device_name}</Link>
                {o.disabled ? <Badge tone="yellow">Not on this device</Badge> : <Badge tone="blue">Applied here</Badge>}
              </li>
            ))}
          </ul>
        )}
      </Card>
      <AddToPolicyDialog c={c} open={adding} onClose={() => setAdding(false)} onDone={onChanged} />
    </div>
  );
}

// ---------------------------------------------------------------- history

/** What restoring a revision does to the stored password (Wi-Fi only), in words. */
function passwordEffect(c: ConfigurationDetail, r: ConfigRevision): { text: string; blocked: boolean } | null {
  if (!c.secret_fields?.includes("password")) return null;
  const stored = !!c.has_secrets?.password;
  if (r.settings?.security === "open") {
    return { text: stored ? "That revision is an open network, so the stored password is deleted." : "That revision is an open network, which needs no password.", blocked: false };
  }
  if (stored) return { text: "The stored password stays as it is now.", blocked: false };
  return { text: "That revision needs a password and none is stored, so the server refuses it. Set a password on the Settings tab first.", blocked: true };
}

function HistoryTab({ c, canEdit, onChanged, onSettings }: { c: ConfigurationDetail; canEdit: boolean; onChanged: () => void; onSettings: () => void }) {
  const { toast, confirm } = useFeedback();
  const { data, error, isLoading } = useQuery({
    queryKey: ["configuration-revisions", c.id, c.revision],
    queryFn: () => api.get<List<ConfigRevision>>(`/rmm/configurations/${c.id}/revisions`),
  });
  const restore = async (r: ConfigRevision) => {
    const pw = passwordEffect(c, r);
    if (!(await confirm({
      title: `Restore revision ${r.revision}?`, confirmLabel: "Restore",
      message: `Its settings are saved as revision ${c.revision + 1}, and devices apply them at their next policy refresh.${pw ? ` ${pw.text}` : ""}`,
    }))) return;
    try {
      await api.post(`/rmm/configurations/${c.id}/revisions/${r.revision}/restore`);
      toast(`Revision ${r.revision} restored as revision ${c.revision + 1}`);
      onChanged();
    } catch (e) {
      // A secured revision while no password is stored: the server answers "secrets.password: required".
      const needsPassword = /secrets\.password/i.test(errorMessage(e)) || (pw?.blocked ?? false);
      if (needsPassword) {
        toast(`${errorMessage(e)}. Set the Wi-Fi password on the Settings tab first, then restore this revision.`, "error", {
          action: { label: "Open Settings", onClick: onSettings },
        });
      } else {
        toast(errorMessage(e), "error");
      }
    }
  };
  if (error) return <ErrorNote error={error} />;
  if (isLoading) return <Loading />;
  const items = data?.items ?? [];
  return (
    <Card title="Revisions" help="Each save is a revision. The newest 20 are kept. Passwords are never kept here, only that one changed." pad={false}>
      {items.length === 0 ? <p className="p-4 text-[13px] text-ink-500">No revisions yet.</p> : (
        <ul className="divide-y divide-ink-100">
          {items.map((r) => (
            <li key={r.revision} className="flex flex-wrap items-start gap-x-3 gap-y-2 px-4 py-3">
              <div className="min-w-0 flex-1 basis-72">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-ink-900 tabular-nums">Revision {r.revision}</span>
                  {r.revision === c.revision && <Badge tone="green" dot>Current</Badge>}
                  {r.secret_changed && <Badge tone="purple">Password changed</Badge>}
                </div>
                <p className="mt-0.5 text-[12.5px] text-ink-600">{summarize(c.type, r.settings)}</p>
                {r.note && <p className="mt-0.5 text-[12.5px] text-ink-800">{r.note}</p>}
                <p className="mt-0.5 text-[12px] text-ink-400">
                  <Tooltip content={fmtDateTime(r.changed_at)}><span>{timeAgo(r.changed_at)}</span></Tooltip>{r.changed_by_name ? ` by ${r.changed_by_name}` : ""}
                </p>
              </div>
              {canEdit && r.revision !== c.revision && <Button size="sm" icon={RotateCcw} onClick={() => void restore(r)}>Restore</Button>}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- page

function Page({ id }: { id: number }) {
  const scope = useScope();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const { single } = useMode();
  const { toast, confirm } = useFeedback();
  // Writes need Edit automation across all clients; Retry has its own rule on the server (its clients' devices only).
  const canEdit = useCanEditConfigurations();
  const canRetry = useCanEdit(["automation.edit", "devices.manage"]);
  const [params, setParams] = useSearchParams();
  const tab: Tab = (TABS as readonly string[]).includes(params.get("tab") ?? "") ? (params.get("tab") as Tab) : "settings";
  const setTab = (t: string) => setParams((p) => { const n = new URLSearchParams(p); n.set("tab", t); n.delete("state"); return n; });
  const { data: c, error, isLoading } = useQuery({
    queryKey: ["configuration", id],
    queryFn: () => api.get<ConfigurationDetail>(`/rmm/configurations/${id}`),
    refetchInterval: 30_000,
  });
  const [trying, setTrying] = useState(false);
  const [blocked, setBlocked] = useState<{ used_by: ConfigurationDetail["used_by"]; overrides: ConfigurationDetail["overrides"] } | null>(null);

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["configuration", id] });
    void qc.invalidateQueries({ queryKey: ["configuration-revisions", id] });
    invalidate("list");
  };

  if (error) return <><BackLink /><ErrorNote error={error} /></>;
  if (isLoading || !c) return <Loading />;
  const def = CONFIG_TYPES[c.type];

  const tryOn = async (devices: PickedDevice[]) => {
    setTrying(false);
    const d = devices[0];
    if (!d) return;
    try {
      const changed = await applyOnDevice(d.id, c.id);
      const name = d.display_name || d.hostname;
      toast(changed ? `${name} applies it at its next policy refresh.` : `${name} already gets it from its policies.`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const remove = async () => {
    if (!(await confirm({
      title: `Delete ${c.name}?`, confirmLabel: "Delete configuration", danger: true,
      message: "Its settings and history are deleted. Only a configuration no policy or device lists can be deleted.",
    }))) return;
    try {
      await api.del(`/rmm/configurations/${c.id}`);
      toast(`${c.name} deleted`);
      invalidate("list");
      navigate(scope.to("/configurations"));
    } catch (e) {
      if (errorIs(e, "InUse")) {
        setBlocked({ used_by: errorData<ConfigurationDetail["used_by"]>(e, "used_by") ?? c.used_by, overrides: errorData<ConfigurationDetail["overrides"]>(e, "overrides") ?? c.overrides });
        return;
      }
      toast(errorMessage(e), "error");
    }
  };
  const menu: MenuItem[] = canEdit ? [{ label: "Delete configuration", icon: Trash2, danger: true, onSelect: () => void remove() }] : [];
  const pickerClient = !c.all_clients && c.clients.length === 1 ? c.clients[0]!.id : undefined;
  const n = c.devices ?? { applied: 0, waiting: 0, failed: 0, other: 0 };

  return (
    <>
      <BackLink />
      <PageHeader
        icon={def?.icon ?? Settings2}
        title={c.name}
        subtitle={
          <MetaList>
            <span className="inline-flex items-center gap-1"><TypeIcon type={c.type} className="size-3.5" />{def?.label ?? c.type}</span>
            <span>{summarize(c.type, c.settings)}</span>
            <span>Revision {c.revision}</span>
            {!single && <span>{c.all_clients ? "All clients" : c.clients.map((x) => x.name).join(", ")}</span>}
            <span>{DEVICE_CLASS_LABEL[c.device_class] ?? c.device_class}</span>
          </MetaList>
        }
        actions={
          <>
            {canEdit && <Button icon={MonitorSmartphone} onClick={() => setTrying(true)}>Try on one device</Button>}
            {canEdit && <Button variant="primary" icon={Plus} onClick={() => setTab("used-by")}>Add to policy</Button>}
            {menu.length > 0 && <Menu trigger={<Button icon={MoreHorizontal} aria-label="More actions" />} items={menu} />}
          </>
        }
      />
      {c.description && <p className="-mt-2 mb-4 max-w-3xl text-[13px] whitespace-pre-line text-ink-600">{c.description}</p>}
      {n.failed > 0 && tab !== "devices" && (
        <button type="button" onClick={() => setParams({ tab: "devices", state: "failed" })}
          className="mb-4 flex w-full flex-wrap items-center gap-x-3 gap-y-1 rounded-xl border border-red-200 bg-red-50 px-4 py-2.5 text-left text-[13.5px] text-red-900 hover:bg-red-100/60">
          <span className="font-medium">Failing on {plural(n.failed, "device")}.</span>
          <span className="text-red-800 underline-offset-2 hover:underline">Show them</span>
        </button>
      )}
      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "settings", label: "Settings" },
          { id: "devices", label: <span className="inline-flex items-center gap-1.5">Devices{n.failed > 0 && <span className="size-1.5 rounded-full bg-red-500" aria-label="failing" />}</span>, count: n.applied + n.waiting + n.failed + n.other },
          { id: "used-by", label: "Used by", count: c.used_by.length + c.overrides.length },
          { id: "history", label: <span className="inline-flex items-center gap-1.5"><History className="size-3.5" />History</span> },
        ]}
      />
      {tab === "settings" && <SettingsTab c={c} canEdit={canEdit} onSaved={refresh} />}
      {tab === "devices" && (
        <>
          <div className="mb-3"><DeviceCountsLine d={n} /></div>
          <DevicesTab c={c} canRetry={canRetry} />
        </>
      )}
      {tab === "used-by" && <UsedByTab c={c} canEdit={canEdit} onChanged={refresh} onTry={() => setTrying(true)} />}
      {tab === "history" && <HistoryTab c={c} canEdit={canEdit} onChanged={refresh} onSettings={() => setTab("settings")} />}

      <DevicePickerDialog
        open={trying}
        clientId={pickerClient}
        title={`Try ${c.name} on one device`}
        description={`The device applies it through its own overrides, whatever its policies say. Remove it there (Configurations tab of the device) when you are done.${c.all_clients ? "" : " Devices of other clients do not get it."}`}
        confirmLabel="Apply on this device"
        onClose={() => setTrying(false)}
        onPick={(d) => void tryOn(d)}
      />
      <Modal open={!!blocked} onClose={() => setBlocked(null)} title={`${c.name} is still in use`}
        description="Remove it from these first, then delete it." footer={<Button variant="primary" onClick={() => setBlocked(null)}>OK</Button>}>
        <ul className="divide-y divide-ink-100 text-[13px]">
          {(blocked?.used_by ?? []).map((u) => (
            <li key={`p${u.policy_id}`} className="py-2"><Link to={scope.to(`/policies/${u.policy_id}?section=configurations`)} className="font-medium text-brand-700 hover:underline">{u.policy_name}</Link> <span className="text-ink-500">policy</span></li>
          ))}
          {(blocked?.overrides ?? []).map((o) => (
            <li key={`d${o.device_id}`} className="py-2"><Link to={scope.to(`/devices/${o.device_id}?tab=configurations`)} className="font-medium text-brand-700 hover:underline">{o.device_name}</Link> <span className="text-ink-500">device override</span></li>
          ))}
        </ul>
      </Modal>
    </>
  );
}

function BackLink() {
  const scope = useScope();
  return (
    <Link to={scope.to("/configurations")} className="mb-3 inline-flex items-center gap-1.5 text-[13px] font-medium text-ink-500 hover:text-ink-900">
      <ArrowLeft className="size-3.5" /> Configurations
    </Link>
  );
}

export default function ConfigurationPage() {
  const { id } = useParams();
  const numeric = Number(id);
  if (!Number.isInteger(numeric) || numeric <= 0) {
    return <EmptyState icon={Settings2} title="Configuration not found">The address does not point to a configuration.</EmptyState>;
  }
  return <Page key={numeric} id={numeric} />;
}
