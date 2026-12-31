// One configuration: its settings, the devices it applies to (and how each is doing), the policies that apply it, and
// its revisions. Tabs live in the URL (?tab=).
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Check, Copy, History, MonitorSmartphone, MoreHorizontal, Plus, RotateCcw, RotateCw, Settings2, ShieldAlert, SlidersHorizontal, Trash2, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import {
  Badge, Button, Card, Checkbox, EmptyState, ErrorNote, Field, Input, Loading, Menu, MetaList, Modal, PageHeader, Select, Tabs, Tooltip, useFeedback, type MenuItem,
} from "@/components/ui";
import { api, errorMessage, noPage, type List } from "@/lib/api";
import { errorData, errorIs } from "@/lib/library";
import { fmtDateTime, plural, timeAgo } from "@/lib/format";
import {
  CONFIG_AGENT, CONFIG_TYPES, DEVICE_CLASS_LABEL, isEnterprise, NO_DEVICES, partLabel, sameConfiguration, summarize, typeLabel, useCanEditConfigurations, type ConfigDevice, type ConfigRevision, type Configuration, type ConfigurationDetail,
} from "@/lib/configurations";
import { useCanEdit, useInvalidate, useMode, useScope } from "@/lib/scope";
import { Chips, DeviceWithClient } from "@/pages/rmm/parts";
import { DevicePickerDialog, type PickedDevice } from "../DevicePicker";
import { usePolicies } from "../policy/types";
import { isJsonEqual, SaveBar, useUnsavedGuard } from "../shared";
import { useAcknowledge } from "./acknowledge";
import { BundleEditor, pickSection, refusedText } from "./editor";
import { devicesNotice, formOf, payloadOf, problemCount, problemsOf, withRefusals, type ConfigForm, type SetForm } from "./forms";
import { applyOnDevice } from "./overrides";
import { DuplicateDialog, EVERYONE, PilotBanner, RolloutFields, rolloutProblem, rolloutRequest, type RolloutDraft } from "./rollout";
import { ConfigStateBadge, DeviceCountsLine, driftText, PartStates, SourcesText, TypeChips, TypeIcon } from "./parts";

const TABS = ["settings", "devices", "used-by", "history"] as const;
type Tab = (typeof TABS)[number];

// ---------------------------------------------------------------- settings

function SettingsTab({ c, canEdit, onSaved }: { c: ConfigurationDetail; canEdit: boolean; onSaved: (saved: Configuration) => void }) {
  const { single } = useMode();
  const { toast } = useFeedback();
  // The page loads the configuration again every 30 seconds, mostly for the device counts. The form goes on from the one it
  // started with (`base`), and starts again only when the settings themselves changed and nothing typed would be lost.
  const [base, setBase] = useState<Configuration>(c);
  const initial = useMemo(() => formOf(base), [base]);
  const [form, setFormState] = useState<ConfigForm>(initial);
  const [rollout, setRollout] = useState<RolloutDraft>(EVERYONE);
  const [showErrors, setShowErrors] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const start = (from: Configuration) => setBase({ ...from });
  useEffect(() => { setFormState(initial); setRollout(EVERYONE); setShowErrors(false); setError(null); }, [initial]);
  const set: SetForm = (fn) => setFormState(fn);
  const dirty = !isJsonEqual({ ...form, note: "" }, { ...initial, note: "" });
  const changedElsewhere = !sameConfiguration(c, base);
  useEffect(() => { if (changedElsewhere && !dirty && !saving) start(c); }, [changedElsewhere, dirty, saving, c]);
  useUnsavedGuard(dirty);
  const problems = problemsOf(form, { single });
  // Only a change devices notice can go to a pilot. During a pilot every change goes to its devices.
  const noticed = dirty && devicesNotice(form, initial);
  const asksWho = noticed && !c.rollout;
  const [params, setParams] = useSearchParams();
  // From what the form started with, so removing a part does not jump to another section while editing.
  const section = pickSection(params.get("section"), initial);

  const save = async () => {
    setShowErrors(true);
    if (problemCount(problems)) return setError("Fix the highlighted fields first. Sections with a red dot need attention.");
    const pilot = asksWho && rollout.stage === "pilot";
    if (pilot && rolloutProblem(rollout)) return setError(rolloutProblem(rollout));
    setSaving(true);
    setError(null);
    try {
      const saved = await api.patch<Configuration>(`/rmm/configurations/${c.id}`, { ...payloadOf(form, { single, create: false }), ...(pilot ? { rollout: rolloutRequest(rollout) } : {}) });
      toast(pilot || (noticed && c.rollout) ? "Saved. The pilot devices get it at their next policy refresh." : noticed ? "Saved. Devices get the new revision at their next policy refresh." : "Saved.");
      onSaved(saved);
      start(saved);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      {changedElsewhere && dirty && !saving && (
        <div role="status" className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-2 rounded-xl border border-amber-200 bg-amber-50 px-4 py-2.5 text-[13.5px] text-amber-900">
          <span className="min-w-0 flex-1 basis-80">
            <span className="font-medium">{c.updated_by_name ? `${c.updated_by_name} changed this configuration` : "This configuration was changed"} while you were editing it.</span>{" "}
            Your changes are still here. Saving them replaces the other change.
          </span>
          <Button size="sm" onClick={() => start(c)}>Discard mine and show the other</Button>
        </div>
      )}
      <fieldset disabled={!canEdit} className="min-w-0 space-y-4">
        <BundleEditor
          form={withRefusals(form, c)}
          set={set}
          problems={showErrors ? problems : { general: {}, parts: {} }}
          editing={c}
          canEdit={canEdit}
          section={section}
          onSection={(s) => setParams((p) => { const n = new URLSearchParams(p); n.set("section", s); return n; }, { replace: true })}
        />
        {asksWho && (
          <Card title={<span id="who-first">Who gets this change first</span>}>
            <RolloutFields draft={rollout} set={setRollout} error={showErrors ? rolloutProblem(rollout) : null} />
          </Card>
        )}
        {noticed && (
          <Card title="Note for the history">
            <Field hint="Optional. Shown with this revision on the History tab.">
              <Input value={form.note} maxLength={500} placeholder="Why it changed" onChange={(e) => { const note = e.target.value; setFormState((f) => ({ ...f, note })); }} />
            </Field>
          </Card>
        )}
      </fieldset>
      {canEdit && (
        <SaveBar dirty={dirty} saving={saving} error={error} onSave={() => void save()} onDiscard={() => start(c)}
          note={!noticed ? "You have unsaved changes. Devices keep the settings they have."
            : c.rollout ? "A pilot is running: saving gives this change to its devices, and the wait for the release starts over."
            : rollout.stage === "pilot" ? "Saving makes a new revision for the pilot devices."
            : <>Saving gives this to every device at its next policy refresh. <button type="button" className="font-medium text-brand-700 hover:underline" onClick={() => {
                setRollout((r) => ({ ...r, stage: "pilot", percent: r.percent || 10 }));
                setTimeout(() => document.getElementById("who-first")?.scrollIntoView({ block: "center" }), 50);
              }}>Try it on some devices first</button></>} />
      )}
    </>
  );
}

// ---------------------------------------------------------------- devices

function DevicesTab({ c, canRetry, onChanged }: { c: ConfigurationDetail; canRetry: boolean; onChanged: () => void }) {
  const scope = useScope();
  const { toast } = useFeedback();
  const [params, setParams] = useSearchParams();
  const state = params.get("state") ?? "";
  const pilot = params.get("pilot") === "true" && !!c.rollout;
  const setPilot = (on: boolean) => setParams((p) => { const n = new URLSearchParams(p); if (on) n.set("pilot", "true"); else n.delete("pilot"); return n; }, { replace: true });
  const setState = (s: string) => setParams((p) => { const n = new URLSearchParams(p); if (s) n.set("state", s); else n.delete("state"); return n; }, { replace: true });
  const list = useList<ConfigDevice>(`/rmm/configurations/${c.id}/devices`, { ...scope.query, state: state || undefined, pilot: pilot || undefined }, { pageSize: 50, refetchInterval: 30_000 });
  const [busy, setBusy] = useState<number | "all" | null>(null);
  const [selected, setSelected] = useState<Set<string | number>>(new Set());
  const canExcuse = useCanEdit("devices.manage");
  const acknowledge = useAcknowledge(() => { setSelected(new Set()); void list.refetch(); onChanged(); });
  useEffect(() => setSelected(new Set()), [state, pilot, list.q, list.page]);
  const picked = list.rows.filter((d) => selected.has(d.device_id));
  const failing = picked.filter((d) => d.state === "failed");
  // Without a failure among them, those whose acknowledged failures still count against compliance can be excused.
  const excusable = canExcuse && !failing.length ? picked.filter((d) => d.parts?.some((p) => p.acknowledged && !p.acknowledged.excused && p.type !== "bitlocker")) : [];
  const chosen = failing.length ? failing : excusable;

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
          <span className="flex flex-wrap items-center gap-1.5"><ConfigStateBadge state={d.state} report={d.mode === "report"} />{c.rollout && d.pilot && <Badge tone="blue">Pilot</Badge>}</span>
          <PartStates parts={d.parts} report={d.mode === "report"} ack={canRetry ? acknowledge.actions(c.id, { id: d.device_id, name: d.device_name }) : undefined} />
        </div>
      )),
    },
    {
      key: "revision", header: "Revision", className: "whitespace-nowrap max-md:hidden",
      cell: (d) => (d.revision ? (
        <span className="tabular-nums">{d.revision}{d.revision !== (c.rollout && !d.pilot ? c.rollout.everyone_revision : c.revision) && <span className="ml-1 text-[12px] text-amber-700">older</span>}</span>
      ) : <span className="text-ink-300">—</span>),
    },
    { key: "sources", header: "From", className: "max-lg:hidden", cell: (d) => <SourcesText sources={d.sources} /> },
    {
      key: "checked_at", header: "Checked", className: "whitespace-nowrap max-xl:hidden",
      cell: (d) => {
        // The bundle was checked when its parts last were; corrections add up over its parts.
        const checked = (d.parts ?? []).map((p) => p.checked_at).filter(Boolean).sort().pop();
        const drift = (d.parts ?? []).reduce((n, p) => n + (p.drift_corrections ?? 0), 0);
        return (
          <div>
            {checked ? <Tooltip content={fmtDateTime(checked)}><span className="text-ink-600">{timeAgo(checked)}</span></Tooltip> : <span className="text-ink-300">Never</span>}
            {drift > 0 && <span className="block text-[12px] text-amber-700">{driftText(drift)}</span>}
          </div>
        );
      },
    },
    ...(canRetry ? [{
      key: "actions", header: "", className: "w-24 text-right",
      cell: (d: ConfigDevice) => (d.state === "failed" || d.state === "waiting_secret" ? (
        <span data-noclick><Button size="sm" icon={RotateCw} loading={busy === d.device_id} disabled={!d.online} onClick={() => void retry([d.device_id])}>Retry</Button></span>
      ) : null),
    } satisfies Column<ConfigDevice>] : []),
  ];
  const n = (pilot ? c.rollout?.devices : c.devices) ?? NO_DEVICES;
  return (
    <>
    {acknowledge.dialog}
    <DataTable
      columns={columns}
      list={list}
      rowKey={(d) => d.device_id}
      rowLabel={(d) => d.device_name}
      selected={canRetry ? selected : undefined}
      onSelect={canRetry ? setSelected : undefined}
      bulk={
        <Button size="sm" icon={Check} disabled={!chosen.length}
          onClick={() => acknowledge.ask({ configurationId: c.id, devices: chosen.map((d) => ({ id: d.device_id, name: d.device_name })), excuse: !failing.length })}>
          {failing.length ? `Acknowledge failures on ${plural(failing.length, "device")}…` : excusable.length ? `Excuse ${plural(excusable.length, "device")} from compliance…` : "None of them fails"}
        </Button>
      }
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
              ...(c.mode === "report" || n.differs > 0 ? [{ id: "differs", label: "Differs", count: scope.clientId ? null : n.differs }] : []),
              { id: "waiting", label: "Waiting", count: scope.clientId ? null : n.waiting },
              { id: "applied", label: c.mode === "report" ? "As set" : "Applied", count: scope.clientId ? null : n.applied },
              { id: "other", label: "Other", count: scope.clientId ? null : n.other },
              ...((n.acknowledged ?? 0) > 0 || state === "acknowledged" ? [{ id: "acknowledged", label: "Acknowledged", count: scope.clientId ? null : n.acknowledged ?? 0 }] : []),
            ]}
          />
          {c.rollout && <Checkbox checked={pilot} onChange={setPilot} label="Pilot devices only" />}
          {canRetry && n.failed > 0 && <Button size="sm" icon={RotateCw} loading={busy === "all"} onClick={() => void retry([])} className="ml-auto">Retry all failing</Button>}
        </>
      }
      empty={
        <EmptyState title={state ? "No devices in this state" : "No device has it yet"}>
          {state ? undefined : "Add it to a policy to apply it to that policy's devices, or try it on one device first."}
        </EmptyState>
      }
    />
    </>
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
      message: "Devices that get it only from this policy undo it at their next policy refresh: values go back to what they were, and what it added, such as Wi-Fi networks, is removed. Domain joins, device names, and local admin passwords stay.",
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

const names = (xs: string[]) => (xs.length <= 1 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);

/** The secret a part needs to be stored, by its settings ("" for none): personal Wi-Fi, a domain join, an L2TP VPN. */
function secretNeeded(type: string, s: Record<string, any> | null | undefined): string {
  if (type === "wifi") return s?.security === "open" || isEnterprise(s?.security) ? "" : "password";
  if (type === "domain_join") return "password";
  if (type === "vpn") return s?.tunnel === "l2tp" ? "psk" : "";
  return "";
}
const secretNoun = (type: string) => (type === "vpn" ? "pre-shared key" : "password");

/**
 * What restoring a revision does, in words: parts added since are removed, and per part with a secret what happens to
 * it. Parts that still exist keep their stored secret; one that needs none drops it; one that needs a secret and has
 * none stored (because it needs none now, or was removed since and comes back as a new part) makes the server refuse
 * the restore.
 */
function restoreEffect(c: ConfigurationDetail, r: ConfigRevision): { text: string; blocked: boolean } {
  const out: string[] = [];
  const kept = new Set(r.parts.map((p) => p.id));
  const dropped = c.parts.filter((p) => !kept.has(p.id)).map((p) => partLabel(p.type, p.settings));
  if (dropped.length) out.push(`${names(dropped)} ${dropped.length === 1 ? "is" : "are"} removed, and devices undo ${dropped.length === 1 ? "it" : "them"}.`);
  const deleted: string[] = [];
  const gone: string[] = [];
  const unset: string[] = [];
  let anySecret = false;
  for (const p of r.parts) {
    const now = c.parts.find((x) => x.id === p.id);
    const stored = Object.values(now?.has_secrets ?? {}).some(Boolean);
    const need = secretNeeded(p.type, p.settings);
    if (!need) { if (stored) deleted.push(partLabel(p.type, p.settings)); continue; }
    anySecret = true;
    if (!now) gone.push(partLabel(p.type, p.settings));
    else if (!stored) unset.push(partLabel(p.type, p.settings));
  }
  if (deleted.length) out.push(`${names(deleted)} ${deleted.length === 1 ? "needs" : "need"} no password in that revision, so ${deleted.length === 1 ? "its stored password is" : "their stored passwords are"} deleted.`);
  if (gone.length) {
    out.push(`${names(gone)} ${gone.length === 1 ? "was" : "were"} removed since, so no password is stored for ${gone.length === 1 ? "it" : "them"} and the server refuses this restore. Add ${gone.length === 1 ? "it" : "them"} again on the Settings tab instead.`);
  }
  if (unset.length) {
    out.push(`${names(unset)} ${unset.length === 1 ? "has" : "have"} no stored password now, so the server refuses this restore. Set ${unset.length === 1 ? "its password" : "their passwords"} on the Settings tab first.`);
  }
  if (!gone.length && !unset.length && anySecret && !deleted.length) out.push("Stored passwords stay as they are now.");
  return { text: out.join(" "), blocked: gone.length + unset.length > 0 };
}

function HistoryTab({ c, canEdit, onChanged, onSettings }: { c: ConfigurationDetail; canEdit: boolean; onChanged: () => void; onSettings: () => void }) {
  const { toast, confirm } = useFeedback();
  const { data, error, isLoading } = useQuery({
    queryKey: ["configuration-revisions", c.id, c.revision],
    queryFn: () => api.get<List<ConfigRevision>>(`/rmm/configurations/${c.id}/revisions`),
  });
  const restore = async (r: ConfigRevision) => {
    const effect = restoreEffect(c, r);
    if (!(await confirm({
      title: `Restore revision ${r.revision}?`, confirmLabel: "Restore",
      message: `Its parts are saved as revision ${c.revision + 1}, and ${c.rollout ? "the pilot devices get" : "devices get"} them at their next policy refresh.${effect.text ? ` ${effect.text}` : ""}`,
    }))) return;
    try {
      await api.post(`/rmm/configurations/${c.id}/revisions/${r.revision}/restore`);
      toast(`Revision ${r.revision} restored as revision ${c.revision + 1}`);
      onChanged();
    } catch (e) {
      // A part that needs a secret without a stored one: the server refuses with a "password: required" error.
      const needsPassword = /password|psk/i.test(errorMessage(e)) || effect.blocked;
      if (needsPassword) {
        toast(`${errorMessage(e)}. Add the part or set its password on the Settings tab instead of restoring.`, "error", {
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
    <Card title="Revisions" help="Each save is a revision of the whole configuration. The newest 20 are kept. Passwords are never kept here, only that one changed." pad={false}>
      {items.length === 0 ? <p className="p-4 text-[13px] text-ink-500">No revisions yet.</p> : (
        <ul className="divide-y divide-ink-100">
          {items.map((r) => (
            <li key={r.revision} className="flex flex-wrap items-start gap-x-3 gap-y-2 px-4 py-3">
              <div className="min-w-0 flex-1 basis-72">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium text-ink-900 tabular-nums">Revision {r.revision}</span>
                  {r.revision === c.revision && <Badge tone="green" dot>Current</Badge>}
                  {c.rollout && r.revision === c.rollout.everyone_revision && <Badge tone="gray">Devices outside the pilot</Badge>}
                  {r.mode === "report" && <Badge tone="yellow">Report only</Badge>}
                </div>
                <ul className="mt-0.5 space-y-0.5">
                  {r.parts.map((p) => (
                    <li key={p.id} className="flex items-start gap-1.5 text-[12.5px] text-ink-600">
                      <TypeIcon type={p.type} className="mt-0.5 size-3.5 shrink-0 text-ink-400" />
                      <span className="min-w-0">
                        <span className="font-medium text-ink-800">{CONFIG_TYPES[p.type]?.multiple || p.type === "browser" ? partLabel(p.type, p.settings) : typeLabel(p.type)}</span>
                        {" · "}{summarize(p.type, p.settings)}
                        {p.secret_changed && <span className="text-purple-700"> · {secretNoun(p.type)} changed</span>}
                      </span>
                    </li>
                  ))}
                </ul>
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
  const setTab = (t: string) => setParams((p) => { const n = new URLSearchParams(p); n.set("tab", t); n.delete("state"); n.delete("pilot"); return n; });
  const { data: c, error, isLoading } = useQuery({
    queryKey: ["configuration", id],
    queryFn: () => api.get<ConfigurationDetail>(`/rmm/configurations/${id}`),
    refetchInterval: 30_000,
  });
  const [trying, setTrying] = useState(false);
  const [copying, setCopying] = useState(false);
  const [blocked, setBlocked] = useState<{ used_by: ConfigurationDetail["used_by"]; overrides: ConfigurationDetail["overrides"] } | null>(null);

  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["configuration", id] });
    void qc.invalidateQueries({ queryKey: ["configuration-revisions", id] });
    invalidate("list");
  };

  if (noPage(error, c)) return <><BackLink /><ErrorNote error={error} /></>;
  if (isLoading || !c) return <Loading />;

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
      // Taken out of every policy, but devices are still undoing it and report that back.
      if (errorIs(e, "StillRemoving")) {
        const n = Number(errorData(e, "devices") ?? 0);
        toast(`${n > 0 ? `${plural(n, "device")} ${n === 1 ? "is" : "are"}` : "Some devices are"} still undoing this configuration. You can delete it once they have reported, usually within an hour.`, "info");
        return;
      }
      toast(errorMessage(e), "error");
    }
  };
  const menu: MenuItem[] = canEdit ? [{ label: "Duplicate…", icon: Copy, onSelect: () => setCopying(true) }, { label: "Delete configuration", icon: Trash2, danger: true, onSelect: () => void remove() }] : [];
  const pickerClient = !c.all_clients && c.clients.length === 1 ? c.clients[0]!.id : undefined;
  // The open section says itself that its password was refused; the banner is for everywhere else.
  const openSection = tab === "settings" ? pickSection(params.get("section"), c) : null;
  const n = c.devices ?? NO_DEVICES;

  return (
    <>
      <BackLink />
      <PageHeader
        icon={Settings2}
        title={c.name}
        subtitle={
          <MetaList>
            <TypeChips parts={c.parts} />
            <span>Revision {c.revision}</span>
            {!single && <span>{c.all_clients ? "All clients" : c.clients.map((x) => x.name).join(", ")}</span>}
            <span>{DEVICE_CLASS_LABEL[c.device_class] ?? c.device_class}</span>
            {c.mode === "report" && <Badge tone="yellow">Report only</Badge>}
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
      <PilotBanner c={c} canEdit={canEdit} onChanged={refresh} onDevices={() => setParams({ tab: "devices", pilot: "true" })} />
      {c.parts.filter((p) => p.credentials_refused && p.type !== openSection).map((p) => (
        <button key={p.id} type="button" onClick={() => setParams({ tab: "settings", section: p.type })}
          className="mb-4 flex w-full items-start gap-2.5 rounded-xl border border-red-200 bg-red-50 px-4 py-2.5 text-left text-[13.5px] text-red-900 hover:bg-red-100/60">
          <ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
          <span className="min-w-0">
            <span className="font-medium">{typeLabel(p.type)}: {refusedText(p.credentials_refused!)}</span>
            {canEdit && <span className="ml-2 text-red-800 underline underline-offset-2">Open {typeLabel(p.type)}</span>}
          </span>
        </button>
      ))}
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
          { id: "devices", label: <span className="inline-flex items-center gap-1.5">Devices{n.failed > 0 && <span className="size-1.5 rounded-full bg-red-500" aria-label="failing" />}</span>, count: n.applied + n.waiting + n.differs + n.failed + n.other },
          { id: "used-by", label: "Used by", count: c.used_by.length + c.overrides.length },
          { id: "history", label: <span className="inline-flex items-center gap-1.5"><History className="size-3.5" />History</span> },
        ]}
      />
      {tab === "settings" && <SettingsTab c={c} canEdit={canEdit} onSaved={(saved) => {
        qc.setQueryData<ConfigurationDetail>(["configuration", id], (old) => (old ? { ...old, ...saved } : old));
        refresh();
      }} />}
      {tab === "devices" && (
        <>
          <div className="mb-3"><DeviceCountsLine d={n} report={c.mode === "report"} /></div>
          <DevicesTab c={c} canRetry={canRetry} onChanged={refresh} />
        </>
      )}
      {tab === "used-by" && <UsedByTab c={c} canEdit={canEdit} onChanged={refresh} onTry={() => setTrying(true)} />}
      {tab === "history" && <HistoryTab c={c} canEdit={canEdit} onChanged={refresh} onSettings={() => setTab("settings")} />}

      <DuplicateDialog c={c} open={copying} onClose={() => setCopying(false)} />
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
