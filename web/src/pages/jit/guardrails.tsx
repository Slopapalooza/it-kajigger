// Guardrails ("Safety limits" in the UI): restrictions checked before any rule (docs/jit-admin.md section 6). The value for all clients sets the
// baseline; a client, device folder, or device can only add restrictions (the server ignores an "off" below the
// global level), and offline rules on virtual machines need some level to allow them and none to refuse them.
// The Settings page edits all clients and one client and lists the folder and device overrides; the device's Admin
// access tab shows the values in effect and edits the device's own override.
import { useQuery } from "@tanstack/react-query";
import { Monitor, Pencil, Plus } from "lucide-react";
import { useMemo, useState } from "react";
import { LookupSelect } from "@/components/form";
import { Badge, Button, Card, ErrorNote, Field, HelpTip, Loading, Modal, Select, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { useCanEdit, useInvalidate, useMode, useScope } from "@/lib/scope";
import { DevicePickerDialog, deviceLabel } from "@/pages/automation/DevicePicker";
import { DeviceLink } from "@/pages/rmm/parts";
import { FolderIndex, FolderSelect, useFolders } from "@/pages/rmm/folders";
import { jitApi, jitKey, PERM, type GuardrailRow, type Guardrails, type GuardrailsDoc } from "./api";
import { ChoiceControl, RowNote, SettingRow, Source, SwitchControl } from "./settingsParts";

/** `short` names the guardrail in the folder and device list. */
export const GUARDRAILS: { key: keyof Guardrails; label: string; short: string; help: string }[] = [
  { key: "require_scan", label: "Require a malware scan result", short: "Scan required", help: "Requests without a scan result go to a technician; no automatic rule approves them." },
  { key: "deny_on_scan_unavailable", label: "Deny when the file cannot be scanned", short: "Deny without a scan", help: "Stricter than requiring a scan: when the device's scanner is off or missing, the request is refused instead of going to a technician." },
  { key: "deny_unsigned_auto", label: "Never approve unsigned files automatically", short: "Unsigned files to a technician", help: "Unsigned files always go to a technician." },
  { key: "require_strict_descendants", label: "Require strict control of child programs", short: "Strict child-program control", help: "Only the child programs a rule names may start elevated." },
  { key: "offline_allow_vm", label: "Allow offline rules on virtual machines", short: "Offline rules on virtual machines", help: "A copied virtual machine could replay offline rules. Allowed only when some level allows it and no level refuses it." },
];

/** This build cannot enforce strict child-program control, so the server denies every elevated program while it is on. */
const STRICT_NOTE = "Not available in this build: turning it on denies every request to run a program as administrator.";

type Partial5 = Partial<Guardrails>;

/** The effective values, worked out as the server does (combineGuardrails): narrower levels only tighten. */
export function combineGuardrails(defaults: Partial5, global: Partial5 | undefined, narrower: (Partial5 | undefined)[]): Guardrails {
  const e: Guardrails = {
    require_scan: global?.require_scan ?? defaults.require_scan ?? true,
    deny_on_scan_unavailable: global?.deny_on_scan_unavailable ?? defaults.deny_on_scan_unavailable ?? false,
    deny_unsigned_auto: global?.deny_unsigned_auto ?? defaults.deny_unsigned_auto ?? true,
    require_strict_descendants: global?.require_strict_descendants ?? defaults.require_strict_descendants ?? false,
    offline_allow_vm: false,
  };
  for (const g of narrower) {
    for (const k of ["require_scan", "deny_on_scan_unavailable", "deny_unsigned_auto", "require_strict_descendants"] as const) if (g?.[k]) e[k] = true;
  }
  const levels = [global, ...narrower].map((g) => g?.offline_allow_vm).filter((v) => v !== undefined && v !== null);
  e.offline_allow_vm = levels.includes(true) && !levels.includes(false);
  return e;
}

const has = (v: boolean | null | undefined): v is boolean => v !== undefined && v !== null;
const onOff = (v: boolean | undefined) => (v ? "on" : "off");
const vmWord = (v: boolean | undefined) => (v ? "allowed" : "not allowed");

/**
 * One guardrail as a settings row.
 * - All clients: a switch (a select for virtual machines) showing the value in effect, with the default and Reset.
 * - Narrower levels (client, folder, device) can only add a restriction: the switch turns it on at this level; when
 *   the level above already has it on, the switch shows on and cannot be changed here. Virtual machines keep three
 *   choices (inherit, allow, refuse), because a refusal at any level wins.
 * `parent` is the value this level inherits (unknown for a folder: undefined).
 */
export function GuardrailSetting({ g, own, parent, level, parentWord, onChange }: {
  g: (typeof GUARDRAILS)[number]; own: boolean | null | undefined; parent: boolean | undefined;
  level: "global" | "narrower"; parentWord: "default" | "all clients" | "inherited";
  onChange: (v: boolean | undefined) => void;
}) {
  const vm = g.key === "offline_allow_vm";
  const isSet = has(own);
  const sourceWord = parentWord === "inherited" ? "all clients" : parentWord;
  const source = (shown: string) => parentWord === "inherited"
    ? (isSet ? <button type="button" className="text-[12.5px] font-medium text-brand-700 hover:underline" onClick={() => onChange(undefined)}>Reset</button>
      : <span className="text-[12.5px] text-ink-400">Inherited</span>)
    : <Source isSet={isSet} parentWord={sourceWord} parentShown={shown} onReset={() => onChange(undefined)} />;

  if (vm) {
    const inheritLabel = parent === undefined ? "Inherit" : `${level === "global" ? "Default" : "Inherit"} (${vmWord(parent)})`;
    return (
      <SettingRow label={g.label} help={g.help}
        note={level === "narrower" && own === true && parent === false && parentWord === "all clients"
          ? <RowNote>Allowing it here works only if all clients do not refuse it.</RowNote> : undefined}>
        <ChoiceControl value={isSet ? (own ? "allow" : "refuse") : ""} onChange={(v) => onChange(v === "" ? undefined : v === "allow")}
          options={[{ value: "", label: inheritLabel }, { value: "allow", label: "Allow" }, { value: "refuse", label: "Refuse" }]} />
        {isSet && source(vmWord(parent))}
      </SettingRow>
    );
  }

  const strictNote = g.key === "require_strict_descendants" ? <RowNote tone="warn">{STRICT_NOTE}</RowNote> : undefined;
  if (level === "global") {
    const shown = isSet ? !!own : !!parent;
    return (
      <SettingRow label={g.label} help={g.help} note={strictNote}>
        <SwitchControl label={g.label} checked={shown} onChange={(v) => onChange(v)} />
        {source(onOff(parent))}
      </SettingRow>
    );
  }
  // Below all clients: on adds the restriction, off removes this level's value. An "off" saved here earlier changes nothing.
  const lockedOn = parent === true;
  const shown = lockedOn || own === true;
  return (
    <SettingRow label={g.label} help={g.help} note={<>{strictNote}{own === false && <RowNote>Saved as off here, which changes nothing: a client, folder, or device can only add restrictions.</RowNote>}</>}>
      <SwitchControl label={g.label} checked={shown} disabled={lockedOn} onChange={(v) => onChange(v ? true : undefined)} />
      {lockedOn
        ? <span className="text-[12.5px] text-ink-400">{parentWord === "all clients" ? "On for all clients" : "On at a broader level"}</span>
        : isSet ? source(onOff(parent))
        : <span className="text-[12.5px] text-ink-400">{parentWord === "inherited" ? "Not added here" : "Not added for this client"}</span>}
    </SettingRow>
  );
}

function scopeLabel(r: Pick<GuardrailRow, "scope_type" | "scope_id" | "scope_name">): string {
  const what = r.scope_type === "folder" ? "Folder" : "Device";
  return `${what}: ${r.scope_name ?? `#${r.scope_id}`}`;
}

/**
 * What a device inherits, per guardrail, from the server's effective values for it (all clients, client, folder chain,
 * device). Exact only where the device sets nothing itself; where it does, the inherited value is not known (undefined).
 * Folders have no such answer, so their dialog says plain "Inherited".
 */
function useDeviceInherited(target: { scope_type: string; scope_id: number; client_id: number } | null) {
  const deviceId = target?.scope_type === "device" ? target.scope_id : null;
  const q = useQuery({
    queryKey: jitKey("guardrails", "device", deviceId),
    queryFn: () => jitApi.guardrails({ device_id: deviceId!, client_id: target!.client_id, limit: 500 }),
    enabled: !!deviceId,
  });
  const eff = q.data?.effective;
  if (!deviceId || !eff) return null;
  const own = q.data?.items.find((x) => x.scope_type === "device" && x.scope_id === deviceId)?.guardrails ?? {};
  const out: Partial<Record<keyof Guardrails, boolean | undefined>> = {};
  for (const g of GUARDRAILS) out[g.key] = has(own[g.key]) ? undefined : eff[g.key];
  return out;
}

type Target = { scope_type: "folder" | "device"; scope_id: number; client_id: number; name: string };

/** Edit the guardrails of one folder or device. With no target, the dialog first asks which one. */
export function GuardrailOverrideDialog({ target: fixed, doc, onClose }: { target?: Target; doc: GuardrailsDoc; onClose: () => void }) {
  const scope = useScope();
  const { single, companyId } = useMode();
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [target, setTarget] = useState<Target | null>(fixed ?? null);
  const [kind, setKind] = useState<"folder" | "device">(fixed?.scope_type ?? "folder");
  const [clientId, setClientId] = useState<number | null>(fixed?.client_id ?? scope.clientId ?? (single ? companyId ?? null : null));
  const [picking, setPicking] = useState(false);
  const folders = useFolders(clientId, !fixed && kind === "folder" && !!clientId);
  const index = useMemo(() => new FolderIndex(folders.data?.items ?? []), [folders.data]);
  const existing = target ? doc.items.find((x) => x.scope_type === target.scope_type && x.scope_id === target.scope_id) : undefined;
  const [values, setValues] = useState<Partial5>(existing?.guardrails ?? {});
  const [loadedFor, setLoadedFor] = useState<string>(target ? `${target.scope_type}:${target.scope_id}` : "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  // Choosing another folder or device shows what it already has.
  const key = target ? `${target.scope_type}:${target.scope_id}` : "";
  if (key !== loadedFor) {
    setLoadedFor(key);
    setValues(existing?.guardrails ?? {});
  }
  const inherited = useDeviceInherited(target);

  const save = async (body: Partial5) => {
    if (!target) return;
    setBusy(true);
    setError(null);
    try {
      await jitApi.saveGuardrails({ scope_type: target.scope_type, scope_id: target.scope_id, guardrails: body });
      toast("Saved. Devices get the change with their next policy.");
      invalidate("jit");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
      setBusy(false);
    }
  };

  return (
    <Modal open onClose={onClose} title={fixed ? `Safety limits for ${fixed.name}` : existing ? `Safety limits for ${scopeLabel(existing)}` : "Add safety limits for a folder or device"} size="lg"
      footer={
        <>
          {existing && Object.keys(existing.guardrails ?? {}).length > 0 && (
            <Button className="mr-auto" variant="ghost" disabled={busy} onClick={() => save({})}>Remove all overrides</Button>
          )}
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={!target} onClick={() => save(values)}>Save</Button>
        </>
      }>
      <div className="space-y-4">
        {!fixed && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Applies to">
              <Select value={kind} onChange={(e) => { setKind(e.target.value as "folder" | "device"); setTarget(null); }}>
                <option value="folder">A device folder (site)</option>
                <option value="device">One device</option>
              </Select>
            </Field>
            {!scope.clientId && !single && (
              <Field label="Client" required>
                <LookupSelect lookup={{ path: "/clients" }} value={clientId} placeholder="Choose a client" onChange={(v) => { setClientId(v); setTarget(null); }} />
              </Field>
            )}
            {kind === "folder" && clientId && (
              <Field label="Folder" required>
                <FolderSelect folders={index} clientId={clientId} value={target ? String(target.scope_id) : ""} allowEmpty emptyLabel="Choose a folder"
                  onChange={(v) => setTarget(v ? { scope_type: "folder", scope_id: Number(v), client_id: clientId, name: index.byId.get(Number(v))?.name ?? `Folder ${v}` } : null)} />
              </Field>
            )}
            {kind === "device" && (
              <Field label="Device" required>
                <div className="flex items-center gap-2">
                  <span className="min-w-0 truncate text-[13px] text-ink-800">{target ? target.name : <span className="text-ink-500">None chosen</span>}</span>
                  <Button size="sm" icon={Monitor} onClick={() => setPicking(true)}>{target ? "Change" : "Choose"}</Button>
                </div>
              </Field>
            )}
          </div>
        )}
        {target && (
          <div>
            <p className="mb-3 text-[12.5px] text-ink-500">A folder or device can only add restrictions to what it inherits.</p>
            {GUARDRAILS.map((g) => (
              <GuardrailSetting key={g.key} g={g} level="narrower" parentWord="inherited" own={values[g.key]} parent={inherited?.[g.key]}
                onChange={(v) => setValues((x) => {
                  const next = { ...x, [g.key]: v };
                  if (v === undefined) delete next[g.key];
                  return next;
                })} />
            ))}
          </div>
        )}
        <ErrorNote error={error} />
      </div>
      <DevicePickerDialog open={picking} onClose={() => setPicking(false)} title="Choose the device" clientId={clientId ?? undefined}
        onPick={([d]) => {
          setPicking(false);
          if (d) {
            setClientId(d.client_id);
            setTarget({ scope_type: "device", scope_id: d.id, client_id: d.client_id, name: deviceLabel(d) });
          }
        }} />
    </Modal>
  );
}

/** What a folder or device row adds, in words: one badge per guardrail it sets. */
function RowValues({ g }: { g: Partial5 }) {
  const set = GUARDRAILS.filter((x) => has(g[x.key]));
  if (!set.length) return <span className="text-ink-500">Nothing: inherits everything</span>;
  return (
    <span className="flex flex-wrap gap-1">
      {set.map((x) => x.key === "offline_allow_vm"
        ? <Badge key={x.key} tone={g[x.key] ? "yellow" : "blue"}>{x.short}: {g[x.key] ? "allowed" : "refused"}</Badge>
        : g[x.key]
          ? <Badge key={x.key} tone="blue">{x.short}</Badge>
          : <Badge key={x.key} tone="gray">{x.short}: off (no effect)</Badge>)}
    </span>
  );
}

/** The folder and device overrides in the page's scope (Settings > Safety limits). */
export function GuardrailOverridesCard({ doc, clientId }: { doc: GuardrailsDoc; clientId: number | null }) {
  const scope = useScope();
  const canEdit = useCanEdit(PERM.security);
  const [editing, setEditing] = useState<GuardrailRow | null | undefined>(undefined);
  const rows = doc.items.filter((x) => (x.scope_type === "folder" || x.scope_type === "device") && (!clientId || x.client_id === clientId));
  return (
    <Card title="Stricter for a folder or device" pad={false} className="mt-4"
      help="A device folder (site) or one device can add restrictions to the safety limits above; it never loosens them."
      actions={canEdit && <Button size="sm" icon={Plus} onClick={() => setEditing(null)}>Add</Button>}>
      {rows.length === 0 ? (
        <p className="px-4 py-3 text-[13px] text-ink-500">None.</p>
      ) : (
        <ul className="divide-y divide-ink-100">
          {rows.map((r) => (
            <li key={r.id} className="grid gap-x-6 gap-y-1.5 px-4 py-2.5 text-[13px] md:grid-cols-[18rem_minmax(0,1fr)_auto] md:items-center">
              <span className="min-w-0 font-medium text-ink-900">
                {r.scope_type === "device" && r.scope_id
                  ? <>Device: <DeviceLink id={r.scope_id} clientId={r.client_id} name={r.scope_name ?? `Device ${r.scope_id}`} tab="admin-access" /></>
                  : scopeLabel(r)}
                {!scope.clientId && r.client_name && <span className="ml-1 font-normal text-ink-500">({r.client_name})</span>}
              </span>
              <span className="min-w-0"><RowValues g={r.guardrails ?? {}} /></span>
              {canEdit && <Button size="sm" variant="ghost" icon={Pencil} onClick={() => setEditing(r)}>Edit<span className="sr-only"> {scopeLabel(r)}</span></Button>}
            </li>
          ))}
        </ul>
      )}
      {editing !== undefined && (
        <GuardrailOverrideDialog doc={doc} onClose={() => setEditing(undefined)}
          target={editing && editing.scope_id && editing.client_id ? { scope_type: editing.scope_type as "folder" | "device", scope_id: editing.scope_id, client_id: editing.client_id, name: scopeLabel(editing) } : undefined} />
      )}
    </Card>
  );
}

/** The device's Admin access tab: the guardrails in effect for it, and its own override. */
export function DeviceGuardrailsCard({ deviceId, clientId, name }: { deviceId: number; clientId: number; name: string }) {
  const canEdit = useCanEdit(PERM.security);
  const [open, setOpen] = useState(false);
  const q = useQuery({ queryKey: jitKey("guardrails", "device", deviceId), queryFn: () => jitApi.guardrails({ device_id: deviceId, client_id: clientId, limit: 500 }) });
  const doc = q.data;
  const own = doc?.items.find((x) => x.scope_type === "device" && x.scope_id === deviceId)?.guardrails ?? {};
  const effective = doc?.effective ?? (doc ? combineGuardrails(doc.defaults, doc.items.find((x) => x.scope_type === "global")?.guardrails, []) : null);
  return (
    <Card title="Safety limits" help="Restrictions checked before any rule, from all clients, the client, the device's folder, and this device. The strictest value applies."
      actions={canEdit && doc && <Button size="sm" variant="ghost" icon={Pencil} onClick={() => setOpen(true)}>Override for this device</Button>}>
      {q.isLoading ? <Loading /> : q.error ? <ErrorNote error={q.error} /> : effective && (
        <dl>
          {GUARDRAILS.map((g) => (
            <div key={g.key} className="grid gap-0.5 py-1.5 text-[13px] sm:grid-cols-[18rem_1fr] sm:gap-3">
              <dt className="flex items-center gap-1.5 text-ink-500">{g.label}<HelpTip>{g.help}</HelpTip></dt>
              <dd className="min-w-0 flex-1 text-ink-900">
                {g.key === "offline_allow_vm" ? (effective[g.key] ? "Allowed" : "Not allowed") : effective[g.key] ? "On" : "Off"}
                {has(own[g.key]) && <span className="ml-2 text-[12px] text-ink-500">(set on this device)</span>}
                {g.key === "require_strict_descendants" && effective[g.key] && <span className="mt-0.5 block text-[12.5px] font-medium text-amber-900">Not available in this build, so every request to run a program as administrator is denied.</span>}
              </dd>
            </div>
          ))}
        </dl>
      )}
      {open && doc && <GuardrailOverrideDialog doc={doc} target={{ scope_type: "device", scope_id: deviceId, client_id: clientId, name }} onClose={() => setOpen(false)} />}
    </Card>
  );
}
