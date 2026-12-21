// The configuration form: name, scope, and the settings of each type, as drafts the form edits and the payload the
// API takes (docs/api/rmm.md "Configurations"; settings shapes in agent protocol 16.2 to 16.4).
import { Plus, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Badge, Button, Checkbox, cx, Field, HelpTip, IconButton, Input, Select, Switch, Textarea } from "@/components/ui";
import {
  BROWSERS, CURATED, DEVICE_CLASS_LABEL, entryBrowsers, POLICY_NAME_RE, policyValueProblem, ssidProblem, TASKBAR, WIFI_SECURITY, wifiPasswordProblem,
  type BrowserName, type BrowserPolicy, type ConfigDeviceClass, type Configuration, type ConfigType, type PolicyValue, type TaskbarKey, type TaskbarMode,
  type WifiSecurity,
} from "@/lib/configurations";
import { randomId, Segmented, StringList } from "../shared";
import { RadioCards, useClientList } from "../library/parts";
import { ClientChecklist } from "../admin/Users";
import { useMode } from "@/lib/scope";

// ---------------------------------------------------------------- drafts

type CuratedDraft = { value: any; recommended: boolean };
type AdvancedType = "text" | "number" | "bool" | "list";
type OnlyFor = "both" | BrowserName;
type AdvancedDraft = { uid: string; name: string; type: AdvancedType; text: string; list: string[]; bool: boolean; recommended: boolean; only: OnlyFor };

export type WifiDraft = { ssid: string; security: WifiSecurity; auto_connect: boolean; hidden: boolean };
export type BrowserDraft = { browsers: BrowserName[]; curated: Record<string, CuratedDraft | undefined>; advanced: AdvancedDraft[] };
export type TaskbarDraft = { skip_admins: boolean; values: Partial<Record<TaskbarKey, { value: string; mode: TaskbarMode }>> };

export type ConfigForm = {
  type: ConfigType;
  name: string; description: string; all_clients: boolean; client_ids: number[]; device_class: ConfigDeviceClass;
  wifi: WifiDraft; browser: BrowserDraft; taskbar: TaskbarDraft;
  /** A new password; empty keeps the stored one. */
  password: string;
  /** The revision note (edits only). */
  note: string;
};

const blankWifi = (): WifiDraft => ({ ssid: "", security: "wpa2_personal", auto_connect: true, hidden: false });
const blankBrowser = (): BrowserDraft => ({ browsers: ["chrome", "edge"], curated: {}, advanced: [] });
const blankTaskbar = (): TaskbarDraft => ({ skip_admins: false, values: { start_alignment: { value: "left", mode: "once" } } });

export function blankForm(type: ConfigType, clientId?: number): ConfigForm {
  return {
    type, name: "", description: "", all_clients: !clientId, client_ids: clientId ? [clientId] : [], device_class: "workstation",
    wifi: blankWifi(), browser: blankBrowser(), taskbar: blankTaskbar(), password: "", note: "",
  };
}

function advancedOf(p: BrowserPolicy, all: BrowserName[]): AdvancedDraft {
  const v = p.value;
  const mine = entryBrowsers(p, all);
  const type: AdvancedType = typeof v === "boolean" ? "bool" : typeof v === "number" ? "number" : Array.isArray(v) ? "list" : "text";
  return {
    uid: randomId("adv-"), name: p.name, type, text: type === "number" || type === "text" ? String(v) : "", list: Array.isArray(v) ? v : [],
    bool: typeof v === "boolean" ? v : true, recommended: p.level === "recommended",
    only: mine.length === 1 && all.length > 1 ? mine[0]! : "both",
  };
}

/** Reads stored browser settings back into the curated fields; what they do not cover goes into the advanced list. */
export function browserDraftOf(s: Record<string, any>): BrowserDraft {
  const chosen = ((s.browsers ?? []) as BrowserName[]).filter((b) => b === "chrome" || b === "edge");
  const all: BrowserName[] = chosen.length ? chosen : ["chrome", "edge"];
  const policies = (s.policies ?? []) as BrowserPolicy[];
  // Per browser, the entries meant for it by name (an entry without `browsers` is meant for every chosen browser).
  const index = (b: BrowserName) => {
    const m = new Map<string, number>();
    policies.forEach((p, i) => { if (entryBrowsers(p, all).includes(b)) m.set(p.name.toLowerCase(), i); });
    return m;
  };
  const byBrowser: Record<BrowserName, Map<string, number>> = { chrome: index("chrome"), edge: index("edge") };
  const lookup = (b: BrowserName, n: string) => { const i = byBrowser[b].get(n.toLowerCase()); return i === undefined ? undefined : policies[i]; };
  const lead = all[0]!;
  const curated: BrowserDraft["curated"] = {};
  const used = new Set<number>();
  for (const c of CURATED) {
    const v = c.fromPolicies((n) => lookup(lead, n)?.value, lead);
    if (v === undefined) continue;
    const first = lookup(lead, c.names[lead][0]!);
    curated[c.key] = { value: c.kind === "choice" ? String(v) : v, recommended: first?.level === "recommended" };
    // Every entry this setting writes, for every chosen browser, is accounted for.
    for (const b of all) for (const n of c.names[b]) { const i = byBrowser[b].get(n.toLowerCase()); if (i !== undefined) used.add(i); }
  }
  const advanced = policies.filter((_, i) => !used.has(i)).map((p) => advancedOf(p, all));
  return { browsers: all, curated, advanced };
}

export function formOf(c: Configuration): ConfigForm {
  const f = blankForm(c.type);
  const s = c.settings ?? {};
  f.name = c.name;
  f.description = c.description ?? "";
  f.all_clients = c.all_clients;
  f.client_ids = c.clients.map((x) => x.id);
  f.device_class = c.device_class;
  if (c.type === "wifi") f.wifi = { ssid: s.ssid ?? "", security: s.security ?? "wpa2_personal", auto_connect: s.auto_connect !== false, hidden: !!s.hidden };
  if (c.type === "browser") f.browser = browserDraftOf(s);
  if (c.type === "taskbar") {
    const values: TaskbarDraft["values"] = {};
    for (const [k, v] of Object.entries(s.values ?? {}) as [TaskbarKey, { value: string | boolean; mode: TaskbarMode }][]) {
      values[k] = { value: String(v.value), mode: v.mode === "enforce" ? "enforce" : "once" };
    }
    f.taskbar = { skip_admins: !!s.skip_admins, values };
  }
  return f;
}

// ---------------------------------------------------------------- settings from drafts

function advancedValue(a: AdvancedDraft): PolicyValue {
  if (a.type === "bool") return a.bool;
  if (a.type === "number") return Number(a.text.trim());
  if (a.type === "list") return a.list;
  return a.text;
}

/** The browsers an advanced entry is for, among the chosen ones (empty when its browser is not chosen). */
const advancedBrowsers = (a: AdvancedDraft, all: BrowserName[]): BrowserName[] => (a.only === "both" ? all : all.includes(a.only) ? [a.only] : []);

/**
 * The policies list the browser settings send. A curated setting gives one entry per name and value: shared when both
 * browsers use the same name, one per browser (with its `browsers`) when the names differ. Then the advanced entries.
 * `browsers` is left out when an entry is for every chosen browser.
 */
export function browserPolicies(d: BrowserDraft, opts: { advanced?: boolean } = {}): BrowserPolicy[] {
  const all = d.browsers;
  const out: BrowserPolicy[] = [];
  const entry = (name: string, value: PolicyValue, recommended: boolean, browsers: BrowserName[]): BrowserPolicy => ({
    name, value, level: recommended ? "recommended" : "mandatory", ...(browsers.length < all.length ? { browsers } : {}),
  });
  for (const c of CURATED) {
    const v = d.curated[c.key];
    if (!v || v.value === undefined || v.value === "" || (Array.isArray(v.value) && v.value.length === 0)) continue;
    const groups = new Map<string, { name: string; value: PolicyValue; browsers: BrowserName[] }>();
    for (const b of all) {
      for (const p of c.toPolicies(v.value, b)) {
        const key = `${p.name.toLowerCase()}\u0000${JSON.stringify(p.value)}`;
        const g = groups.get(key) ?? { ...p, browsers: [] };
        g.browsers.push(b);
        groups.set(key, g);
      }
    }
    for (const g of groups.values()) out.push(entry(g.name, g.value, !!c.recommendable && v.recommended, g.browsers));
  }
  if (opts.advanced !== false) {
    for (const a of d.advanced) {
      const browsers = advancedBrowsers(a, all);
      if (a.name.trim() && browsers.length) out.push(entry(a.name.trim(), advancedValue(a), a.recommended, browsers));
    }
  }
  return out;
}

export function settingsOf(f: ConfigForm): Record<string, unknown> {
  if (f.type === "wifi") return { ssid: f.wifi.ssid, security: f.wifi.security, auto_connect: f.wifi.auto_connect, hidden: f.wifi.hidden };
  if (f.type === "browser") return { browsers: f.browser.browsers, policies: browserPolicies(f.browser) };
  const values: Record<string, { value: string | boolean; mode: TaskbarMode }> = {};
  for (const [k, v] of Object.entries(f.taskbar.values) as [TaskbarKey, { value: string; mode: TaskbarMode }][]) {
    if (!v) continue;
    values[k] = { value: v.value === "true" ? true : v.value === "false" ? false : v.value, mode: v.mode };
  }
  return { skip_admins: f.taskbar.skip_admins, values };
}

export type Problems = Record<string, string>;

/** Client-side checks that mirror the server's, so a field can be highlighted. The server remains the authority. */
export function problemsOf(f: ConfigForm, opts: { single: boolean; hasPassword: boolean }): Problems {
  const out: Problems = {};
  if (!f.name.trim()) out.name = "Give the configuration a name.";
  if (!opts.single && !f.all_clients && f.client_ids.length === 0) out.clients = "Choose at least one client, or make it available to all clients.";
  if (f.type === "wifi") {
    const s = ssidProblem(f.wifi.ssid);
    if (s) out.ssid = s;
    if (f.wifi.security !== "open") {
      if (f.password) {
        const p = wifiPasswordProblem(f.password);
        if (p) out.password = p;
      } else if (!opts.hasPassword) out.password = "Enter the network's password.";
    }
  }
  if (f.type === "browser") {
    if (f.browser.browsers.length === 0) out.browsers = "Choose at least one browser.";
    const all = f.browser.browsers;
    // Names are unique per browser: what the settings above write, then each advanced entry in turn.
    const curatedSet = new Set(browserPolicies(f.browser, { advanced: false }).flatMap((p) => entryBrowsers(p, all).map((b) => `${b}:${p.name.toLowerCase()}`)));
    const seen = new Set<string>();
    const label = (b: BrowserName) => BROWSERS.find((x) => x.value === b)?.label ?? b;
    for (const a of f.browser.advanced) {
      const n = a.name.trim();
      if (!POLICY_NAME_RE.test(n)) { out[`adv-${a.uid}`] = "A policy name is letters and digits, starting with a letter."; continue; }
      const mine = advancedBrowsers(a, all);
      if (!mine.length) { out[`adv-${a.uid}`] = `${label(a.only as BrowserName)} is not chosen above. Choose Both, or the other browser.`; continue; }
      const clash = mine.find((b) => curatedSet.has(`${b}:${n.toLowerCase()}`));
      if (clash) { out[`adv-${a.uid}`] = `A setting above already sets this policy for ${label(clash)}.`; continue; }
      const twice = mine.find((b) => seen.has(`${b}:${n.toLowerCase()}`));
      if (twice) { out[`adv-${a.uid}`] = `This policy is in the list twice for ${label(twice)}.`; continue; }
      for (const b of mine) seen.add(`${b}:${n.toLowerCase()}`);
      if (a.type === "number" && !/^\d+$/.test(a.text.trim())) { out[`adv-${a.uid}`] = "Enter a whole number."; continue; }
      const p = policyValueProblem(advancedValue(a));
      if (p) out[`adv-${a.uid}`] = p;
    }
    for (const c of CURATED) {
      const v = f.browser.curated[c.key];
      if (!v) continue;
      if (c.kind === "text" && typeof v.value === "string" && !v.value.trim()) out[`cur-${c.key}`] = "Enter a value, or switch the setting off.";
      if (c.kind === "list" && Array.isArray(v.value) && v.value.length === 0) out[`cur-${c.key}`] = "Add at least one entry, or switch the setting off.";
    }
    const n = browserPolicies(f.browser).length;
    if (n === 0 && !Object.keys(out).some((k) => k.startsWith("adv-"))) out.policies = "Set at least one setting.";
    if (n > 200) out.policies = "A configuration sets at most 200 policies.";
  }
  if (f.type === "taskbar" && Object.values(f.taskbar.values).filter(Boolean).length === 0) out.values = "Set at least one value.";
  return out;
}

/** The body of `POST /rmm/configurations` (with `type`) or `PATCH /rmm/configurations/{id}`. */
export function payloadOf(f: ConfigForm, opts: { single: boolean; create: boolean }) {
  const all = opts.single || f.all_clients;
  const body: Record<string, unknown> = {
    name: f.name.trim(), description: f.description.trim(), all_clients: all, client_ids: all ? [] : f.client_ids, device_class: f.device_class,
    settings: settingsOf(f),
  };
  if (opts.create) body.type = f.type;
  if (f.type === "wifi" && f.wifi.security !== "open" && f.password) body.secrets = { password: f.password };
  if (!opts.create && f.note.trim()) body.note = f.note.trim();
  return body;
}

// ---------------------------------------------------------------- fields

export type SetForm = (fn: (f: ConfigForm) => ConfigForm) => void;

/** Name, description, which clients, and which devices. */
export function CommonFields({ form, set, problems, editing, autoFocus }: {
  form: ConfigForm; set: SetForm; problems: Problems; editing?: Configuration; autoFocus?: boolean;
}) {
  const { single } = useMode();
  const clients = useClientList(!single);
  const narrowing = !!editing && !form.all_clients && (editing.all_clients || editing.clients.some((c) => !form.client_ids.includes(c.id)));
  return (
    <div className="space-y-4">
      <Field label="Name" required error={problems.name}>
        <Input value={form.name} maxLength={200} autoFocus={autoFocus} placeholder={form.type === "wifi" ? "Office Wi-Fi" : form.type === "browser" ? "Browsers for Acme" : "Taskbar"}
          onChange={(e) => { const name = e.target.value; set((f) => ({ ...f, name })); }} />
      </Field>
      <Field label="Description">
        <Textarea rows={2} value={form.description} placeholder="What it is for." onChange={(e) => { const description = e.target.value; set((f) => ({ ...f, description })); }} />
      </Field>
      {!single && (
        <Field label="Available to" error={problems.clients}
          hint={narrowing ? "Devices of clients you take out undo it at their next policy refresh." : form.all_clients ? "Policies can apply it to devices of every client." : "Devices of other clients never get it, even when their policy lists it."}>
          <div className="space-y-2">
            <Segmented<"all" | "chosen">
              label="Available to"
              value={form.all_clients ? "all" : "chosen"}
              onChange={(v) => set((f) => ({ ...f, all_clients: v === "all" }))}
              options={[{ value: "all", label: "All clients" }, { value: "chosen", label: "Chosen clients" }]}
            />
            {!form.all_clients && (clients.isLoading
              ? <p className="text-[13px] text-ink-500">Loading clients…</p>
              : <ClientChecklist clients={clients.data?.items ?? []} value={form.client_ids} onChange={(client_ids) => set((f) => ({ ...f, client_ids }))} />)}
          </div>
        </Field>
      )}
      <Field label="Devices" help="Of the devices whose policy lists it, which ones get it.">
        <Segmented<ConfigDeviceClass>
          label="Devices"
          value={form.device_class}
          onChange={(device_class) => set((f) => ({ ...f, device_class }))}
          options={(["workstation", "server", "all"] as ConfigDeviceClass[]).map((v) => ({ value: v, label: DEVICE_CLASS_LABEL[v] }))}
        />
      </Field>
    </div>
  );
}

/** A write-only password: blank keeps what is stored. The stored one can be replaced, never shown. */
function PasswordField({ value, onChange, stored, error }: { value: string; onChange: (v: string) => void; stored: boolean; error?: string }) {
  const [show, setShow] = useState(false);
  return (
    <Field label="Password" required={!stored} error={error}
      hint="Administrators of a device can read a Wi-Fi password stored on it; standard users cannot. IT-Kajigger never shows it again after you save.">
      <div className="flex gap-1.5">
        <Input
          type={show ? "text" : "password"}
          autoComplete="new-password"
          className="font-mono"
          value={value}
          placeholder={stored ? "Stored. Leave blank to keep it" : "8 to 63 characters"}
          onChange={(e) => onChange(e.target.value)}
        />
        <Button onClick={() => setShow((s) => !s)}>{show ? "Hide" : "Show"}</Button>
      </div>
    </Field>
  );
}

export function WifiFields({ form, set, problems, storedPassword }: { form: ConfigForm; set: SetForm; problems: Problems; storedPassword: boolean }) {
  const w = form.wifi;
  const setW = (patch: Partial<WifiDraft>) => set((f) => ({ ...f, wifi: { ...f.wifi, ...patch } }));
  return (
    <div className="space-y-4">
      <Field label="Network name (SSID)" required error={problems.ssid} hint="Exactly as the network broadcasts it; upper and lower case count.">
        <Input value={w.ssid} placeholder="Acme" onChange={(e) => setW({ ssid: e.target.value })} />
      </Field>
      <div>
        <div className="mb-1 text-[13px] font-medium text-ink-700">Security</div>
        <RadioCards<WifiSecurity> label="Security" value={w.security} onChange={(security) => setW({ security })}
          options={WIFI_SECURITY.map((s) => ({ value: s.value, label: s.label, help: s.help }))} />
      </div>
      {w.security !== "open" && (
        <PasswordField value={form.password} onChange={(password) => set((f) => ({ ...f, password }))} stored={storedPassword} error={problems.password} />
      )}
      <div className="space-y-2">
        <Switch checked={w.auto_connect} onChange={(auto_connect) => setW({ auto_connect })} label="Connect automatically" help="Devices join it whenever it is in range." />
        <Switch checked={w.hidden} onChange={(hidden) => setW({ hidden })} label="Hidden network" help="The network does not broadcast its name." />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- browsers

function CuratedRow({ def, value, onChange, error }: {
  def: (typeof CURATED)[number]; value: CuratedDraft | undefined; onChange: (v: CuratedDraft | undefined) => void; error?: string;
}) {
  const on = !!value;
  const initial = (): CuratedDraft => ({
    value: def.kind === "bool" ? false : def.kind === "list" ? [] : def.kind === "choice" ? def.choices![0]!.value : "",
    recommended: false,
  });
  let control: ReactNode = null;
  if (on) {
    if (def.kind === "text") {
      control = <Input value={value.value} placeholder={def.placeholder} className="font-mono text-[13px]" onChange={(e) => onChange({ ...value, value: e.target.value })} />;
    } else if (def.kind === "list") {
      control = <StringList value={value.value} onChange={(v) => onChange({ ...value, value: v })} placeholder={def.placeholder} emptyText="No entries yet." />;
    } else if (def.kind === "bool") {
      control = <Segmented<"true" | "false"> value={value.value ? "true" : "false"} onChange={(v) => onChange({ ...value, value: v === "true" })}
        options={[{ value: "true", label: "On" }, { value: "false", label: "Off" }]} />;
    } else {
      control = (
        <Select value={value.value} onChange={(e) => onChange({ ...value, value: e.target.value })} className="max-w-xs">
          {def.choices!.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
        </Select>
      );
    }
  }
  return (
    <li className="px-4 py-3">
      <div className="flex flex-wrap items-start gap-3">
        <Switch checked={on} onChange={(v) => onChange(v ? initial() : undefined)} ariaLabel={`Set ${def.label}`} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="text-sm font-medium text-ink-900">{def.label}</span>
            <HelpTip>{def.help}</HelpTip>
            {def.workgroup && <Badge tone="yellow">Needs a domain-joined or managed device</Badge>}
            {def.names.chrome[0] !== def.names.edge[0] && <Badge>Chrome {def.names.chrome[0]}, Edge {def.names.edge[0]}</Badge>}
          </div>
          {!on && <p className="text-[12.5px] text-ink-500">Not set: the browser's own default, or what the user chose.</p>}
          {on && <div className="mt-2 space-y-2">{control}</div>}
          {on && def.recommendable && (
            <div className="mt-2">
              <Checkbox checked={value.recommended} onChange={(recommended) => onChange({ ...value, recommended })} label="Users may change it" />
            </div>
          )}
          {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
        </div>
      </div>
    </li>
  );
}

function AdvancedRow({ a, browsers, onChange, onRemove, error }: {
  a: AdvancedDraft; browsers: BrowserName[]; onChange: (a: AdvancedDraft) => void; onRemove: () => void; error?: string;
}) {
  return (
    <li className="space-y-2 px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input value={a.name} placeholder="PolicyName" className="max-w-64 font-mono text-[13px]" aria-label="Policy name" onChange={(e) => onChange({ ...a, name: e.target.value })} />
        <Select value={a.type} aria-label="Value type" className="w-36" onChange={(e) => onChange({ ...a, type: e.target.value as AdvancedType })}>
          <option value="text">Text</option>
          <option value="number">Number</option>
          <option value="bool">True or false</option>
          <option value="list">List</option>
        </Select>
        {(browsers.length > 1 || a.only !== "both") && (
          <Select value={a.only} aria-label="Only for" className="w-36" onChange={(e) => onChange({ ...a, only: e.target.value as OnlyFor })}>
            <option value="both">Both browsers</option>
            <option value="chrome">Only Chrome</option>
            <option value="edge">Only Edge</option>
          </Select>
        )}
        <Checkbox checked={a.recommended} onChange={(recommended) => onChange({ ...a, recommended })} label="Users may change it" />
        <IconButton size="sm" icon={Trash2} label="Remove this policy" onClick={onRemove} className="ml-auto" />
      </div>
      {a.type === "text" && <Input value={a.text} placeholder="Value (JSON text for a dictionary policy)" className="font-mono text-[13px]" onChange={(e) => onChange({ ...a, text: e.target.value })} />}
      {a.type === "number" && <Input value={a.text} inputMode="numeric" placeholder="0" className="max-w-40 font-mono text-[13px]" onChange={(e) => onChange({ ...a, text: e.target.value })} />}
      {a.type === "bool" && <Segmented<"true" | "false"> value={a.bool ? "true" : "false"} onChange={(v) => onChange({ ...a, bool: v === "true" })} options={[{ value: "true", label: "True" }, { value: "false", label: "False" }]} />}
      {a.type === "list" && <StringList value={a.list} onChange={(list) => onChange({ ...a, list })} placeholder="Entry" emptyText="No entries yet." />}
      {error && <p className="text-xs text-red-600">{error}</p>}
    </li>
  );
}

export function BrowserFields({ form, set, problems }: { form: ConfigForm; set: SetForm; problems: Problems }) {
  const b = form.browser;
  const setB = (fn: (b: BrowserDraft) => BrowserDraft) => set((f) => ({ ...f, browser: fn(f.browser) }));
  const groups = [...new Set(CURATED.map((c) => c.group))];
  return (
    <div className="space-y-4">
      <div role="group" aria-label="Browsers">
        <div className="mb-1 text-[13px] font-medium text-ink-700">Browsers<span className="ml-0.5 text-brand-600">*</span></div>
        <div className="flex flex-wrap gap-4">
          {BROWSERS.map((x) => (
            <Checkbox key={x.value} label={x.label} checked={b.browsers.includes(x.value)}
              onChange={(on) => setB((d) => ({ ...d, browsers: on ? [...new Set([...d.browsers, x.value])] : d.browsers.filter((y) => y !== x.value) }))} />
          ))}
        </div>
        {problems.browsers
          ? <span className="mt-1 block text-xs text-red-600">{problems.browsers}</span>
          : <span className="mt-1 block text-xs text-ink-500">Each setting below is applied to every browser chosen here.</span>}
      </div>
      <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
        Chrome and Edge ignore some policies on Windows devices that are neither joined to a domain nor managed, such as the
        homepage and the pages that open at start. Those are marked below; on other devices they still apply.
      </p>
      {groups.map((g) => (
        <section key={g}>
          <h3 className="mb-1.5 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{g}</h3>
          <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
            {CURATED.filter((c) => c.group === g).map((c) => (
              <CuratedRow key={c.key} def={c} value={b.curated[c.key]} error={problems[`cur-${c.key}`]}
                onChange={(v) => setB((d) => ({ ...d, curated: { ...d.curated, [c.key]: v } }))} />
            ))}
          </ul>
        </section>
      ))}
      <section>
        <h3 className="mb-1 flex items-center gap-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
          Other policies
          <HelpTip>Any Chrome or Edge policy by its name, for what the settings above do not cover. The browser's policy list names each one and its type.</HelpTip>
        </h3>
        {b.advanced.length > 0 && (
          <ul className="mb-2 divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
            {b.advanced.map((a) => (
              <AdvancedRow key={a.uid} a={a} browsers={b.browsers} error={problems[`adv-${a.uid}`]}
                onChange={(next) => setB((d) => ({ ...d, advanced: d.advanced.map((x) => (x.uid === a.uid ? next : x)) }))}
                onRemove={() => setB((d) => ({ ...d, advanced: d.advanced.filter((x) => x.uid !== a.uid) }))} />
            ))}
          </ul>
        )}
        <Button size="sm" icon={Plus} onClick={() => setB((d) => ({
          ...d, advanced: [...d.advanced, { uid: randomId("adv-"), name: "", type: "text", text: "", list: [], bool: true, recommended: false, only: "both" }],
        }))}>Add a policy</Button>
      </section>
      {problems.policies && <p className="text-[13px] text-red-600">{problems.policies}</p>}
    </div>
  );
}

// ---------------------------------------------------------------- taskbar

export function TaskbarFields({ form, set, problems }: { form: ConfigForm; set: SetForm; problems: Problems }) {
  const t = form.taskbar;
  const setValue = (k: TaskbarKey, v: { value: string; mode: TaskbarMode } | undefined) =>
    set((f) => ({ ...f, taskbar: { ...f.taskbar, values: { ...f.taskbar.values, [k]: v } } }));
  return (
    <div className="space-y-4">
      <p className="text-[13px] text-ink-600">
        Applied for every user of the device: at once for users who are signed in, and at their next sign-in for the others.
        New users start with the values set once. Some take effect only after the user signs out and in again.
      </p>
      <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
        {TASKBAR.map((def) => {
          const v = t.values[def.key];
          return (
            <li key={def.key} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <div className="min-w-0 flex-1 basis-48">
                <span className="flex items-center gap-1 text-sm font-medium text-ink-900">{def.label}<HelpTip>{def.help}</HelpTip></span>
              </div>
              <Select
                aria-label={def.label}
                className="w-44"
                value={v?.value ?? ""}
                onChange={(e) => setValue(def.key, e.target.value === "" ? undefined : { value: e.target.value, mode: v?.mode ?? "once" })}
              >
                <option value="">Leave alone</option>
                {def.choices.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
              </Select>
              <div className={cx(!v && "invisible")}>
                <Segmented<TaskbarMode>
                  label={`${def.label}: how often`}
                  value={v?.mode ?? "once"}
                  onChange={(mode) => v && setValue(def.key, { ...v, mode })}
                  options={[{ value: "once", label: "Set once" }, { value: "enforce", label: "Enforce" }]}
                />
              </div>
            </li>
          );
        })}
      </ul>
      <p className="text-[12.5px] text-ink-500">
        Set once: written once for each user, who may change it afterward. Enforce: written again at the hourly check whenever it differs.
      </p>
      {problems.values && <p className="text-[13px] text-red-600">{problems.values}</p>}
      <Switch checked={t.skip_admins} onChange={(skip_admins) => set((f) => ({ ...f, taskbar: { ...f.taskbar, skip_admins } }))}
        label="Leave administrators alone" help="Users in the device's local Administrators group keep their own settings." />
    </div>
  );
}

/** The fields of the form's type. */
export function SettingsFields({ form, set, problems, storedPassword }: { form: ConfigForm; set: SetForm; problems: Problems; storedPassword: boolean }) {
  if (form.type === "wifi") return <WifiFields form={form} set={set} problems={problems} storedPassword={storedPassword} />;
  if (form.type === "browser") return <BrowserFields form={form} set={set} problems={problems} />;
  return <TaskbarFields form={form} set={set} problems={problems} />;
}
