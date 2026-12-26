// The configuration form: a named bundle of parts. Name, description, and where it applies are the bundle's; each part
// type has a section with its own draft, fields, and checks (PART_DEFS), so a new type joins by adding an entry there
// and in CONFIG_TYPES. Shapes: docs/api/rmm.md "Configurations"; part settings in agent protocol 16.2 to 16.31 and 16.36. The
// stage 1 types are here (Wi-Fi with its enterprise security, 16.26); the others are in forms-ux, forms-device,
// forms-security, forms-advanced, forms-join, forms-network, forms-apps, forms-certs, forms-firefox, and
// forms-grouppolicy.
import { Plus, Trash2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Badge, Button, Checkbox, cx, Field, HelpTip, IconButton, Input, Select, Switch, Textarea } from "@/components/ui";
import {
  browserNames, BROWSERS, CONFIG_TYPE_ORDER, curatedFor, DEVICE_CLASS_LABEL, entryBrowsers, isEnterprise, keyLabel, MAX_PARTS, orderedBrowsers, POLICY_NAME_RE, policyValueProblem, ssidProblem, TASKBAR,
  WIFI_SECURITY, wifiPasswordProblem,
  type BrowserName, type BrowserPolicy, type ConfigDeviceClass, type ConfigMode, type ConfigTemplate, type Configuration, type ConfigType, type CredentialsRefused, type CuratedSetting, type PolicyValue, type TaskbarKey, type TaskbarMode,
  type WifiSecurity,
} from "@/lib/configurations";
import { randomId, Segmented, StringList } from "../shared";
import { RadioCards, useClientList } from "../library/parts";
import { ClientChecklist } from "../admin/Users";
import { useMode } from "@/lib/scope";
import { registryDef, scriptDef } from "./forms-advanced";
import { accountsDef, passwordDef, powerDef, screenLockDef, timeDef } from "./forms-device";
import { backgroundDef, bitlockerDef, featuresDef, firewallProfilesDef, hardeningDef, restrictionsDef } from "./forms-security";
import { explorerDef, wallpaperDef } from "./forms-ux";
import { adminPasswordDef, deviceNameDef, domainJoinDef, localGroupsDef, remoteDesktopDef } from "./forms-join";
import { firewallDef, vpnDef } from "./forms-network";
import { drivesDef, officeDef, onedriveDef, printersDef } from "./forms-apps";
import { certificatesDef, rootsOf } from "./forms-certs";
import { firefoxDef } from "./forms-firefox";
import { groupPolicyDef } from "./forms-grouppolicy";
import { PolicyRow } from "./fields";
import { isHostName } from "@/lib/configStage3";

export type Problems = Record<string, string>;

// ---------------------------------------------------------------- the part registry

/**
 * What a part's fields may need from the rest of the bundle: which clients' devices it reaches (for pickers that must
 * match it, such as library images), and the trusted roots its certificates parts add (for enterprise Wi-Fi).
 */
export type BundleReach = { all_clients: boolean; client_ids: number[]; roots: BundleRoot[] };
export type BundleRoot = { thumbprint: string; label: string };

/** What a part's fields get: its draft, a setter, its problems, which of its secrets are stored, and the bundle's reach. */
export type PartFieldsProps<D> = { draft: D; set: (fn: (d: D) => D) => void; problems: Problems; stored: Record<string, boolean>; bundle: BundleReach };

/**
 * One part type in the editor. `draftOf` reads stored settings into the draft the fields edit; `settingsOf` and
 * `secretsOf` build what the API takes; `labelOf` names the part; `problemsOf` mirrors the server's checks so a field
 * can be highlighted (the server remains the authority); `conflictKeys` are the keys two parts of one bundle may not
 * share.
 */
export type PartDef<D> = {
  blank: () => D;
  draftOf: (settings: Record<string, any>) => D;
  settingsOf: (d: D) => Record<string, unknown>;
  secretsOf?: (d: D) => Record<string, string> | undefined;
  labelOf: (d: D) => string;
  problemsOf: (d: D, stored: Record<string, boolean>) => Problems;
  conflictKeys: (d: D) => string[];
  Fields: (p: PartFieldsProps<D>) => ReactNode;
  /** Checks that need the rest of the bundle (enterprise Wi-Fi's roots). */
  bundleProblemsOf?: (d: D, bundle: { roots: BundleRoot[] }) => Problems;
};

// ---------------------------------------------------------------- Wi-Fi

/** `password`: a new password; empty keeps the stored one. The EAP fields apply to enterprise security (16.26). */
export type WifiDraft = {
  ssid: string; security: WifiSecurity; auto_connect: boolean; hidden: boolean; password: string;
  auth: "user" | "machine" | "machine_or_user"; credentials: "windows_sign_in" | "prompt"; server_names: string[]; roots: string[];
  /** The roots are on the devices already (Group Policy, an image): not asked of this bundle's certificates. */
  roots_on_devices: boolean;
};

/** A SHA-1 thumbprint as Windows shows it, with spaces or colons, made 40 lowercase hex digits. */
export const normThumb = (t: string) => t.replace(/[\s:]/g, "").toLowerCase();
const thumbProblem = (t: string) => (/^[0-9a-f]{40}$/.test(normThumb(t)) ? null : "A thumbprint is 40 hex digits.");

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

function EnterpriseFields({ w, patch, problems, roots }: { w: WifiDraft; patch: (p: Partial<WifiDraft>) => void; problems: Problems; roots: BundleRoot[] }) {
  const unused = roots.filter((r) => !w.roots.map(normThumb).includes(r.thumbprint));
  return (
    <div className="space-y-4 rounded-xl border border-ink-200 bg-ink-50/50 p-4">
      <p className="text-[13px] text-ink-600">
        PEAP with MSCHAPv2: users sign in with their own account, which a RADIUS server checks. Users are never asked whether to trust an unknown
        server, so a fake access point cannot collect their passwords. Certificate sign-in (EAP-TLS) is not offered yet.
      </p>
      <Field label="Who signs in" hint="Device sign-in uses the computer's domain account, so it needs a domain-joined device; elsewhere Device or user works as User.">
        <Segmented<WifiDraft["auth"]> label="Who signs in" value={w.auth} onChange={(auth) => patch({ auth })}
          options={[{ value: "user", label: "User" }, { value: "machine", label: "Device" }, { value: "machine_or_user", label: "Device or user" }]} />
      </Field>
      {w.auth !== "machine" && (
        <Field label="User's sign-in">
          <Segmented<WifiDraft["credentials"]> label="User's sign-in" value={w.credentials} onChange={(credentials) => patch({ credentials })}
            options={[{ value: "windows_sign_in", label: "Their Windows sign-in" }, { value: "prompt", label: "Asked at the first connection" }]} />
        </Field>
      )}
      <Field label="RADIUS server names" required error={problems.server_names} hint="1 to 10. The server's certificate must name one of them.">
        <StringList value={w.server_names} onChange={(server_names) => patch({ server_names })} placeholder="nps01.corp.example" emptyText="No server names yet."
          validate={(v) => (isHostName(v) ? null : "Enter a host name, such as nps01.corp.example.")} />
      </Field>
      <Field label="Trusted roots" required error={problems.roots}
        hint="1 to 10 thumbprints of the root certificates the RADIUS server's certificate must chain to. Each must be on the devices: add it in the Certificates section of this configuration.">
        <div className="space-y-2">
          <StringList value={w.roots} onChange={(r) => patch({ roots: r.map(normThumb) })} placeholder="a1b2c3… (40 hex digits)" emptyText="No roots yet." validate={thumbProblem} />
          {unused.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 text-[12.5px] text-ink-600">
              Roots in this configuration:
              {unused.map((r) => (
                <Button key={r.thumbprint} size="sm" icon={Plus} onClick={() => patch({ roots: [...w.roots, r.thumbprint] })}>{r.label}</Button>
              ))}
            </div>
          )}
          <Checkbox checked={w.roots_on_devices} onChange={(roots_on_devices) => patch({ roots_on_devices })}
            label="These roots are on the devices already (from Group Policy or the device image)" />
        </div>
      </Field>
    </div>
  );
}

function WifiFields({ draft: w, set, problems, stored, bundle }: PartFieldsProps<WifiDraft>) {
  const patch = (p: Partial<WifiDraft>) => set((d) => ({ ...d, ...p }));
  return (
    <div className="space-y-4">
      <Field label="Network name (SSID)" required error={problems.ssid} hint="Exactly as the network broadcasts it; upper and lower case count.">
        <Input value={w.ssid} placeholder="Acme" onChange={(e) => patch({ ssid: e.target.value })} />
      </Field>
      <div>
        <div className="mb-1 text-[13px] font-medium text-ink-700">Security</div>
        <RadioCards<WifiSecurity> label="Security" value={w.security} onChange={(security) => patch({ security })}
          options={WIFI_SECURITY.map((s) => ({ value: s.value, label: s.label, help: s.help }))} />
      </div>
      {w.security !== "open" && !isEnterprise(w.security) && <PasswordField value={w.password} onChange={(password) => patch({ password })} stored={!!stored.password} error={problems.password} />}
      {(w.security === "open" || isEnterprise(w.security)) && stored.password && <p className="text-[12.5px] text-ink-500">Saving deletes the stored password of this network.</p>}
      {isEnterprise(w.security) && <EnterpriseFields w={w} patch={patch} problems={problems} roots={bundle.roots} />}
      <div className="space-y-2">
        <Switch checked={w.auto_connect} onChange={(auto_connect) => patch({ auto_connect })} label="Connect automatically" help="Devices join it whenever it is in range." />
        <Switch checked={w.hidden} onChange={(hidden) => patch({ hidden })} label="Hidden network" help="The network does not broadcast its name." />
      </div>
    </div>
  );
}

const wifiDef: PartDef<WifiDraft> = {
  blank: () => ({
    ssid: "", security: "wpa2_personal", auto_connect: true, hidden: false, password: "",
    auth: "user", credentials: "windows_sign_in", server_names: [], roots: [], roots_on_devices: false,
  }),
  draftOf: (s) => ({
    ssid: s.ssid ?? "", security: s.security ?? "wpa2_personal", auto_connect: s.auto_connect !== false, hidden: !!s.hidden, password: "",
    auth: s.eap?.authentication ?? "user", credentials: s.eap?.credentials ?? "windows_sign_in", server_names: s.eap?.server_names ?? [],
    roots: s.eap?.trusted_root_thumbprints ?? [], roots_on_devices: !!s.eap?.roots_on_devices,
  }),
  settingsOf: (w) => ({
    ssid: w.ssid, security: w.security, auto_connect: w.auto_connect, hidden: w.hidden,
    ...(isEnterprise(w.security) ? {
      eap: {
        method: "peap_mschapv2", authentication: w.auth, ...(w.auth !== "machine" ? { credentials: w.credentials } : {}),
        server_names: w.server_names, trusted_root_thumbprints: w.roots.map(normThumb), ...(w.roots_on_devices ? { roots_on_devices: true } : {}),
      },
    } : {}),
  }),
  secretsOf: (w) => (w.security !== "open" && !isEnterprise(w.security) && w.password ? { password: w.password } : undefined),
  labelOf: (w) => w.ssid.trim() || "New network",
  problemsOf: (w, stored) => {
    const out: Problems = {};
    const s = ssidProblem(w.ssid);
    if (s) out.ssid = s;
    if (isEnterprise(w.security)) {
      if (w.server_names.length < 1 || w.server_names.length > 10) out.server_names = "Enter 1 to 10 server names.";
      if (w.roots.length < 1 || w.roots.length > 10) out.roots = "Enter 1 to 10 trusted roots.";
      else if (w.roots.some((t) => thumbProblem(t))) out.roots = "A thumbprint is 40 hex digits.";
      else if (new Set(w.roots.map(normThumb)).size !== w.roots.length) out.roots = "Each root only once.";
    } else if (w.security !== "open") {
      if (w.password) {
        const p = wifiPasswordProblem(w.password);
        if (p) out.password = p;
      } else if (!stored.password) out.password = "Enter the network's password.";
    }
    return out;
  },
  conflictKeys: (w) => [`wifi:${w.ssid.toLowerCase()}`],
  Fields: WifiFields,
  bundleProblemsOf: (w, b): Problems => {
    if (!isEnterprise(w.security) || w.roots_on_devices) return {};
    const missing = w.roots.map(normThumb).filter((t) => !b.roots.some((r) => r.thumbprint === t));
    return missing.length
      ? { roots: `Add ${missing.length === 1 ? "this root" : "these roots"} as trusted roots in the Certificates section, or mark them as already on the devices: ${missing.map((t) => `${t.slice(0, 8)}…`).join(", ")}.` }
      : {};
  },
};

// ---------------------------------------------------------------- Chrome, Edge, and Brave

type CuratedDraft = { value: any; recommended: boolean };
type AdvancedType = "text" | "number" | "bool" | "list";
/** The browsers an entry is for: "all" the chosen ones, or some of them ("chrome,brave"). */
type OnlyFor = string;
type AdvancedDraft = { uid: string; name: string; type: AdvancedType; text: string; list: string[]; bool: boolean; recommended: boolean; only: OnlyFor };
export type BrowserDraft = { browsers: BrowserName[]; curated: Record<string, CuratedDraft | undefined>; advanced: AdvancedDraft[] };

function advancedOf(p: BrowserPolicy, all: BrowserName[]): AdvancedDraft {
  const v = p.value;
  const mine = entryBrowsers(p, all);
  const type: AdvancedType = typeof v === "boolean" ? "bool" : typeof v === "number" ? "number" : Array.isArray(v) ? "list" : "text";
  return {
    uid: randomId("adv-"), name: p.name, type, text: type === "number" || type === "text" ? String(v) : "", list: Array.isArray(v) ? v : [],
    bool: typeof v === "boolean" ? v : true, recommended: p.level === "recommended",
    only: mine.length < all.length ? mine.join(",") : "all",
  };
}

/** Reads stored browser settings back into the curated fields; what they do not cover goes into the advanced list. */
export function browserDraftOf(s: Record<string, any>): BrowserDraft {
  const chosen = orderedBrowsers(s.browsers);
  const all: BrowserName[] = chosen.length ? chosen : ["chrome", "edge"];
  const policies = (s.policies ?? []) as BrowserPolicy[];
  // Per browser, the entries meant for it by name (an entry without `browsers` is meant for every chosen browser).
  const index = (b: BrowserName) => {
    const m = new Map<string, number>();
    policies.forEach((p, i) => { if (entryBrowsers(p, all).includes(b)) m.set(p.name.toLowerCase(), i); });
    return m;
  };
  const byBrowser: Record<BrowserName, Map<string, number>> = { chrome: index("chrome"), edge: index("edge"), brave: index("brave") };
  const lookup = (b: BrowserName, n: string) => { const i = byBrowser[b].get(n.toLowerCase()); return i === undefined ? undefined : policies[i]; };
  const curated: BrowserDraft["curated"] = {};
  const used = new Set<number>();
  for (const c of curatedFor(all)) {
    const lead = all.find((b) => c.names[b].length)!;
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

function advancedValue(a: AdvancedDraft): PolicyValue {
  if (a.type === "bool") return a.bool;
  if (a.type === "number") return Number(a.text.trim());
  if (a.type === "list") return a.list;
  return a.text;
}

/** The browsers an advanced entry is for, among the chosen ones (empty when its browser is not chosen). */
const advancedBrowsers = (a: AdvancedDraft, all: BrowserName[]): BrowserName[] => (a.only === "all" ? all : all.filter((b) => a.only.split(",").includes(b)));

/**
 * The policies list the browser settings send. A curated setting gives one entry per name and value: shared by the
 * browsers that use the same name, with its `browsers` when some do not. Then the advanced entries.
 * `browsers` is left out when an entry is for every chosen browser.
 */
export function browserPolicies(d: BrowserDraft, opts: { advanced?: boolean } = {}): BrowserPolicy[] {
  const all = d.browsers;
  const out: BrowserPolicy[] = [];
  const entry = (name: string, value: PolicyValue, recommended: boolean, browsers: BrowserName[]): BrowserPolicy => ({
    name, value, level: recommended ? "recommended" : "mandatory", ...(browsers.length < all.length ? { browsers } : {}),
  });
  for (const c of curatedFor(all)) {
    const v = d.curated[c.key];
    if (!v || v.value === undefined || v.value === "" || (Array.isArray(v.value) && v.value.length === 0)) continue;
    const groups = new Map<string, { name: string; value: PolicyValue; browsers: BrowserName[] }>();
    for (const b of all.filter((x) => c.names[x].length)) {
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

function browserProblems(d: BrowserDraft): Problems {
  const out: Problems = {};
  if (d.browsers.length === 0) out.browsers = "Choose at least one browser.";
  const all = d.browsers;
  // Names are unique per browser: what the settings above write, then each advanced entry in turn.
  const curatedSet = new Set(browserPolicies(d, { advanced: false }).flatMap((p) => entryBrowsers(p, all).map((b) => `${b}:${p.name.toLowerCase()}`)));
  const seen = new Set<string>();
  for (const a of d.advanced) {
    const n = a.name.trim();
    if (!POLICY_NAME_RE.test(n)) { out[`adv-${a.uid}`] = "A policy name is letters and digits, starting with a letter."; continue; }
    const mine = advancedBrowsers(a, all);
    if (!mine.length) { out[`adv-${a.uid}`] = `${browserNames(a.only.split(","))} ${a.only.includes(",") ? "are" : "is"} not chosen above. Choose a browser that is.`; continue; }
    const clash = mine.find((b) => curatedSet.has(`${b}:${n.toLowerCase()}`));
    if (clash) { out[`adv-${a.uid}`] = `A setting above already sets this policy for ${browserNames([clash])}.`; continue; }
    const twice = mine.find((b) => seen.has(`${b}:${n.toLowerCase()}`));
    if (twice) { out[`adv-${a.uid}`] = `This policy is in the list twice for ${browserNames([twice])}.`; continue; }
    for (const b of mine) seen.add(`${b}:${n.toLowerCase()}`);
    if (a.type === "number" && !/^\d+$/.test(a.text.trim())) { out[`adv-${a.uid}`] = "Enter a whole number."; continue; }
    const p = policyValueProblem(advancedValue(a));
    if (p) out[`adv-${a.uid}`] = p;
  }
  for (const c of curatedFor(all)) {
    const v = d.curated[c.key];
    if (!v) continue;
    if (c.kind === "text" && typeof v.value === "string" && !v.value.trim()) out[`cur-${c.key}`] = "Enter a value, or switch the setting off.";
    if (c.kind === "list" && Array.isArray(v.value) && v.value.length === 0) out[`cur-${c.key}`] = "Add at least one entry, or switch the setting off.";
  }
  const n = browserPolicies(d).length;
  if (n === 0 && !Object.keys(out).some((k) => k.startsWith("adv-"))) out.policies = "Set at least one setting.";
  if (n > 200) out.policies = "Browser settings hold at most 200 policies.";
  return out;
}

/** The policy names behind a setting, for its help, when the chosen browsers do not share one: "InPrivateModeAvailability in Edge". */
function policyNames(c: CuratedSetting, all: BrowserName[]): string {
  const byName = new Map<string, BrowserName[]>();
  for (const b of all) if (c.names[b][0]) byName.set(c.names[b][0], [...(byName.get(c.names[b][0]) ?? []), b]);
  return byName.size > 1 ? ` The policy is ${[...byName].map(([n, b]) => `${n} in ${browserNames(b)}`).join(", and ")}.` : "";
}

/** "Only for" choices: every chosen browser, or any fewer of them. */
function onlyForChoices(all: BrowserName[]): { value: OnlyFor; label: string }[] {
  const some = all.flatMap((b) => [[b]]).concat(all.length > 2 ? all.flatMap((b, i) => all.slice(i + 1).map((c) => [b, c])) : []);
  return [
    { value: "all", label: all.length === 2 ? "Both browsers" : "All browsers" },
    ...some.map((l) => ({ value: l.join(","), label: l.length === 1 ? `Only ${browserNames(l)}` : browserNames(l) })),
  ];
}

function AdvancedRow({ a, browsers, onChange, onRemove, error }: {
  a: AdvancedDraft; browsers: BrowserName[]; onChange: (a: AdvancedDraft) => void; onRemove: () => void; error?: string;
}) {
  // What the entry comes to with the browsers chosen now; one whose browsers are all gone keeps its choice, with an error.
  const mine = advancedBrowsers(a, browsers);
  const only = mine.length === 0 ? a.only : mine.length === browsers.length ? "all" : mine.join(",");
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
        {(browsers.length > 1 || only !== "all") && (
          <Select value={only} aria-label="Only for" className="w-44" onChange={(e) => onChange({ ...a, only: e.target.value })}>
            {mine.length === 0 && browsers.length > 0 && <option value={only}>{browserNames(only.split(","))} (not chosen)</option>}
            {onlyForChoices(browsers).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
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

function BrowserFields({ draft: b, set: setB, problems }: PartFieldsProps<BrowserDraft>) {
  const shown = curatedFor(b.browsers.length ? b.browsers : ["chrome", "edge"]);
  const groups = [...new Set(shown.map((c) => c.group))];
  return (
    <div className="space-y-4">
      <div role="group" aria-label="Browsers">
        <div className="mb-1 text-[13px] font-medium text-ink-700">Browsers<span className="ml-0.5 text-brand-600">*</span></div>
        <div className="flex flex-wrap gap-4">
          {BROWSERS.map((x) => (
            <Checkbox key={x.value} label={x.label} checked={b.browsers.includes(x.value)}
              onChange={(on) => setB((d) => ({ ...d, browsers: on ? orderedBrowsers([...d.browsers, x.value]) : d.browsers.filter((y) => y !== x.value) }))} />
          ))}
        </div>
        {problems.browsers
          ? <span className="mt-1 block text-xs text-red-600">{problems.browsers}</span>
          : <span className="mt-1 block text-xs text-ink-500">Each setting below is applied to every browser chosen here. Firefox has its own section.</span>}
      </div>
      <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
        Chrome, Edge, and Brave ignore some policies on Windows devices that are neither joined to a domain nor managed, such
        as the homepage and the pages that open at start. Those are marked below; on other devices they still apply.
      </p>
      {groups.map((g) => (
        <section key={g}>
          <h3 className="mb-1.5 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{g}</h3>
          <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
            {shown.filter((c) => c.group === g).map((c) => {
              const v = b.curated[c.key];
              return (
                <PolicyRow key={c.key} def={{ ...c, help: c.help + policyNames(c, b.browsers), changeable: c.recommendable }}
                  value={v && { value: v.value, changeable: v.recommended }} error={problems[`cur-${c.key}`]} notSet="Not set: the browser's own default, or what the user chose."
                  badges={c.workgroup && <Badge tone="yellow">Needs a domain-joined or managed device</Badge>}
                  onChange={(n) => setB((d) => ({ ...d, curated: { ...d.curated, [c.key]: n && { value: n.value, recommended: n.changeable } } }))} />
              );
            })}
          </ul>
        </section>
      ))}
      <section>
        <h3 className="mb-1 flex items-center gap-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
          Other policies
          <HelpTip>Any policy of these browsers by its name, for what the settings above do not cover. The browser's policy list names each one and its type.</HelpTip>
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
          ...d, advanced: [...d.advanced, { uid: randomId("adv-"), name: "", type: "text", text: "", list: [], bool: true, recommended: false, only: "all" }],
        }))}>Add a policy</Button>
      </section>
      {problems.policies && <p className="text-[13px] text-red-600">{problems.policies}</p>}
    </div>
  );
}

const browserDef: PartDef<BrowserDraft> = {
  blank: () => ({ browsers: ["chrome", "edge"], curated: {}, advanced: [] }),
  draftOf: browserDraftOf,
  settingsOf: (d) => ({ browsers: d.browsers, policies: browserPolicies(d) }),
  labelOf: (d) => browserNames(d.browsers) || "Chrome, Edge, and Brave",
  problemsOf: browserProblems,
  conflictKeys: (d) => browserPolicies(d).flatMap((p) => entryBrowsers(p, d.browsers).map((b) => `${b}:${p.name.toLowerCase()}`)),
  Fields: BrowserFields,
};

// ---------------------------------------------------------------- Taskbar and Start

export type TaskbarDraft = { skip_admins: boolean; values: Partial<Record<TaskbarKey, { value: string; mode: TaskbarMode }>> };

function TaskbarFields({ draft: t, set, problems }: PartFieldsProps<TaskbarDraft>) {
  const setValue = (k: TaskbarKey, v: { value: string; mode: TaskbarMode } | undefined) => set((d) => ({ ...d, values: { ...d.values, [k]: v } }));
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
      <Switch checked={t.skip_admins} onChange={(skip_admins) => set((d) => ({ ...d, skip_admins }))}
        label="Leave administrators alone" help="Users in the device's local Administrators group keep their own settings." />
    </div>
  );
}

const taskbarDef: PartDef<TaskbarDraft> = {
  blank: () => ({ skip_admins: false, values: { start_alignment: { value: "left", mode: "once" } } }),
  draftOf: (s) => {
    const values: TaskbarDraft["values"] = {};
    for (const [k, v] of Object.entries(s.values ?? {}) as [TaskbarKey, { value: string | boolean; mode: TaskbarMode }][]) {
      values[k] = { value: String(v.value), mode: v.mode === "enforce" ? "enforce" : "once" };
    }
    return { skip_admins: !!s.skip_admins, values };
  },
  settingsOf: (t) => {
    const values: Record<string, { value: string | boolean; mode: TaskbarMode }> = {};
    for (const [k, v] of Object.entries(t.values) as [TaskbarKey, { value: string; mode: TaskbarMode } | undefined][]) {
      if (!v) continue;
      values[k] = { value: v.value === "true" ? true : v.value === "false" ? false : v.value, mode: v.mode };
    }
    return { skip_admins: t.skip_admins, values };
  },
  labelOf: () => "Taskbar and Start",
  problemsOf: (t): Problems => (Object.values(t.values).filter(Boolean).length === 0 ? { values: "Set at least one value." } : {}),
  conflictKeys: (t) => Object.entries(t.values).filter(([, v]) => !!v).map(([k]) => `taskbar:${k}`),
  Fields: TaskbarFields,
};

/** The part registry, keyed by type. Label, icon, section name, and `multiple` are in CONFIG_TYPES. */
export const PART_DEFS: { [T in ConfigType]: PartDef<any> } = {
  wifi: wifiDef, browser: browserDef, firefox: firefoxDef, taskbar: taskbarDef, explorer: explorerDef, wallpaper: wallpaperDef,
  time: timeDef, power: powerDef, screen_lock: screenLockDef, local_accounts: accountsDef, password_policy: passwordDef,
  hardening: hardeningDef, restrictions: restrictionsDef, features_services: featuresDef, registry: registryDef, script: scriptDef,
  group_policy: groupPolicyDef,
  domain_join: domainJoinDef, device_name: deviceNameDef, admin_password: adminPasswordDef, local_groups: localGroupsDef,
  mapped_drives: drivesDef, printers: printersDef, certificates: certificatesDef, firewall_rules: firewallDef, vpn: vpnDef,
  onedrive: onedriveDef, remote_desktop: remoteDesktopDef, office: officeDef, bitlocker: bitlockerDef, firewall_profiles: firewallProfilesDef,
  background_activity: backgroundDef,
};

/** The trusted roots the bundle's certificates parts add. */
export const bundleRoots = (f: ConfigForm): BundleRoot[] => f.parts.filter((p) => p.type === "certificates").flatMap((p) => rootsOf(p.draft));

// ---------------------------------------------------------------- the form

/**
 * A part being edited. `id` is the stored part's (absent for a new one); `stored` says which of its secrets are kept;
 * `refused` that the domain refused its stored join password (cleared by a new one).
 */
export type PartDraft = { uid: string; id?: number; type: ConfigType; draft: any; stored: Record<string, boolean>; refused?: CredentialsRefused | null };

export type ConfigForm = {
  name: string; description: string; all_clients: boolean; client_ids: number[]; device_class: ConfigDeviceClass; mode: ConfigMode;
  parts: PartDraft[];
  /** The revision note (edits only). */
  note: string;
};

export function blankForm(clientId?: number): ConfigForm {
  return { name: "", description: "", all_clients: !clientId, client_ids: clientId ? [clientId] : [], device_class: "workstation", mode: "apply", parts: [], note: "" };
}

export const newPart = (type: ConfigType): PartDraft => ({ uid: randomId("part-"), type, draft: PART_DEFS[type].blank(), stored: {} });

/** A starting point's parts, as new parts of a form. */
export const partsFrom = (t: ConfigTemplate): PartDraft[] =>
  t.parts.filter((p) => PART_DEFS[p.type]).map((p) => ({ uid: randomId("part-"), type: p.type, draft: PART_DEFS[p.type].draftOf(p.settings), stored: {} }));

export function formOf(c: Configuration): ConfigForm {
  return {
    name: c.name, description: c.description ?? "", all_clients: c.all_clients, client_ids: c.clients.map((x) => x.id), device_class: c.device_class, mode: c.mode ?? "apply",
    parts: (c.parts ?? []).filter((p) => PART_DEFS[p.type]).map((p) => ({
      uid: `part-${p.id}`, id: p.id, type: p.type, draft: PART_DEFS[p.type].draftOf(p.settings ?? {}), stored: { ...(p.has_secrets ?? {}) }, refused: p.credentials_refused ?? null,
    })),
    note: "",
  };
}

/** The form with what the stored parts say about refused passwords now: that comes in while the form is open. */
export const withRefusals = (f: ConfigForm, c: Configuration): ConfigForm =>
  ({ ...f, parts: f.parts.map((p) => ({ ...p, refused: (p.id && c.parts.find((s) => s.id === p.id)?.credentials_refused) || null })) });

/** Problems of the bundle (`general`) and of each part by its `uid`. */
export type FormProblems = { general: Problems; parts: Record<string, Problems> };
export const problemCount = (p: FormProblems) => Object.keys(p.general).length + Object.values(p.parts).reduce((n, x) => n + Object.keys(x).length, 0);

/** Client-side checks that mirror the server's, so a field can be highlighted. The server remains the authority. */
export function problemsOf(f: ConfigForm, opts: { single: boolean }): FormProblems {
  const general: Problems = {};
  const parts: Record<string, Problems> = {};
  if (!f.name.trim()) general.name = "Give the configuration a name.";
  if (!opts.single && !f.all_clients && f.client_ids.length === 0) general.clients = "Choose at least one client, or make it available to all clients.";
  if (f.parts.length === 0) general.parts = "Configure at least one section.";
  if (f.parts.length > MAX_PARTS) general.parts = `A configuration holds at most ${MAX_PARTS} parts.`;
  // Two parts of one bundle may not set the same thing; the later one is marked.
  const seen = new Map<string, string>();
  const roots = bundleRoots(f);
  for (const p of f.parts) {
    const def = PART_DEFS[p.type];
    const own = def.problemsOf(p.draft, p.stored);
    // A part's own problems come first; the bundle's checks only fill fields that are otherwise fine.
    const mine = { ...def.bundleProblemsOf?.(p.draft, { roots }), ...own };
    for (const k of def.conflictKeys(p.draft)) {
      const other = seen.get(k);
      if (other && !mine.ssid) {
        if (p.type === "wifi") mine.ssid = "Another network of this configuration has this name.";
        // Background activity stands for services and policies its form does not name, so the message does.
        else mine.conflict = `${other} in this configuration already sets ${k.startsWith("feature:smb1protocol") ? "SMB1" : /^(service|registry):/.test(k) ? keyLabel(k) : "the same thing"}.`;
        break;
      }
      seen.set(k, def.labelOf(p.draft));
    }
    if (Object.keys(mine).length) parts[p.uid] = mine;
  }
  return { general, parts };
}

/** The body of `POST /rmm/configurations` or `PATCH /rmm/configurations/{id}`: the whole parts list. */
export function payloadOf(f: ConfigForm, opts: { single: boolean; create: boolean }) {
  const all = opts.single || f.all_clients;
  const body: Record<string, unknown> = {
    name: f.name.trim(), description: f.description.trim(), all_clients: all, client_ids: all ? [] : f.client_ids, device_class: f.device_class, mode: f.mode,
    parts: f.parts.map((p) => {
      const def = PART_DEFS[p.type];
      const secrets = def.secretsOf?.(p.draft);
      return { ...(p.id ? { id: p.id } : {}), type: p.type, settings: def.settingsOf(p.draft), ...(secrets ? { secrets } : {}) };
    }),
  };
  if (!opts.create && f.note.trim()) body.note = f.note.trim();
  return body;
}

/** Whether two forms give devices something else (parts or mode), not only another name or scope. */
export function devicesNotice(a: ConfigForm, b: ConfigForm): boolean {
  const of = (f: ConfigForm) => { const p = payloadOf(f, { single: false, create: true }); return JSON.stringify([p.mode, p.parts]); };
  return of(a) !== of(b);
}

/** The part types in editor order, with how many parts of each the form holds. */
export const sectionCounts = (f: ConfigForm) => CONFIG_TYPE_ORDER.map((type) => ({ type, count: f.parts.filter((p) => p.type === type).length }));

// ---------------------------------------------------------------- the bundle's own fields

export type SetForm = (fn: (f: ConfigForm) => ConfigForm) => void;

/** Name and description. */
export function NameFields({ form, set, problems }: { form: ConfigForm; set: SetForm; problems: Problems }) {
  return (
    <div className="grid gap-4 md:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)]">
      <Field label="Name" required error={problems.name}>
        <Input value={form.name} maxLength={200} placeholder="Front desk PCs" onChange={(e) => { const name = e.target.value; set((f) => ({ ...f, name })); }} />
      </Field>
      <Field label="Description">
        <Textarea rows={2} value={form.description} placeholder="What it is for." onChange={(e) => { const description = e.target.value; set((f) => ({ ...f, description })); }} />
      </Field>
    </div>
  );
}

/** Which clients may use it, and which devices of a policy get it. */
export function WhereFields({ form, set, problems, editing }: { form: ConfigForm; set: SetForm; problems: Problems; editing?: Configuration }) {
  const { single } = useMode();
  const clients = useClientList(!single);
  const narrowing = !!editing && !form.all_clients && (editing.all_clients || editing.clients.some((c) => !form.client_ids.includes(c.id)));
  return (
    <div className="space-y-4">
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
      <Field label="What devices do with it"
        hint={form.mode === "report"
          ? editing?.mode === "apply" ? "Devices first undo what this configuration set, then only report what differs." : "Devices change nothing. Each one says which settings differ, on the Devices tab and in the compliance report."
          : editing?.mode === "report" ? "Devices start applying the settings once you save." : "Devices take the settings and put them back when something changes them."}>
        <Segmented<ConfigMode>
          label="What devices do with it"
          value={form.mode}
          onChange={(mode) => set((f) => ({ ...f, mode }))}
          options={[{ value: "apply", label: "Apply the settings" }, { value: "report", label: "Only report differences" }]}
        />
      </Field>
    </div>
  );
}
