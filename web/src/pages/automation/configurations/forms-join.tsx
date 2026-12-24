// Device identity and access: domain join (agent protocol 16.19), device name (16.20), local administrator password
// rotation (16.21), local group membership (16.22), and Remote Desktop (16.30).
import { AlertTriangle, Plus, Trash2 } from "lucide-react";
import type { ReactNode } from "react";
import { Button, Checkbox, Field, IconButton, Input, Select, Switch } from "@/components/ui";
import { accountNameProblem, YES_NO } from "@/lib/configCatalog";
import {
  domainProblem, groupKey, groupLabel, groupNameProblem, joinUserProblem, LOCAL_GROUPS, memberProblem, NAME_TOKENS, ouProblem, previewName, TYPE_WORDS, usesType,
  safeNamePatternProblem,
} from "@/lib/configStage3";
import { randomId, Segmented, StringList } from "../shared";
import { boolText, intIn, LeaveSelect, RowList, SettingRow, textBool } from "./fields";
import type { PartDef, PartFieldsProps, Problems } from "./forms";

export const Warn = ({ children }: { children: ReactNode }) => (
  <div className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
    <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden /><div>{children}</div>
  </div>
);

// ---------------------------------------------------------------- restarts (16.18)

export type RestartDraft = { mode: "none" | "when_idle" | "at_time"; time: string; message: string };
export const DEFAULT_RESTART_MESSAGE = "IT is restarting this computer to finish setting it up.";
const blankRestart = (): RestartDraft => ({ mode: "none", time: "02:00", message: "" });
const restartOf = (r: Record<string, any> | undefined): RestartDraft => ({ mode: r?.mode ?? "none", time: r?.time ?? "02:00", message: r?.message ?? "" });
const restartOut = (r: RestartDraft) => ({
  mode: r.mode, ...(r.mode === "at_time" ? { time: r.time, ...(r.message.trim() ? { message: r.message.trim() } : {}) } : {}),
});
function restartProblems(r: RestartDraft, out: Problems) {
  if (r.mode === "at_time" && !/^([01]\d|2[0-3]):[0-5]\d$/.test(r.time)) out.restart_time = "Enter a time such as 02:00 (24-hour).";
  if (r.mode === "at_time" && r.message && (r.message.length > 200 || /[\u0000-\u001f\u007f]/.test(r.message))) out.restart_message = "At most 200 characters, on one line.";
}

function RestartFields({ r, onChange, problems, what }: { r: RestartDraft; onChange: (r: RestartDraft) => void; problems: Problems; what: string }) {
  return (
    <section className="space-y-3">
      <Field label="Restart" hint={`Windows finishes ${what} at the next restart. One restart serves every part that waits for one.`}>
        <Segmented<RestartDraft["mode"]> label="Restart" value={r.mode} onChange={(mode) => onChange({ ...r, mode })}
          options={[{ value: "none", label: "Never restart" }, { value: "when_idle", label: "When nobody is signed in" }, { value: "at_time", label: "At a set time" }]} />
      </Field>
      {r.mode === "none" && <p className="text-[12.5px] text-ink-500">The device shows Waits for a restart until someone restarts it.</p>}
      {r.mode === "when_idle" && <p className="text-[12.5px] text-ink-500">Checked every 5 minutes: the device restarts once no one is signed in, at the console or remotely.</p>}
      {r.mode === "at_time" && (
        <div className="space-y-3 border-l-2 border-ink-100 pl-4">
          <Field label="At" error={problems.restart_time} hint="The device's own time. A device that is off then restarts at that time the next day.">
            <Input type="time" className="w-36" value={r.time} onChange={(e) => onChange({ ...r, time: e.target.value })} />
          </Field>
          <Field label="Message to signed-in users" error={problems.restart_message} hint="Shown 15 minutes before the restart; their programs are closed afterward.">
            <Input value={r.message} maxLength={200} placeholder={DEFAULT_RESTART_MESSAGE} onChange={(e) => onChange({ ...r, message: e.target.value })} />
          </Field>
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------- domain join (16.19)

export type DomainJoinDraft = { domain: string; username: string; password: string; ou: string; reuse: boolean; restart: RestartDraft };

function DomainJoinFields({ draft: d, set, problems, stored }: PartFieldsProps<DomainJoinDraft>) {
  const patch = (p: Partial<DomainJoinDraft>) => set((x) => ({ ...x, ...p }));
  return (
    <div className="space-y-4">
      <Warn>
        The join password reaches every device this configuration applies to, at each attempt, and any workgroup device in its reach is joined,
        including a personal or wrongly enrolled one. Keep the bundle to workstations or the devices you mean (Where it applies), and use an
        account that may only create computer accounts in the OU.
      </Warn>
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Domain" required error={problems.domain} hint="The DNS name; devices find a domain controller through DNS.">
          <Input value={d.domain} placeholder="corp.example" onChange={(e) => patch({ domain: e.target.value.trim() })} />
        </Field>
        <Field label="Join account" required error={problems.username} hint="An account allowed only to create (and rename) computer accounts in the OU.">
          <Input value={d.username} placeholder="CORP\svc-join" onChange={(e) => patch({ username: e.target.value })} />
        </Field>
      </div>
      <Field label="Password" required={!stored.password} error={problems.password}
        hint="Never shown again after you save. Devices ask the server for it at each attempt and forget it right after.">
        <Input type="password" autoComplete="new-password" className="font-mono" value={d.password}
          placeholder={stored.password ? "Stored. Leave blank to keep it" : "The join account's password"} onChange={(e) => patch({ password: e.target.value })} />
      </Field>
      <Field label="OU" error={problems.ou} hint="Optional: where the computer account is created. Empty: the domain's default container for computers.">
        <Input value={d.ou} className="font-mono text-[13px]" placeholder={`OU=Workstations,${(d.domain || "corp.example").split(".").map((l) => `DC=${l}`).join(",")}`}
          onChange={(e) => patch({ ou: e.target.value })} />
      </Field>
      <Switch checked={d.reuse} onChange={(reuse) => patch({ reuse })} label="Reuse an existing computer account of the same name"
        help="Off: a device whose name already has an account in the domain is not joined, and says so. On: the domain decides whether the account may be taken over." />
      <RestartFields r={d.restart} onChange={(restart) => patch({ restart })} problems={problems} what="joining the domain" />
      <p className="text-[12.5px] text-ink-500">
        Devices joined to another domain or to Entra ID, domain controllers, and Windows Home are left alone. A failed join waits an hour before the
        next try, doubling up to a day. A password the domain refuses is not tried on other devices, so the account is not locked out: fix the
        cause (password, user name, or a locked or disabled account), then save the password again, even unchanged, to let devices retry.
      </p>
    </div>
  );
}

export const domainJoinDef: PartDef<DomainJoinDraft> = {
  blank: () => ({ domain: "", username: "", password: "", ou: "", reuse: false, restart: { ...blankRestart(), mode: "when_idle" } }),
  draftOf: (s) => ({ domain: s.domain ?? "", username: s.username ?? "", password: "", ou: s.ou ?? "", reuse: !!s.reuse_existing_account, restart: restartOf(s.restart) }),
  settingsOf: (d) => ({
    domain: d.domain, username: d.username.trim(), ...(d.ou.trim() ? { ou: d.ou.trim() } : {}), reuse_existing_account: d.reuse, restart: restartOut(d.restart),
  }),
  secretsOf: (d) => (d.password ? { password: d.password } : undefined),
  labelOf: (d) => d.domain || "Domain join",
  problemsOf: (d, stored) => {
    const out: Problems = {};
    const dp = domainProblem(d.domain);
    if (dp) out.domain = dp;
    const up = joinUserProblem(d.username.trim());
    if (up) out.username = up;
    if (!d.password && !stored.password) out.password = "Enter the join account's password.";
    if (d.password && (d.password.length > 256 || d.password.includes("\u0000"))) out.password = "At most 256 characters.";
    const op = ouProblem(d.ou.trim(), d.domain);
    if (op) out.ou = op;
    restartProblems(d.restart, out);
    return out;
  },
  conflictKeys: () => ["domain:join"],
  Fields: DomainJoinFields,
};

// ---------------------------------------------------------------- device name (16.20)

export type DeviceNameDraft = { pattern: string; restart: RestartDraft };
const SAMPLE = { type: "laptop", serial: "PF3K7Q2M", client: "ACME", asset: "A1042", random4: "K7XM" };

function DeviceNameFields({ draft: d, set, problems }: PartFieldsProps<DeviceNameDraft>) {
  const patch = (p: Partial<DeviceNameDraft>) => set((x) => ({ ...x, ...p }));
  const preview = previewName(d.pattern, SAMPLE);
  // "Desktop" is longer than "laptop": another kind of device can get a name that does not fit.
  const other = usesType(d.pattern) && !preview.problem ? TYPE_WORDS.map((type) => previewName(d.pattern, { ...SAMPLE, type })).find((x) => x.problem) : undefined;
  return (
    <div className="space-y-4">
      <Field label="Pattern" required error={problems.pattern} hint="Letters, digits, and -, with the tokens below. Names are made uppercase and at most 15 characters.">
        <Input value={d.pattern} className="font-mono" placeholder="{client}-{serial:6}" onChange={(e) => patch({ pattern: e.target.value })} />
      </Field>
      <div className="flex flex-wrap gap-1.5">
        {NAME_TOKENS.map((t) => (
          <Button key={t.token} size="sm" title={t.help} onClick={() => patch({ pattern: d.pattern + t.token })}>{t.token}</Button>
        ))}
      </div>
      <ul className="space-y-0.5 text-[12.5px] text-ink-500">
        {NAME_TOKENS.map((t) => <li key={t.token}><span className="font-mono text-ink-700">{t.token}</span>: {t.help}</li>)}
      </ul>
      {preview.name && (
        <p className="rounded-lg border border-ink-200 bg-ink-50/60 px-3 py-2 text-[13px] text-ink-700">
          A laptop with serial number {SAMPLE.serial} at a client abbreviated {SAMPLE.client} would be named{" "}
          <span className="font-mono font-semibold text-ink-900">{preview.name}</span>
          {(preview.problem ?? other?.problem) && <span className="block text-red-700">{preview.problem ?? `On another type of device: ${other!.problem}`}</span>}
        </p>
      )}
      <p className="text-[12.5px] text-ink-500">
        Each device is named once per revision; a name someone changes later is left alone until the next revision. A device joined to a domain is
        renamed only when this configuration also has a Domain join part for that domain, whose account renames it in the domain too.
        {/\{client\}/i.test(d.pattern) && " {client} needs an abbreviation on the device's client."}
      </p>
      <RestartFields r={d.restart} onChange={(restart) => patch({ restart })} problems={problems} what="renaming the device" />
    </div>
  );
}

export const deviceNameDef: PartDef<DeviceNameDraft> = {
  blank: () => ({ pattern: "{client}-{serial:6}", restart: blankRestart() }),
  draftOf: (s) => ({ pattern: s.pattern ?? "", restart: restartOf(s.restart) }),
  settingsOf: (d) => ({ pattern: d.pattern, restart: restartOut(d.restart) }),
  labelOf: () => "Device name",
  problemsOf: (d) => {
    const out: Problems = {};
    const p = safeNamePatternProblem(d.pattern);
    // As the server: what makes every name wrong is refused here; the agent checks each device's own name.
    const literal = d.pattern.replace(/\{[^}]*\}/g, "").length;
    const random4 = (d.pattern.match(/\{random4\}/gi) ?? []).length;
    if (p) out.pattern = p;
    else if (d.pattern.startsWith("-") || d.pattern.endsWith("-")) out.pattern = "A name never starts or ends with -.";
    else if (literal + 4 * random4 > 15) out.pattern = "The name would be longer than 15 characters.";
    else if (!d.pattern.includes("{") && /^\d+$/.test(d.pattern)) out.pattern = "A name is never only digits.";
    restartProblems(d.restart, out);
    return out;
  },
  conflictKeys: () => ["device:name"],
  Fields: DeviceNameFields,
};

// ---------------------------------------------------------------- local administrator password (16.21)

export type AdminPasswordDraft = { account: "builtin" | "named"; name: string; take_over: boolean; every_days: string; length: string };

function AdminPasswordFields({ draft: d, set, problems }: PartFieldsProps<AdminPasswordDraft>) {
  const patch = (p: Partial<AdminPasswordDraft>) => set((x) => ({ ...x, ...p }));
  return (
    <div className="space-y-4">
      <p className="text-[13px] text-ink-600">
        Each device gets its own random password, stored here before the device changes to it, so the stored one always works. Technicians who may
        reveal credentials see it on the device's Details tab; every view is recorded.
      </p>
      <Field label="Account">
        <Segmented<AdminPasswordDraft["account"]> label="Account" value={d.account} onChange={(account) => patch({ account })}
          options={[{ value: "named", label: "An account of its own" }, { value: "builtin", label: "The built-in Administrator" }]} />
      </Field>
      {d.account === "named" ? (
        <div className="space-y-3 border-l-2 border-ink-100 pl-4">
          <Field label="Name" required error={problems.name} hint="Created if missing, added to Administrators, and kept enabled.">
            <Input value={d.name} maxLength={20} placeholder="itkj-admin" onChange={(e) => patch({ name: e.target.value })} />
          </Field>
          <Checkbox checked={d.take_over} onChange={(take_over) => patch({ take_over })}
            label="Manage an existing account of this name" />
          <p className="text-[12.5px] text-ink-500">Off: a device where someone else created an account of this name reports it and changes nothing.</p>
        </div>
      ) : (
        <p className="text-[12.5px] text-ink-500">Whether it is enabled or renamed stays with the Local accounts section.</p>
      )}
      <RowList>
        <SettingRow label="Rotate every" error={problems.every_days} help="Also when the account changes, when someone changes the password by hand, and on request.">
          <span className="inline-flex items-center gap-1.5">
            <Input aria-label="Rotate every" inputMode="numeric" className="w-24 tabular-nums" value={d.every_days} onChange={(e) => patch({ every_days: e.target.value.replace(/\D/g, "") })} />
            <span className="text-[12.5px] text-ink-500">days</span>
          </span>
        </SettingRow>
        <SettingRow label="Length" error={problems.length} help="Letters, digits, and symbols, without look-alike characters.">
          <span className="inline-flex items-center gap-1.5">
            <Input aria-label="Length" inputMode="numeric" className="w-24 tabular-nums" value={d.length} onChange={(e) => patch({ length: e.target.value.replace(/\D/g, "") })} />
            <span className="text-[12.5px] text-ink-500">characters</span>
          </span>
        </SettingRow>
      </RowList>
      <p className="text-[12.5px] text-ink-500">
        Devices where Windows' own local administrator password management handles the same account are left to it.
      </p>
    </div>
  );
}

export const adminPasswordDef: PartDef<AdminPasswordDraft> = {
  blank: () => ({ account: "named", name: "itkj-admin", take_over: false, every_days: "30", length: "24" }),
  draftOf: (s) => ({ account: s.account === "builtin" ? "builtin" : "named", name: s.name ?? "", take_over: !!s.take_over_existing, every_days: String(s.every_days ?? 30), length: String(s.length ?? 24) }),
  settingsOf: (d) => ({
    account: d.account, ...(d.account === "named" ? { name: d.name.trim(), take_over_existing: d.take_over } : {}),
    every_days: Number(d.every_days), length: Number(d.length),
  }),
  labelOf: (d) => (d.account === "builtin" ? "Built-in Administrator" : d.name || "Local admin password"),
  problemsOf: (d) => {
    const out: Problems = {};
    if (d.account === "named") {
      const p = accountNameProblem(d.name.trim());
      if (p) out.name = p;
      else if (d.name.trim().toLowerCase().startsWith("itkjjit_")) out.name = "Names starting with itkjjit_ belong to the admin access module.";
    }
    if (intIn(d.every_days, 1, 365) === null) out.every_days = "Enter 1 to 365 days.";
    if (intIn(d.length, 16, 64) === null) out.length = "Enter 16 to 64 characters.";
    return out;
  },
  conflictKeys: (d) => [d.account === "builtin" ? "accounts:administrator.password" : `accounts:${d.name.trim().toLowerCase()}.password`],
  Fields: AdminPasswordFields,
};

// ---------------------------------------------------------------- local groups (16.22)

type GroupDraft = { uid: string; group: string; other: string; add: string[]; remove: string[] };
export type LocalGroupsDraft = { groups: GroupDraft[] };
const OTHER = "__other";
const groupOf = (g: GroupDraft) => (g.group === OTHER ? g.other.trim() : g.group);
const blankGroup = (group = "administrators"): GroupDraft => ({ uid: randomId("grp-"), group, other: "", add: [], remove: [] });

function GroupCard({ g, onChange, onRemove, error }: { g: GroupDraft; onChange: (g: GroupDraft) => void; onRemove: () => void; error?: string }) {
  const admins = groupOf(g) === "administrators";
  return (
    <li className="space-y-3 px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <Select aria-label="Group" className="w-72" value={g.group} onChange={(e) => onChange({ ...g, group: e.target.value })}>
          {LOCAL_GROUPS.map((x) => <option key={x.value} value={x.value}>{x.label}</option>)}
          <option value={OTHER}>Another local group…</option>
        </Select>
        {g.group === OTHER && <Input aria-label="Group name" className="w-56" placeholder="Group name" value={g.other} onChange={(e) => onChange({ ...g, other: e.target.value })} />}
        <IconButton size="sm" icon={Trash2} label="Remove this group" onClick={onRemove} className="ml-auto" />
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Add" hint="DOMAIN\name, AzureAD\user@example.com, .\name for a local account, or a SID (best for Entra ID).">
          <StringList value={g.add} onChange={(add) => onChange({ ...g, add })} placeholder="CORP\IT Admins" emptyText="Nobody added." validate={memberProblem} />
        </Field>
        <Field label="Remove" hint="Removed whenever they are added again. Never the built-in Administrator, the managed admin account, or the last administrator.">
          <StringList value={g.remove} onChange={(remove) => onChange({ ...g, remove })} placeholder=".\pat" emptyText="Nobody removed." validate={memberProblem} />
        </Field>
      </div>
      {admins && g.remove.length > 0 && (
        <Warn>Members removed from Administrators are not added back when this part is removed: add them again yourself if they need it.</Warn>
      )}
      {error && <p className="text-xs text-red-600">{error}</p>}
    </li>
  );
}

function LocalGroupsFields({ draft: d, set, problems }: PartFieldsProps<LocalGroupsDraft>) {
  const change = (next: GroupDraft) => set((x) => ({ ...x, groups: x.groups.map((g) => (g.uid === next.uid ? next : g)) }));
  return (
    <div className="space-y-3">
      <p className="text-[13px] text-ink-600">
        Only the members named here are added or removed: everyone else in the group stays.
      </p>
      <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
        {d.groups.map((g) => (
          <GroupCard key={g.uid} g={g} error={problems[`group-${g.uid}`]} onChange={change} onRemove={() => set((x) => ({ ...x, groups: x.groups.filter((y) => y.uid !== g.uid) }))} />
        ))}
      </ul>
      <Button size="sm" icon={Plus} disabled={d.groups.length >= 20} onClick={() => set((x) => ({ ...x, groups: [...x.groups, blankGroup(x.groups.some((g) => g.group === "remote_desktop_users") ? "users" : "remote_desktop_users")] }))}>
        Add a group
      </Button>
      {problems.groups && <p className="text-[13px] text-red-600">{problems.groups}</p>}
    </div>
  );
}

export const localGroupsDef: PartDef<LocalGroupsDraft> = {
  blank: () => ({ groups: [blankGroup()] }),
  draftOf: (s) => ({
    groups: ((s.groups ?? []) as { group: string; add?: string[]; remove?: string[] }[]).map((g) => {
      const known = LOCAL_GROUPS.find((x) => x.value === g.group);
      return { uid: randomId("grp-"), group: known ? g.group : OTHER, other: known ? "" : g.group, add: g.add ?? [], remove: g.remove ?? [] };
    }),
  }),
  settingsOf: (d) => ({
    groups: d.groups.map((g) => ({ group: groupOf(g), ...(g.add.length ? { add: g.add } : {}), ...(g.remove.length ? { remove: g.remove } : {}) })),
  }),
  labelOf: (d) => d.groups.map((g) => groupLabel(groupOf(g)) || "Group").join(", ") || "Local groups",
  problemsOf: (d) => {
    const out: Problems = {};
    if (d.groups.length < 1 || d.groups.length > 20) out.groups = "Add 1 to 20 groups.";
    const seen = new Set<string>();
    for (const g of d.groups) {
      const name = groupOf(g);
      const key = `group-${g.uid}`;
      const np = groupNameProblem(name);
      if (np) { out[key] = np; continue; }
      if (seen.has(groupKey(name))) { out[key] = "This group is in the list twice: put its members together."; continue; }
      seen.add(groupKey(name));
      if (!g.add.length && !g.remove.length) out[key] = "Add or remove at least one member.";
      else if (g.add.length > 50 || g.remove.length > 50) out[key] = "At most 50 members to add and 50 to remove.";
      else {
        const both = g.add.find((m) => g.remove.some((r) => r.toLowerCase() === m.toLowerCase()));
        if (both) out[key] = `${both} is both added and removed.`;
        const bad = [...g.add, ...g.remove].find((m) => memberProblem(m));
        if (bad) out[key] = `${bad}: ${memberProblem(bad)}`;
        // As the server: these are never removed, whatever the part says.
        const users = groupKey(name) === "s-1-5-32-545";
        const kept = g.remove.find((m) => /^S-1-5-21(-\d+)*-500$/i.test(m) || /(^|\\)itkjjit_/i.test(m) || (users && /^S-1-5-(4|11)$/i.test(m)));
        if (!bad && kept) {
          out[key] = /-500$/.test(kept) ? "The built-in Administrator is never removed from a group."
            : /itkjjit_/i.test(kept) ? "The admin access module's temporary accounts are never removed here."
            : "Interactive and Authenticated Users stay in Users: signing in depends on them.";
        }
      }
    }
    return out;
  },
  conflictKeys: (d) => d.groups.flatMap((g) => [...g.add, ...g.remove].map((m) => `group:${groupKey(groupOf(g))}:${m.toLowerCase()}`)),
  Fields: LocalGroupsFields,
};

// ---------------------------------------------------------------- Remote Desktop (16.30)

export type RemoteDesktopDraft = { enabled: string; nla_required: string; firewall: string };

function RemoteDesktopFields({ draft: d, set, problems }: PartFieldsProps<RemoteDesktopDraft>) {
  const patch = (p: Partial<RemoteDesktopDraft>) => set((x) => ({ ...x, ...p }));
  return (
    <div className="space-y-4">
      <RowList>
        <SettingRow label="Remote Desktop connections" help="Whether the device accepts them. Sessions open now continue.">
          <LeaveSelect ariaLabel="Remote Desktop connections" value={d.enabled} onChange={(enabled) => patch({ enabled })} choices={[{ value: "true", label: "Allowed" }, { value: "false", label: "Not allowed" }]} />
        </SettingRow>
        <SettingRow label="Network Level Authentication" help="Users sign in before a session starts, which keeps the sign-in screen away from anyone who connects.">
          <LeaveSelect ariaLabel="Network Level Authentication" value={d.nla_required} onChange={(nla_required) => patch({ nla_required })} choices={[{ value: "true", label: "Required" }, { value: "false", label: "Not required" }]} />
        </SettingRow>
        <SettingRow label="Open the firewall for Remote Desktop" help="Yes turns Windows' built-in Remote Desktop rules on, No turns them off. Removing this part puts each rule back as it was.">
          <LeaveSelect ariaLabel="Open the firewall for Remote Desktop" value={d.firewall} onChange={(firewall) => patch({ firewall })} choices={YES_NO} />
        </SettingRow>
      </RowList>
      {d.enabled === "false" && (
        <Warn>A server you manage through Remote Desktop alone is then reachable only through ITKJ Remote or its console. Check Where it applies.</Warn>
      )}
      {d.nla_required === "false" && <Warn>Without Network Level Authentication anyone who can reach the device sees its sign-in screen.</Warn>}
      <p className="text-[12.5px] text-ink-500">
        Administrators may always connect; for anyone else, add them to Remote Desktop Users in the Local groups section. The port is never changed.
        Windows Home cannot accept connections, and Group Policy wins where it sets the same thing.
      </p>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const remoteDesktopDef: PartDef<RemoteDesktopDraft> = {
  blank: () => ({ enabled: "true", nla_required: "true", firewall: "true" }),
  draftOf: (s) => ({ enabled: boolText(s.enabled), nla_required: boolText(s.nla_required), firewall: boolText(s.firewall) }),
  settingsOf: (d) => Object.fromEntries((["enabled", "nla_required", "firewall"] as const).filter((k) => d[k]).map((k) => [k, textBool(d[k])])),
  labelOf: () => "Remote Desktop",
  problemsOf: (d): Problems => (!d.enabled && !d.nla_required && !d.firewall ? { empty: "Set at least one value." } : {}),
  conflictKeys: (d) => (["enabled", "nla_required", "firewall"] as const).filter((k) => d[k]).map((k) => `rdp:${k}`),
  Fields: RemoteDesktopFields,
};

