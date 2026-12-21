// Device sections: time and time zone (agent protocol 16.6), power and sleep (16.9), screen lock and sign-in (16.10),
// local accounts (16.12), and the password and lockout policy (16.16).
import { Badge, Field, Input, Select, Switch, Textarea } from "@/components/ui";
import {
  accountNameProblem, ntpServerProblem, PASSWORD_FIELDS, POWER_ACTIONS, POWER_FIELDS, POWER_PLANS,
} from "@/lib/configCatalog";
import { timeZoneLabel, WINDOWS_TIME_ZONES } from "@/lib/timezones";
import { Segmented, StringList } from "../shared";
import { boolText, intIn, LeaveSelect, numText, OptionalNumber, RestartBadge, RowList, SettingRow, textBool } from "./fields";
import type { PartDef, PartFieldsProps, Problems } from "./forms";

const EMPTY = "Set at least one value.";

// ---------------------------------------------------------------- time and time zone

export type TimeDraft = { time_zone: string; automatic: string; ntp: boolean; servers: string[]; interval: string; on_domain: "skip" | "force" };

function TimeFields({ draft: d, set, problems }: PartFieldsProps<TimeDraft>) {
  const patch = (p: Partial<TimeDraft>) => set((x) => ({ ...x, ...p }));
  return (
    <div className="space-y-4">
      <RowList>
        <SettingRow label="Time zone" help="Set once for each revision and never undone. Windows' automatic time zone is turned off so it does not change it back." error={problems.time_zone}>
          <Select aria-label="Time zone" className="w-80" value={d.time_zone} onChange={(e) => patch({ time_zone: e.target.value, automatic: e.target.value ? "" : d.automatic })}>
            <option value="">Leave alone</option>
            {WINDOWS_TIME_ZONES.map((z) => <option key={z.id} value={z.id}>{timeZoneLabel(z.id)}</option>)}
          </Select>
        </SettingRow>
        <SettingRow label="Automatic time zone" help="Windows sets the zone from the device's location. Needs location services on." error={problems.automatic}
          note={d.time_zone ? "A set time zone turns automatic time zone off." : undefined}>
          <LeaveSelect ariaLabel="Automatic time zone" value={d.automatic} onChange={(automatic) => patch({ automatic })}
            choices={d.time_zone ? [{ value: "false", label: "Off" }] : [{ value: "true", label: "On" }, { value: "false", label: "Off" }]} />
        </SettingRow>
      </RowList>
      <section className="space-y-3">
        <Switch checked={d.ntp} onChange={(ntp) => patch({ ntp })} label="Time servers" help="The NTP servers Windows sets its clock from. The device warns when its clock is more than a minute off." />
        {d.ntp && (
          <div className="space-y-3 border-l-2 border-ink-100 pl-4">
            <Field label="Servers" required error={problems.servers} hint="1 to 5 host names or IP addresses, tried in order.">
              <StringList value={d.servers} onChange={(servers) => patch({ servers })} placeholder="pool.ntp.org" emptyText="No servers yet." validate={ntpServerProblem} />
            </Field>
            <Field label="Check every" error={problems.interval} hint="15 to 1,440 minutes.">
              <OptionalNumber ariaLabel="Check every" value={d.interval} onChange={(interval) => patch({ interval })} suffix="minutes" placeholder="60" />
            </Field>
            <Field label="On devices joined to a domain" hint="Domain members normally follow the domain's clock. A domain controller always does.">
              <Segmented<"skip" | "force"> label="On devices joined to a domain" value={d.on_domain} onChange={(on_domain) => patch({ on_domain })}
                options={[{ value: "skip", label: "Leave them to the domain" }, { value: "force", label: "Use these servers anyway" }]} />
            </Field>
          </div>
        )}
      </section>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const timeDef: PartDef<TimeDraft> = {
  blank: () => ({ time_zone: "", automatic: "", ntp: false, servers: [], interval: "", on_domain: "skip" }),
  draftOf: (s) => ({
    time_zone: s.time_zone ?? "", automatic: boolText(s.automatic_time_zone), ntp: !!s.ntp, servers: s.ntp?.servers ?? [],
    interval: numText(s.ntp?.interval_minutes), on_domain: s.ntp?.on_domain === "force" ? "force" : "skip",
  }),
  settingsOf: (d) => ({
    ...(d.time_zone ? { time_zone: d.time_zone } : {}),
    ...(d.automatic ? { automatic_time_zone: textBool(d.automatic) } : {}),
    ...(d.ntp ? { ntp: { servers: d.servers, interval_minutes: d.interval ? Number(d.interval) : 60, on_domain: d.on_domain } } : {}),
  }),
  labelOf: () => "Time and time zone",
  problemsOf: (d) => {
    const out: Problems = {};
    if (!d.time_zone && !d.automatic && !d.ntp) out.empty = EMPTY;
    if (d.time_zone && !WINDOWS_TIME_ZONES.some((z) => z.id === d.time_zone)) out.time_zone = "Choose a time zone from the list.";
    if (d.time_zone && d.automatic === "true") out.automatic = "Automatic time zone cannot be on while a time zone is set.";
    if (d.ntp) {
      if (d.servers.length < 1 || d.servers.length > 5) out.servers = "Enter 1 to 5 servers.";
      else if (d.servers.some((x) => ntpServerProblem(x))) out.servers = ntpServerProblem(d.servers.find((x) => ntpServerProblem(x))!)!;
      else if (new Set(d.servers.map((x) => x.toLowerCase())).size !== d.servers.length) out.servers = "Each server only once.";
      if (d.interval && intIn(d.interval, 15, 1440) === null) out.interval = "Enter 15 to 1,440 minutes.";
    }
    return out;
  },
  conflictKeys: (d) => [...(d.time_zone || d.automatic ? ["time:time_zone"] : []), ...(d.ntp ? ["time:ntp"] : [])],
  Fields: TimeFields,
};

// ---------------------------------------------------------------- power and sleep

type PowerSide = Record<string, string>;
export type PowerDraft = { plan: string; ac: PowerSide; dc: PowerSide; hibernate: string };
const sideOf = (o: Record<string, unknown> | undefined): PowerSide =>
  Object.fromEntries(POWER_FIELDS.map((f) => [f.key, f.kind === "minutes" ? numText(o?.[f.key]) : String(o?.[f.key] ?? "")]));
const sideOut = (side: PowerSide) => {
  const out: Record<string, unknown> = {};
  for (const f of POWER_FIELDS) if (side[f.key]) out[f.key] = f.kind === "minutes" ? Number(side[f.key]) : side[f.key];
  return out;
};

function PowerFields({ draft: d, set, problems }: PartFieldsProps<PowerDraft>) {
  const patch = (p: Partial<PowerDraft>) => set((x) => ({ ...x, ...p }));
  const setSide = (side: "ac" | "dc", key: string, v: string) => set((x) => ({ ...x, [side]: { ...x[side], [key]: v } }));
  return (
    <div className="space-y-4">
      <RowList>
        <SettingRow label="Power plan" help="Devices with Modern Standby have only Balanced; they show another plan as not applicable.">
          <LeaveSelect ariaLabel="Power plan" value={d.plan} onChange={(plan) => patch({ plan })} choices={POWER_PLANS} />
        </SettingRow>
        <SettingRow label="Hibernation" help="Whether the device can hibernate at all.">
          <LeaveSelect ariaLabel="Hibernation" value={d.hibernate} onChange={(hibernate) => patch({ hibernate })} choices={[{ value: "true", label: "Available" }, { value: "false", label: "Off" }]} />
        </SettingRow>
      </RowList>
      <div className="overflow-x-auto rounded-xl border border-ink-200 bg-white">
        <table className="w-full text-[13px]">
          <thead>
            <tr className="border-b border-ink-100 text-left text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
              <th className="px-4 py-2 font-semibold">Setting</th><th className="px-3 py-2 font-semibold">Plugged in</th><th className="px-3 py-2 font-semibold">On battery</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-ink-100">
            {POWER_FIELDS.map((f) => (
              <tr key={f.key}>
                <td className="px-4 py-2 font-medium text-ink-900">{f.label}</td>
                {(["ac", "dc"] as const).map((side) => (
                  <td key={side} className="px-3 py-2 align-top">
                    {f.kind === "minutes" ? (
                      <OptionalNumber ariaLabel={`${f.label} (${side === "ac" ? "plugged in" : "on battery"})`} value={d[side][f.key] ?? ""} onChange={(v) => setSide(side, f.key, v)} suffix="min" className="w-28" />
                    ) : (
                      <LeaveSelect ariaLabel={`${f.label} (${side === "ac" ? "plugged in" : "on battery"})`} className="w-36" value={d[side][f.key] ?? ""} onChange={(v) => setSide(side, f.key, v)} choices={POWER_ACTIONS} />
                    )}
                    {problems[`${side}.${f.key}`] && <p className="mt-1 text-xs text-red-600">{problems[`${side}.${f.key}`]}</p>}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="text-[12.5px] text-ink-500">Minutes from 0 (never) to 1,440. Battery values do not apply to devices without a battery, nor the lid to devices without one.</p>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const powerDef: PartDef<PowerDraft> = {
  blank: () => ({ plan: "", ac: sideOf(undefined), dc: sideOf(undefined), hibernate: "" }),
  draftOf: (s) => ({ plan: s.plan ?? "", ac: sideOf(s.ac), dc: sideOf(s.dc), hibernate: boolText(s.hibernate) }),
  settingsOf: (d) => {
    const ac = sideOut(d.ac);
    const dc = sideOut(d.dc);
    return {
      ...(d.plan ? { plan: d.plan } : {}), ...(Object.keys(ac).length ? { ac } : {}), ...(Object.keys(dc).length ? { dc } : {}),
      ...(d.hibernate ? { hibernate: textBool(d.hibernate) } : {}),
    };
  },
  labelOf: () => "Power and sleep",
  problemsOf: (d) => {
    const out: Problems = {};
    for (const side of ["ac", "dc"] as const) {
      for (const f of POWER_FIELDS) {
        const v = d[side][f.key];
        if (f.kind === "minutes" && v && intIn(v, 0, 1440) === null) out[`${side}.${f.key}`] = "0 to 1,440.";
      }
    }
    if (!d.plan && !d.hibernate && !Object.values(d.ac).some(Boolean) && !Object.values(d.dc).some(Boolean)) out.empty = EMPTY;
    return out;
  },
  conflictKeys: (d) => [
    ...(d.plan ? ["power:plan"] : []), ...(d.hibernate ? ["power:hibernate"] : []),
    ...(["ac", "dc"] as const).flatMap((side) => POWER_FIELDS.filter((f) => d[side][f.key]).map((f) => `power:${side}.${f.key}`)),
  ],
  Fields: PowerFields,
};

// ---------------------------------------------------------------- screen lock and sign-in

export type ScreenLockDraft = { lock: string; banner: boolean; title: string; text: string; hide_last_user: string; ctrl_alt_del: string };

function ScreenLockFields({ draft: d, set, problems }: PartFieldsProps<ScreenLockDraft>) {
  const patch = (p: Partial<ScreenLockDraft>) => set((x) => ({ ...x, ...p }));
  return (
    <div className="space-y-4">
      <RowList>
        <SettingRow label="Lock after inactivity" help="The device locks when nobody has used it for this long." badges={<RestartBadge />} error={problems.lock}
          note="Takes effect at the next restart; the device shows it as waiting for a restart until then.">
          <OptionalNumber ariaLabel="Lock after inactivity" value={d.lock} onChange={(lock) => patch({ lock })} suffix="minutes" />
        </SettingRow>
        <SettingRow label="Last user's name on the sign-in screen" help="Hidden: users type their user name as well as their password.">
          <LeaveSelect ariaLabel="Last user's name" value={d.hide_last_user} onChange={(hide_last_user) => patch({ hide_last_user })} choices={[{ value: "true", label: "Hidden" }, { value: "false", label: "Shown" }]} />
        </SettingRow>
        <SettingRow label="Ctrl+Alt+Del before sign-in" help="Required: users press Ctrl+Alt+Del before they sign in, which a fake sign-in screen cannot intercept.">
          <LeaveSelect ariaLabel="Ctrl+Alt+Del" value={d.ctrl_alt_del} onChange={(ctrl_alt_del) => patch({ ctrl_alt_del })} choices={[{ value: "true", label: "Required" }, { value: "false", label: "Not required" }]} />
        </SettingRow>
      </RowList>
      <section className="space-y-3">
        <Switch checked={d.banner} onChange={(banner) => patch({ banner })} label="Notice before sign-in" help="A message users must acknowledge before they sign in." />
        {d.banner && (
          <div className="space-y-3 border-l-2 border-ink-100 pl-4">
            <Field label="Title" required error={problems.title}><Input value={d.title} maxLength={200} placeholder="Acme Ltd." onChange={(e) => patch({ title: e.target.value })} /></Field>
            <Field label="Text" required error={problems.text}><Textarea rows={3} value={d.text} maxLength={4000} placeholder="Authorized use only." onChange={(e) => patch({ text: e.target.value })} /></Field>
          </div>
        )}
      </section>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const screenLockDef: PartDef<ScreenLockDraft> = {
  blank: () => ({ lock: "15", banner: false, title: "", text: "", hide_last_user: "", ctrl_alt_del: "" }),
  draftOf: (s) => ({
    lock: numText(s.inactivity_lock_minutes), banner: !!s.banner, title: s.banner?.title ?? "", text: s.banner?.text ?? "",
    hide_last_user: boolText(s.hide_last_user), ctrl_alt_del: boolText(s.require_ctrl_alt_del),
  }),
  settingsOf: (d) => ({
    ...(d.lock ? { inactivity_lock_minutes: Number(d.lock) } : {}),
    ...(d.banner ? { banner: { title: d.title, text: d.text } } : {}),
    ...(d.hide_last_user ? { hide_last_user: textBool(d.hide_last_user) } : {}),
    ...(d.ctrl_alt_del ? { require_ctrl_alt_del: textBool(d.ctrl_alt_del) } : {}),
  }),
  labelOf: () => "Screen lock and sign-in",
  problemsOf: (d) => {
    const out: Problems = {};
    if (d.lock && intIn(d.lock, 1, 9999) === null) out.lock = "Enter 1 to 9,999 minutes.";
    if (d.banner) {
      if (!d.title.trim() || d.title.length > 200) out.title = "Enter a title of up to 200 characters.";
      if (!d.text.trim() || d.text.length > 4000) out.text = "Enter a text of up to 4,000 characters.";
    }
    if (!d.lock && !d.banner && !d.hide_last_user && !d.ctrl_alt_del) out.empty = EMPTY;
    return out;
  },
  conflictKeys: (d) => [
    ...(d.lock ? ["screen_lock:inactivity"] : []), ...(d.banner ? ["screen_lock:banner"] : []),
    ...(d.hide_last_user ? ["screen_lock:hide_last_user"] : []), ...(d.ctrl_alt_del ? ["screen_lock:ctrl_alt_del"] : []),
  ],
  Fields: ScreenLockFields,
};

// ---------------------------------------------------------------- local accounts

export type AccountsDraft = { rename: boolean; rename_to: string; admin_disabled: string; guest_disabled: string };

function AccountsFields({ draft: d, set, problems }: PartFieldsProps<AccountsDraft>) {
  const patch = (p: Partial<AccountsDraft>) => set((x) => ({ ...x, ...p }));
  const off = [{ value: "true", label: "Turned off" }, { value: "false", label: "Turned on" }];
  return (
    <div className="space-y-4">
      <p className="text-[13px] text-ink-600">The built-in accounts are found by their fixed ID, whatever they are called now. Domain controllers have no local accounts and are left alone.</p>
      <RowList title="Built-in Administrator">
        <SettingRow label="Rename it" help="Renamed once for each revision and never undone, so a device where someone renames it back is left alone." error={problems.rename_to}>
          <Switch checked={d.rename} onChange={(rename) => patch({ rename })} ariaLabel="Rename the Administrator" />
          {d.rename && <Input aria-label="New name" className="w-48" value={d.rename_to} maxLength={20} placeholder="acme-admin" onChange={(e) => patch({ rename_to: e.target.value })} />}
        </SettingRow>
        <SettingRow label="Account" help="Turned off: nobody can sign in with it."
          note={d.admin_disabled === "true" ? "Left on where it is the only enabled administrator, so nobody is locked out; the device says so." : undefined}>
          <LeaveSelect ariaLabel="Administrator account" value={d.admin_disabled} onChange={(admin_disabled) => patch({ admin_disabled })} choices={off} />
        </SettingRow>
      </RowList>
      <RowList title="Guest">
        <SettingRow label="Account" help="Windows turns Guest off by default.">
          <LeaveSelect ariaLabel="Guest account" value={d.guest_disabled} onChange={(guest_disabled) => patch({ guest_disabled })} choices={off} />
        </SettingRow>
      </RowList>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const accountsDef: PartDef<AccountsDraft> = {
  blank: () => ({ rename: false, rename_to: "", admin_disabled: "", guest_disabled: "true" }),
  draftOf: (s) => ({
    rename: !!s.administrator?.rename_to, rename_to: s.administrator?.rename_to ?? "", admin_disabled: boolText(s.administrator?.disabled), guest_disabled: boolText(s.guest?.disabled),
  }),
  settingsOf: (d) => {
    const admin = { ...(d.rename ? { rename_to: d.rename_to.trim() } : {}), ...(d.admin_disabled ? { disabled: textBool(d.admin_disabled) } : {}) };
    return { ...(Object.keys(admin).length ? { administrator: admin } : {}), ...(d.guest_disabled ? { guest: { disabled: textBool(d.guest_disabled) } } : {}) };
  },
  labelOf: () => "Local accounts",
  problemsOf: (d) => {
    const out: Problems = {};
    if (d.rename) { const p = accountNameProblem(d.rename_to.trim()); if (p) out.rename_to = p; }
    if (!d.rename && !d.admin_disabled && !d.guest_disabled) out.empty = EMPTY;
    return out;
  },
  conflictKeys: (d) => [
    ...(d.rename ? ["accounts:administrator.name"] : []), ...(d.admin_disabled ? ["accounts:administrator.disabled"] : []), ...(d.guest_disabled ? ["accounts:guest.disabled"] : []),
  ],
  Fields: AccountsFields,
};

// ---------------------------------------------------------------- password and lockout policy

export type PasswordDraft = { values: Record<string, string>; complexity: string; on_domain: "skip" | "force" };

function PasswordFields({ draft: d, set, problems }: PartFieldsProps<PasswordDraft>) {
  const setValue = (k: string, v: string) => set((x) => ({ ...x, values: { ...x.values, [k]: v } }));
  return (
    <div className="space-y-4">
      <RowList title="Passwords">
        {PASSWORD_FIELDS.filter((f) => !f.key.startsWith("lockout")).map((f) => (
          <SettingRow key={f.key} label={f.label} help={f.help} note={f.zero} error={problems[f.key]}>
            <OptionalNumber ariaLabel={f.label} value={d.values[f.key] ?? ""} onChange={(v) => setValue(f.key, v)} suffix={f.unit} />
          </SettingRow>
        ))}
        <SettingRow label="Complexity" help="Required: three of upper case, lower case, digits, and symbols, and not the user's name.">
          <LeaveSelect ariaLabel="Complexity" value={d.complexity} onChange={(complexity) => set((x) => ({ ...x, complexity }))} choices={[{ value: "true", label: "Required" }, { value: "false", label: "Not required" }]} />
        </SettingRow>
      </RowList>
      <RowList title="Lockout">
        {PASSWORD_FIELDS.filter((f) => f.key.startsWith("lockout")).map((f) => (
          <SettingRow key={f.key} label={f.label} help={f.help} note={f.zero} error={problems[f.key]}>
            <OptionalNumber ariaLabel={f.label} value={d.values[f.key] ?? ""} onChange={(v) => setValue(f.key, v)} suffix={f.unit} />
          </SettingRow>
        ))}
      </RowList>
      <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
        Lockout applies to the built-in Administrator too, and IT-Kajigger never unlocks accounts: a locked account waits out its lockout time or for an administrator.
      </p>
      <Field label="On devices joined to a domain" hint="The domain's password policy replaces the local one at each Group Policy refresh. Domain controllers are always left alone.">
        <Segmented<"skip" | "force"> label="On devices joined to a domain" value={d.on_domain} onChange={(on_domain) => set((x) => ({ ...x, on_domain }))}
          options={[{ value: "skip", label: "Leave them to the domain" }, { value: "force", label: "Write it anyway" }]} />
      </Field>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const passwordDef: PartDef<PasswordDraft> = {
  blank: () => ({ values: { min_length: "12" }, complexity: "", on_domain: "skip" }),
  draftOf: (s) => ({ values: Object.fromEntries(PASSWORD_FIELDS.map((f) => [f.key, numText(s[f.key])])), complexity: boolText(s.complexity), on_domain: s.on_domain === "force" ? "force" : "skip" }),
  settingsOf: (d) => {
    const out: Record<string, unknown> = {};
    for (const f of PASSWORD_FIELDS) if (d.values[f.key]) out[f.key] = Number(d.values[f.key]);
    if (d.complexity) out.complexity = textBool(d.complexity);
    out.on_domain = d.on_domain;
    return out;
  },
  labelOf: () => "Password and lockout policy",
  problemsOf: (d) => {
    const out: Problems = {};
    const n = (k: string) => (d.values[k] ? Number(d.values[k]) : null);
    for (const f of PASSWORD_FIELDS) {
      const v = d.values[f.key];
      if (v && intIn(v, f.min, f.max) === null) out[f.key] = `Enter ${f.min} to ${f.max.toLocaleString("en-US")}.`;
    }
    const max = n("max_age_days");
    const min = n("min_age_days");
    if (!out.min_age_days && min !== null && max !== null && max !== 0 && min >= max) out.min_age_days = "Must be less than the days after which passwords expire.";
    const dur = n("lockout_duration_minutes");
    const reset = n("lockout_reset_minutes");
    const threshold = n("lockout_threshold");
    if (!out.lockout_duration_minutes && threshold !== null && threshold > 0 && dur === 0) {
      out.lockout_duration_minutes = "At least 1 minute when Lock out after is above 0: 0 locks accounts, the built-in Administrator included, until someone unlocks them.";
    }
    if (!out.lockout_duration_minutes && dur !== null && dur !== 0 && reset !== null && dur < reset) out.lockout_duration_minutes = "Must be at least the minutes after which the count resets.";
    if (!PASSWORD_FIELDS.some((f) => d.values[f.key]) && !d.complexity) out.empty = EMPTY;
    return out;
  },
  conflictKeys: (d) => [...PASSWORD_FIELDS.filter((f) => d.values[f.key]).map((f) => `password:${f.key}`), ...(d.complexity ? ["password:complexity"] : [])],
  Fields: PasswordFields,
};

export const Win11Badge = () => <Badge>Windows 11</Badge>;
