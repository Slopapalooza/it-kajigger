// Admin access settings, grouped by what an administrator wants to change: requests, how long admin sessions last,
// safety limits (guardrails), each way to get access (Technician Mode, QR sign-in, UAC prompts), the messages users
// see, VirusTotal, and an Advanced group (offline rules, methods (routes) turned off by Windows build, signing keys). One section shows
// at a time; one Save bar saves every section with changes (settings, guardrails, VirusTotal). Signing keys and the
// folder and device safety limits are actions that take effect at once, in their own confirmations or dialogs.
//
// All clients ("/jit/settings") edits the global values; one client ("/c/:id/jit/settings") overrides them for that
// client. Every row shows the value in effect and where it comes from (the built-in default, all clients, or this
// level), with Reset to go back. Non-administrators may only tighten; lengthening a maximum or turning on a loosening
// switch is an administrator change (the server enforces it; the page says so first).
import { useQuery } from "@tanstack/react-query";
import { Plus, Save, Settings as SettingsIcon, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Button, Card, ErrorNote, Field, Input, Loading, PageHeader, Select, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { errorMessage } from "@/lib/api";
import { useCanEdit, useInvalidate, useIsAdmin, useMode, useScope } from "@/lib/scope";
import { isJsonEqual } from "@/pages/automation/shared";
import { useParam } from "@/pages/rmm/lists";
import { jitApi, jitKey, PERM, type Guardrails, type JitSettings, type SettingLimit } from "./api";
import { combineGuardrails, GuardrailOverridesCard, GuardrailSetting, GUARDRAILS } from "./guardrails";
import { JitNav } from "./JitNav";
import { SigningKeysCard } from "./SigningKeys";
import { useAllClients } from "./shared";
import { NATIVE_WAIT_MAX_S, ROUTES, type RouteOverride } from "./contract";
import { routeLabel } from "./native";
import { useVirusTotalForm, VirusTotalFields } from "./VirusTotalTab";
import {
  Advanced, ChoiceControl, NumberControl, RowNote, SectionNav, SettingRow, Source, SwitchControl, TextControl, useRowId, type SectionDef,
} from "./settingsParts";

type NumKey = { [K in keyof JitSettings]-?: NonNullable<JitSettings[K]> extends number ? K : never }[keyof JitSettings];
type BoolKey = { [K in keyof JitSettings]-?: NonNullable<JitSettings[K]> extends boolean ? K : never }[keyof JitSettings];
type TextKey = { [K in keyof JitSettings]-?: NonNullable<JitSettings[K]> extends string ? K : never }[keyof JitSettings];
/** The Windows prompt choices (section 7.2); each lists the stricter value first. */
type ChoiceKey = "native_displayed" | "native_unidentified" | "native_auto_continue";
type Unit = "min" | "s" | "h" | "d" | "n";

/** zeroOff: 0 turns the setting off (the loosest value); otherwise the limit's range applies. `count` names a plain number. */
type NumItem = { kind: "num"; key: NumKey; label: string; unit: Unit; count?: string; help?: string; zeroOff?: boolean; advanced?: boolean };
type BoolItem = { kind: "bool"; key: BoolKey; label: string; help?: string; loosening?: boolean; yesNo?: boolean; note?: string; advanced?: boolean };
type ChoiceItem = { kind: "choice"; key: ChoiceKey; advanced?: boolean };
type TextItem = { kind: "text"; key: TextKey; label: string; help?: string; long?: boolean; short?: boolean; advanced?: boolean };
type WarnItem = { kind: "warn"; advanced?: boolean };
type Item = NumItem | BoolItem | ChoiceItem | TextItem | WarnItem;

const CHOICES: Record<ChoiceKey, { label: string; help: string; options: { value: string; label: string }[]; strict: string;
  /** The contract default (docs/jit-admin.md 7.2), used when the settings document leaves the key out. */
  fallback: string; note?: Record<string, { text: string; warn?: boolean }> }> = {
  native_displayed: {
    label: "UAC prompts where Windows shows only a name (not verified)",
    help: "Windows showed a name and publisher. The location and command line on the prompt come from the program that asked, so which file Windows will start is not known.",
    options: [{ value: "technician", label: "A technician can approve" }, { value: "deny", label: "Deny unless the named file passed every check" }],
    strict: "deny",
    fallback: "technician",
    note: {
      technician: { text: "The technician sees what was checked and what was not. An approval covers any prompt with the same name, publisher, location, and command line until it expires." },
      deny: { text: "This makes sure the blocklist and the scan ran on the named file. It does not stop a program that names one file and starts another." },
    },
  },
  native_unidentified: {
    label: "UAC prompts for an unknown program",
    help: "Nothing on the prompt says which program it is for.",
    options: [{ value: "deny", label: "Deny" }, { value: "technician", label: "A technician can approve" }],
    strict: "deny",
    fallback: "deny",
    note: { technician: { text: "Only a technician with the admin access security permission can approve, after confirming that nothing identifies the program." } },
  },
  native_auto_continue: {
    label: "After approval",
    help: "Only where the device reports that it works, and only when the user chose Yes on that prompt to send the request.",
    options: [{ value: "off", label: "The user chooses Yes again" }, { value: "on", label: "The program starts without a second Yes" }],
    strict: "off",
    fallback: "off",
    note: { on: { text: "With this on, approved work starts on the device without a second Yes: the user already chose Yes when they sent the request, so the program starts as soon as a technician approves it.", warn: true } },
  },
};

type Section = SectionDef & { title?: string; help?: string; adminOnly?: boolean; items?: Item[] };

const SECTIONS: Section[] = [
  {
    id: "requests", label: "Requests and approvals",
    items: [
      { kind: "num", key: "pending_lifetime_s", label: "Unanswered requests expire after", unit: "min", help: "Expiry never grants access. The user can ask again." },
      { kind: "num", key: "redeem_s", label: "An approval must be used within", unit: "min", help: "After approval, the device must start the program or task within this time, or the approval lapses." },
      { kind: "num", key: "request_rate_per_hour", label: "Most requests per user per hour", unit: "n", count: "requests", help: "The device refuses more requests from a user who reached this in the last hour." },
      { kind: "num", key: "denial_cooldown_s", label: "After a denial, refuse the same request for", unit: "min", help: "Applies when the same user asks again for the same file and arguments." },
      { kind: "bool", key: "notify_new_requests", label: "Notify technicians of new requests", help: "Through the alert notification channels (email, Teams, Slack, webhooks)." },
      { kind: "num", key: "evidence_max_age_s", label: "Automatic approval needs file checks newer than", unit: "min", advanced: true, help: "With older checks the request goes to a technician. The device checks the file again before any launch." },
      { kind: "num", key: "pilot_rule_days", label: "A trial rule drafted from a request ends after", unit: "d", advanced: true, help: "Unless someone reviews it and publishes a later revision." },
    ],
  },
  {
    id: "length", label: "How long admin sessions last",
    items: [
      { kind: "num", key: "app_max_s", label: "Longest approval for a program", unit: "min", help: "The longest admin session a technician or a rule can approve for one program. Technician Mode and QR sign-in have their own limits." },
      { kind: "warn" },
      { kind: "num", key: "closure_grace_s", label: "Time to save work when an admin session ends", unit: "s", help: "The program gets this long to close before the device ends it. Ending a session at once skips it." },
    ],
  },
  { id: "checks", label: "Safety limits" },
  {
    id: "techmode", label: "Technician Mode",
    help: "A technician starts a time-limited Technician Mode session in the user's Windows session from the device's Admin access tab, and launches catalog items in it. The user asks for it with the hotkey.",
    items: [
      { kind: "bool", key: "techmode", label: "Allow Technician Mode", loosening: true },
      { kind: "num", key: "techmode_default_s", label: "Default length", unit: "min" },
      { kind: "num", key: "techmode_max_s", label: "Longest length", unit: "min", help: "Renewals never take it past this." },
      { kind: "num", key: "inactivity_s", label: "Pause launches after no input for", unit: "min", help: "With no keyboard or mouse input for this long, starting programs is refused until someone is active again." },
      { kind: "text", key: "techmode_hotkey", label: "Hotkey the user presses to ask", short: true, help: "It only sends a request; it never grants anything." },
      { kind: "bool", key: "techmode_convenience_ok", label: "Allow shared-desktop mode", loosening: true, help: "Lets a technician choose, per session, that anyone at the desktop may launch the session's catalog items without the technician confirming each one." },
      { kind: "num", key: "presence_loss_close_techmode_s", label: "End the Technician Mode session after losing contact with the server for", unit: "s", zeroOff: true, advanced: true, help: "0 keeps it running while the device cannot reach the server." },
    ],
  },
  {
    id: "qr", label: "QR sign-in",
    help: "A technician scans the QR code on the device's sign-in screen with a phone, approves it here, and the device signs in with a temporary administrator account.",
    items: [
      { kind: "bool", key: "qr_login", label: "Allow QR sign-in", loosening: true, note: "Devices also need QR sign-in turned on in their RMM policy." },
      { kind: "num", key: "login_default_s", label: "Default sign-in length", unit: "min" },
      { kind: "num", key: "login_max_s", label: "Longest sign-in length", unit: "min" },
      { kind: "num", key: "qr_challenge_s", label: "QR code valid for", unit: "s", advanced: true },
      { kind: "num", key: "qr_logon_s", label: "Sign in within, after approval", unit: "s", advanced: true, help: "After the technician approves on the phone, the device must complete the sign-in within this time." },
      { kind: "num", key: "presence_loss_close_login_s", label: "End the sign-in after losing contact with the server for", unit: "s", zeroOff: true, advanced: true, help: "0 keeps it running while the device cannot reach the server." },
    ],
  },
  {
    id: "prompts", label: "UAC prompts",
    help: "A standard user's UAC prompt offers \"Request access from IT\" under More choices. After approval, Windows starts the program with a temporary administrator account. Devices also need this turned on in their RMM policy.",
    items: [
      { kind: "choice", key: "native_displayed" },
      { kind: "choice", key: "native_unidentified" },
      { kind: "choice", key: "native_auto_continue" },
      { kind: "bool", key: "native_other_providers", label: "Allow UAC prompt requests on devices with other sign-in add-ons", loosening: true, yesNo: true,
        help: "Remote support tools often install one, even when that feature is not in use. Windows loads it into every UAC prompt, where it could see the temporary administrator's credential. Every add-on must be validly signed and in a folder only administrators can change; otherwise UAC prompt requests stay off on that device.",
        note: "Needs agent 0.1.53 or later. A device follows a change within about 15 minutes." },
      { kind: "num", key: "native_wait_s", label: "Tell the user the request is still waiting after", unit: "s", help: `The prompt stays open, and the user may choose No without losing the request. At most ${NATIVE_WAIT_MAX_S} seconds: Windows closes the prompt about two minutes after the last input.` },
      { kind: "num", key: "native_auth_s", label: "Take back the credential given to Windows after at most", unit: "s", advanced: true, help: "The temporary administrator's credential is closed when it signs in, or at this limit. This does not end work that already started; the end of the admin session does." },
      { kind: "num", key: "native_quiet_s", label: "End the admin session once no program has run for", unit: "s", advanced: true, help: "An admin session from a UAC prompt ends early when the temporary administrator has had no running program this long." },
      { kind: "num", key: "attempt_grant_s", label: "An approval for an open UAC prompt is valid for", unit: "s", advanced: true },
    ],
  },
  {
    id: "messages", label: "Messages users see",
    help: "Plain text in the Admin Access windows on the device. Every window still shows the real company, device, program, kind of access, and expiry; these texts cannot hide a warning or make temporary access look permanent.",
    items: [
      { kind: "text", key: "company_name", label: "Company name" },
      { kind: "text", key: "support_phone", label: "Support phone" },
      { kind: "text", key: "support_email", label: "Support email" },
      { kind: "text", key: "request_text", label: "On the request window", long: true },
      { kind: "text", key: "approved_text", label: "When access is approved", long: true },
      { kind: "text", key: "denied_text", label: "When access is denied", long: true },
    ],
  },
  { id: "virustotal", label: "VirusTotal", adminOnly: true },
  {
    id: "offline", label: "Offline rules", group: "advanced",
    help: "Published automatic-approval rules marked \"Works offline\" let a device approve an exact file without reaching the server.",
    items: [
      { kind: "num", key: "offline_max_policy_age_s", label: "Stop using them when the device's policy is older than", unit: "h" },
      { kind: "num", key: "offline_max_lease_s", label: "Longest admin session from an offline rule", unit: "min" },
    ],
  },
  { id: "builds", label: "Methods off by Windows build", group: "advanced" },
  { id: "keys", label: "Signing keys", group: "advanced", adminOnly: true },
];

/** Old links: "limits" and "general" were the first tab, "mobile" a placeholder, "branding" the texts. */
const LEGACY: Record<string, string> = { general: "requests", limits: "requests", mobile: "requests", guardrails: "checks", branding: "messages" };

/** Which section a settings key belongs to (for the unsaved and needs-a-fix marks). */
const SECTION_OF: Record<string, string> = { warn_before_s: "length", route_overrides: "builds" };
for (const s of SECTIONS) for (const it of s.items ?? []) if (it.kind !== "warn") SECTION_OF[it.key] = s.id;

// Days are stored as days (pilot_rule_days), not seconds.
const factor: Record<Unit, number> = { min: 60, s: 1, h: 3600, d: 1, n: 1 };
const unitWord: Record<Unit, string> = { min: "minutes", s: "seconds", h: "hours", d: "days", n: "" };
const unitShort: Record<Unit, string> = { min: "min", s: "s", h: "h", d: "days", n: "" };
/** The presence-loss range when the server's limits leave it out (0 is off). */
const PRESENCE_LIMIT: SettingLimit = { min: 30, max: 3600, stricter: "lower" };
const toUnit = (s: number | undefined, unit: Unit) => (s === undefined || s === null ? undefined : Math.round((s / factor[unit]) * 100) / 100);
const fmt = (s: number | undefined, it: NumItem) =>
  s === undefined ? "not set" : it.zeroOff && s === 0 ? "off" : `${toUnit(s, it.unit)}${it.unit === "n" ? "" : ` ${unitShort[it.unit]}`}`;

/** Whether `value` is looser than `base` for a limit ("stricter: lower" means a higher number is looser). */
function looser(value: number, base: number, limit?: SettingLimit): boolean {
  if (!limit?.stricter) return false;
  return limit.stricter === "lower" ? value > base : value < base;
}

/** A dotted Windows build, 1 to 4 numeric parts ("26100", "10.0.26200.7840"), as the server parses it. */
const BUILD = /^\d{1,9}(\.\d{1,9}){0,3}$/;
const overrideKey = (o: RouteOverride) => `${o.route}|${o.min_build ?? ""}|${o.max_build ?? ""}`;
const overrideProblem = (o: RouteOverride): string | null =>
  !(ROUTES as readonly string[]).includes(o.route) ? "Choose a method."
    : (o.min_build && !BUILD.test(o.min_build)) || (o.max_build && !BUILD.test(o.max_build)) ? "A build is 1 to 4 numbers separated by dots, such as 26100 or 10.0.26200.7840."
    : null;

/**
 * Route overrides: turn a route off for a range of Windows builds, whatever devices report (D26). The global and
 * client lists add up, so a client sees the global ones read-only. Removing or changing a saved override is an
 * administrator change; anyone who may edit settings can add one.
 */
function RouteOverridesCard({ own, saved, inherited, isAdmin, onChange }: {
  own: RouteOverride[]; saved: RouteOverride[]; inherited: RouteOverride[] | null; isAdmin: boolean; onChange: (list: RouteOverride[]) => void;
}) {
  const savedKeys = new Set(saved.map(overrideKey));
  const edit = (i: number, patch: Partial<RouteOverride>) => onChange(own.map((o, j) => (j === i ? { ...o, ...patch } : o)));
  const text = (v: string) => (v.trim() ? v.trim() : null);
  return (
    <Card title="Methods turned off by Windows build"
      help="A method turned off here is not used on devices whose Windows build is in the range, whatever the devices report. An empty end means no limit on that side. A device whose build is unknown has it off.">
      {inherited && inherited.length > 0 && (
        <div className="mb-3">
          <p className="mb-1 text-[12.5px] text-ink-500">For all clients (this client cannot remove these):</p>
          <ul className="space-y-0.5 text-[13px]">
            {inherited.map((o) => (
              <li key={overrideKey(o)}>
                {routeLabel(o.route)}: builds {o.min_build ?? "any"} to {o.max_build ?? "any"}
                {o.reason && <span className="text-ink-500"> ({o.reason})</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {own.length === 0 ? <p className="text-[13px] text-ink-500">{inherited ? "None for this client." : "None."}</p> : (
        <div className="space-y-2">
          {own.map((o, i) => {
            const locked = !isAdmin && savedKeys.has(overrideKey(o));
            const problem = overrideProblem(o);
            return (
              <div key={i} className="rounded-md border border-ink-200 p-2">
                <div className="flex flex-wrap items-end gap-2">
                  <Field label="Method">
                    <Select className="w-56" value={o.route} disabled={locked} onChange={(e) => edit(i, { route: e.target.value as RouteOverride["route"] })}>
                      {ROUTES.map((r) => <option key={r} value={r}>{routeLabel(r)}</option>)}
                    </Select>
                  </Field>
                  <Field label="From build">
                    <Input className="w-40" value={o.min_build ?? ""} placeholder="Any" maxLength={40} disabled={locked} onChange={(e) => edit(i, { min_build: text(e.target.value) })} />
                  </Field>
                  <Field label="To build">
                    <Input className="w-40" value={o.max_build ?? ""} placeholder="Any" maxLength={40} disabled={locked} onChange={(e) => edit(i, { max_build: text(e.target.value) })} />
                  </Field>
                  <Field label="Why" className="min-w-48 flex-1">
                    <Input value={o.reason ?? ""} maxLength={200} disabled={locked} onChange={(e) => edit(i, { reason: text(e.target.value) })} />
                  </Field>
                  <Button size="sm" variant="ghost" icon={Trash2} disabled={locked} onClick={() => onChange(own.filter((_, j) => j !== i))}
                    title={locked ? "Only an administrator can remove a saved override." : undefined}>Remove</Button>
                </div>
                {problem && <p className="mt-1 text-[12.5px] text-red-700">{problem}</p>}
                {locked && <p className="mt-1 text-[12.5px] text-ink-500">Saved. Only an administrator can change or remove it.</p>}
              </div>
            );
          })}
        </div>
      )}
      <Button className="mt-3" size="sm" icon={Plus} onClick={() => onChange([...own, { route: "native_uac", min_build: null, max_build: null, reason: null }])}>Add</Button>
    </Card>
  );
}

/** "300, 60": the warning times in seconds. Parsed while typing; a value that is not a list of whole seconds is kept as typed and flagged. */
function WarnControl({ id, shown, onChange, onProblem }: {
  id: string; shown: number[] | undefined; onChange: (v: number[] | undefined) => void; onProblem: (bad: boolean) => void;
}) {
  const [text, setText] = useState<string | null>(null);
  return (
    <span className="inline-flex items-center gap-2">
      <Input id={id} className="w-40" value={text ?? shown?.join(", ") ?? ""} placeholder="300, 60"
        onFocus={() => setText(shown?.join(", ") ?? "")}
        onBlur={() => setText(null)}
        onChange={(e) => {
          setText(e.target.value);
          const parts = e.target.value.split(/[,\s]+/).filter(Boolean);
          const nums = parts.map(Number);
          const bad = nums.some((n) => !Number.isInteger(n) || n <= 0);
          onProblem(bad);
          if (!bad) onChange(parts.length ? nums : undefined);
        }} />
      <span className="text-[13px] text-ink-500">seconds before</span>
    </span>
  );
}

export default function Settings() {
  const scope = useScope();
  const { single } = useMode();
  const clientId = single ? null : scope.clientId ?? null;
  const isAdmin = useIsAdmin();
  const canSecurity = useCanEdit(PERM.security);
  const allClients = useAllClients();
  const canEdit = isAdmin || canSecurity;
  const [tabParam, setTab] = useParam("tab", "requests");
  const sections = SECTIONS.filter((s) => !s.adminOnly || isAdmin);
  const wanted = LEGACY[tabParam] ?? tabParam;
  const section = sections.find((s) => s.id === wanted) ?? sections[0]!;
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const settingsQ = useQuery({ queryKey: jitKey("settings", clientId), queryFn: () => jitApi.settings(clientId ? { client_id: clientId } : {}) });
  const guardQ = useQuery({ queryKey: jitKey("guardrails"), queryFn: () => jitApi.guardrails({ limit: 500 }) });
  const vt = useVirusTotalForm(isAdmin);
  const [values, setValues] = useState<Partial<JitSettings>>({});
  const [guard, setGuard] = useState<Partial<Guardrails>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [warnBad, setWarnBad] = useState(false);
  const warnId = useRowId();

  const doc = settingsQ.data;
  const ownGuardRow = guardQ.data?.items.find((g) => (clientId ? g.scope_type === "client" && g.scope_id === clientId : g.scope_type === "global"));
  const globalGuardRow = guardQ.data?.items.find((g) => g.scope_type === "global");

  const savedValues = useMemo<Partial<JitSettings>>(() => (doc ? (clientId ? doc.client : doc.global) ?? {} : {}), [doc, clientId]);
  const savedGuard = useMemo<Partial<Guardrails>>(() => ownGuardRow?.guardrails ?? {}, [ownGuardRow]);
  useEffect(() => {
    if (doc) setValues(savedValues);
  }, [doc, clientId]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (guardQ.data) setGuard(ownGuardRow?.guardrails ?? {});
  }, [guardQ.data]); // eslint-disable-line react-hooks/exhaustive-deps

  const inherit = !!clientId;
  const parentWord = inherit ? "all clients" : "default";
  // What applies when this level sets nothing: the defaults with the global values on top (for a client), or the defaults.
  const parent = useMemo<Partial<JitSettings>>(() => (doc ? (clientId ? { ...doc.defaults, ...doc.global } : doc.defaults) : {}), [doc, clientId]);
  // For a client: what all clients have in effect. For all clients: the built-in defaults.
  const parentGuard = useMemo<Partial<Guardrails>>(
    () => (guardQ.data ? (clientId ? combineGuardrails(guardQ.data.defaults, globalGuardRow?.guardrails, []) : guardQ.data.defaults) : {}),
    [guardQ.data, globalGuardRow, clientId],
  );
  // Non-administrators may only tighten relative to the global values.
  const base = useMemo<Partial<JitSettings>>(() => (doc ? { ...doc.defaults, ...doc.global } : {}), [doc]);

  const set = (patch: Partial<JitSettings>) => setValues((v) => {
    const next = { ...v, ...patch };
    for (const k of Object.keys(patch) as (keyof JitSettings)[]) if (patch[k] === undefined) delete next[k];
    return next;
  });
  const reset = (key: keyof JitSettings) => set({ [key]: undefined } as Partial<JitSettings>);

  // ---- problems, per key: out of range, or looser than all clients for a non-administrator.
  const numProblem = (it: NumItem): string | null => {
    const own = values[it.key] as number | undefined;
    if (own === undefined) return null;
    const limit = doc?.limits[it.key] ?? (it.zeroOff ? PRESENCE_LIMIT : undefined);
    if (!Number.isFinite(own)) return "Enter a number.";
    if (limit && !(it.zeroOff && own === 0) && (own < limit.min || own > limit.max)) return `Allowed: ${rangeText(it, limit)}.`;
    const b = base[it.key] as number | undefined;
    const loose = !isAdmin && b !== undefined && (it.zeroOff ? own !== b && (own === 0 || (b !== 0 && own > b)) : looser(own, b, limit));
    return loose ? "Less strict than the value for all clients: only an administrator can set that." : null;
  };
  const rangeText = (it: NumItem, limit: SettingLimit) =>
    `${it.zeroOff ? "0 (off), or " : ""}${toUnit(limit.min, it.unit)} to ${toUnit(limit.max, it.unit)}${it.unit === "n" ? "" : ` ${unitWord[it.unit]}`}`;
  const boolProblem = (it: BoolItem): string | null =>
    !isAdmin && it.loosening && values[it.key] === true && !base[it.key] ? "Only an administrator can turn this on." : null;
  const choiceProblem = (key: ChoiceKey): string | null => {
    const c = CHOICES[key];
    const own = values[key] as string | undefined;
    return !isAdmin && own !== undefined && own !== c.strict && ((base[key] as string | undefined) ?? c.fallback) === c.strict
      ? "Less strict than the value for all clients: only an administrator can set that." : null;
  };
  const ownOverrides = values.route_overrides ?? [];
  const invalid = new Set<string>();
  for (const s of SECTIONS) for (const it of s.items ?? []) {
    if ((it.kind === "num" && numProblem(it)) || (it.kind === "bool" && boolProblem(it)) || (it.kind === "choice" && choiceProblem(it.key))) invalid.add(s.id);
  }
  if (warnBad) invalid.add("length");
  if (ownOverrides.some((o) => overrideProblem(o) !== null)) invalid.add("builds");
  if (isAdmin && vt.dirty && !vt.valid) invalid.add("virustotal");

  // ---- what changed, and what may be saved.
  const changedKeys = useMemo(() => {
    const keys = new Set([...Object.keys(values), ...Object.keys(savedValues)]) as Set<keyof JitSettings>;
    return [...keys].filter((k) => !isJsonEqual(values[k], savedValues[k]));
  }, [values, savedValues]);
  const guardDirty = !isJsonEqual(guard, savedGuard);
  // The values for all clients need access to all clients (the server refuses the others).
  const canSaveSettings = canEdit && (!!clientId || allClients);
  const canSaveGuard = canSecurity && (!!clientId || allClients);
  const dirty = new Set<string>();
  if (canSaveSettings) for (const k of changedKeys) dirty.add(SECTION_OF[k] ?? "requests");
  if (canSaveGuard && guardDirty) dirty.add("checks");
  if (isAdmin && vt.dirty) dirty.add("virustotal");
  const sectionName = (id: string) => sections.find((s) => s.id === id)?.label ?? id;

  // Leaving the page with unsaved changes asks first (a reload or closing the tab).
  useEffect(() => {
    if (!dirty.size) return;
    const warn = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty.size]);

  // Saves every section with changes: the settings (only the keys that changed; a key reset to inherit is sent as
  // null, which the server removes), the guardrails, and VirusTotal. Says exactly what was saved.
  const save = async () => {
    setBusy(true);
    setError(null);
    const done: string[] = [];
    try {
      if (canSaveSettings && changedKeys.length) {
        const body: Record<string, unknown> = {};
        for (const k of changedKeys) body[k] = values[k] === undefined ? null : values[k];
        await jitApi.saveSettings(clientId, body as Partial<JitSettings>);
        done.push("settings");
      }
      if (canSaveGuard && guardDirty) {
        await jitApi.saveGuardrails({ scope_type: clientId ? "client" : "global", scope_id: clientId, guardrails: guard });
        done.push("guardrails");
      }
      if (isAdmin && vt.dirty) {
        await vt.save();
        done.push("VirusTotal");
      }
      if (done.length) toast(`Saved ${done.join(", ")}. Devices get the change with their next policy.`);
    } catch (e) {
      setError(new Error(done.length ? `Saved ${done.join(", ")}, but the rest failed: ${errorMessage(e)}` : errorMessage(e)));
    } finally {
      if (done.length) invalidate("jit");
      setBusy(false);
    }
  };
  const discard = () => {
    setValues(savedValues);
    setGuard(savedGuard);
    setWarnBad(false);
    vt.discard();
    setError(null);
  };

  // ---- rows
  const numRow = (it: NumItem) => {
    const own = values[it.key] as number | undefined;
    const inherited = parent[it.key] as number | undefined;
    const limit = doc?.limits[it.key] ?? (it.zeroOff ? PRESENCE_LIMIT : undefined);
    const id = `jit-${it.key}`;
    return (
      <SettingRow key={it.key} htmlFor={id} label={it.label} help={it.help} error={numProblem(it)}
        hint={limit ? <span className="hidden group-focus-within/row:inline">Allowed: {rangeText(it, limit)}.</span> : undefined}>
        <NumberControl id={id} shown={toUnit(own ?? inherited, it.unit)} unit={it.unit === "n" ? it.count ?? "" : unitWord[it.unit]}
          min={limit ? toUnit(limit.min, it.unit) : 0} max={limit ? toUnit(limit.max, it.unit) : undefined}
          onChange={(v) => set({ [it.key]: v === undefined ? undefined : Math.round(v * factor[it.unit]) } as Partial<JitSettings>)} />
        <Source isSet={own !== undefined} parentWord={parentWord} parentShown={fmt(inherited, it)} onReset={() => reset(it.key)} />
      </SettingRow>
    );
  };
  const boolRow = (it: BoolItem) => {
    const own = values[it.key] as boolean | undefined;
    const inherited = !!parent[it.key];
    return (
      <SettingRow key={it.key} label={it.label} help={it.help} error={boolProblem(it)} note={it.note ? <RowNote>{it.note}</RowNote> : undefined}>
        <SwitchControl label={it.label} checked={own ?? inherited} yesNo={it.yesNo} onChange={(v) => set({ [it.key]: v } as Partial<JitSettings>)} />
        <Source isSet={own !== undefined} parentWord={parentWord} parentShown={it.yesNo ? (inherited ? "Yes" : "No") : inherited ? "on" : "off"} onReset={() => reset(it.key)} />
      </SettingRow>
    );
  };
  const choiceRow = (it: ChoiceItem) => {
    const c = CHOICES[it.key];
    const own = values[it.key] as string | undefined;
    const inherited = (parent[it.key] as string | undefined) ?? c.fallback;
    const effective = own ?? inherited;
    const note = c.note?.[effective];
    const id = `jit-${it.key}`;
    return (
      <SettingRow key={it.key} htmlFor={id} label={c.label} help={c.help} error={choiceProblem(it.key)} note={note ? <RowNote tone={note.warn ? "warn" : "plain"}>{note.text}</RowNote> : undefined}>
        <ChoiceControl id={id} wide value={effective} options={c.options} onChange={(v) => set({ [it.key]: v } as Partial<JitSettings>)} />
        <Source isSet={own !== undefined} parentWord={parentWord} onReset={() => reset(it.key)}
          parentShown={c.options.find((o) => o.value === inherited)?.label ?? inherited} />
      </SettingRow>
    );
  };
  const textRow = (it: TextItem) => {
    const own = values[it.key] as string | undefined;
    const inherited = parent[it.key] as string | undefined;
    const id = `jit-${it.key}`;
    return (
      <SettingRow key={it.key} htmlFor={id} label={it.label} help={it.help}>
        <TextControl id={id} shown={own ?? inherited} long={it.long} short={it.short} maxLength={it.long ? 500 : it.key === "techmode_hotkey" ? 40 : 200}
          placeholder={it.key === "company_name" ? "The client's name" : undefined} onChange={(v) => set({ [it.key]: v } as Partial<JitSettings>)} />
        <Source isSet={own !== undefined} parentWord={parentWord} onReset={() => reset(it.key)}
          parentShown={inherited ? (inherited.length > 24 ? `"${inherited.slice(0, 24)}..."` : `"${inherited}"`) : it.key === "company_name" ? "the client's name" : "empty"} />
      </SettingRow>
    );
  };
  const warnRow = () => {
    const own = values.warn_before_s;
    const inherited = parent.warn_before_s;
    return (
      <SettingRow key="warn" htmlFor={warnId} label="Warn the user before the admin session ends" error={warnBad ? "Whole seconds, separated by commas, such as 300, 60." : undefined}
        hint={<span className="hidden group-focus-within/row:inline">Seconds before the end, separated by commas.</span>}>
        <WarnControl id={warnId} shown={own ?? inherited} onChange={(v) => set({ warn_before_s: v })} onProblem={setWarnBad} />
        <Source isSet={own !== undefined} parentWord={parentWord} parentShown={inherited?.length ? `${inherited.join(", ")} s` : "none"}
          onReset={() => { setWarnBad(false); reset("warn_before_s"); }} />
      </SettingRow>
    );
  };
  const row = (it: Item): ReactNode =>
    it.kind === "num" ? numRow(it) : it.kind === "bool" ? boolRow(it) : it.kind === "choice" ? choiceRow(it) : it.kind === "text" ? textRow(it) : warnRow();

  const itemsCard = (s: Section) => {
    const items = s.items ?? [];
    const main = items.filter((it) => !it.advanced);
    const adv = items.filter((it) => it.advanced);
    const advSet = adv.filter((it) => it.kind !== "warn" && values[it.key] !== undefined).length;
    return (
      <Card title={s.label} help={s.help}>
        {main.map(row)}
        {adv.length > 0 && <Advanced setCount={advSet}>{adv.map(row)}</Advanced>}
      </Card>
    );
  };

  // ---- the page
  const isFormSection = section.id !== "keys" && section.id !== "virustotal";
  const canSaveHere = section.id === "checks" ? canSaveGuard : section.id === "virustotal" ? isAdmin : section.id === "keys" ? isAdmin : canSaveSettings;
  const loading = settingsQ.isLoading || guardQ.isLoading;
  const loadError = settingsQ.error || guardQ.error;
  const blocked = [...dirty].some((id) => invalid.has(id));
  const globalOnly = section.id === "virustotal" || section.id === "keys";

  let body: ReactNode;
  if (section.id === "keys") body = <SigningKeysCard />;
  else if (section.id === "virustotal") body = <VirusTotalFields vt={vt} />;
  else if (loading) body = <Loading />;
  else if (loadError) body = <ErrorNote error={loadError} />;
  else if (!doc) body = null;
  else if (section.id === "checks") {
    body = guardQ.data && (
      <>
        <Card title={clientId ? "Safety limits for this client" : "Safety limits for all clients"}
          help={clientId
            ? "Restrictions checked before any rule. A client can only add restrictions to the ones for all clients."
            : "Restrictions checked before any rule. Clients, device folders, and devices can add restrictions; they never loosen these."}>
          {GUARDRAILS.map((g) => (
            <GuardrailSetting key={g.key} g={g} level={inherit ? "narrower" : "global"} parentWord={parentWord} own={guard[g.key]} parent={parentGuard[g.key]}
              onChange={(v) => setGuard((x) => {
                const next = { ...x, [g.key]: v };
                if (v === undefined) delete next[g.key];
                return next;
              })} />
          ))}
        </Card>
        <GuardrailOverridesCard doc={guardQ.data} clientId={clientId} />
      </>
    );
  } else if (section.id === "builds") {
    body = (
      <RouteOverridesCard own={ownOverrides} saved={savedValues.route_overrides ?? []} isAdmin={isAdmin}
        inherited={clientId ? doc.global.route_overrides ?? [] : null}
        onChange={(list) => set({ route_overrides: list.length || savedValues.route_overrides ? list : undefined })} />
    );
  } else body = itemsCard(section);

  return (
    <>
      <PageHeader
        icon={SettingsIcon}
        title="Admin access settings"
        subtitle={<><ScopeNote />{globalOnly ? <span>Applies to every client.</span> : clientId ? <span>Values for this client. Anything not set here comes from all clients.</span> : <span>Values for all clients. A client can override them.</span>}</>}
      />
      <JitNav />
      <div className="grid gap-x-6 xl:grid-cols-[15rem_minmax(0,1fr)]">
        <div className="xl:sticky xl:top-4 xl:self-start">
          <SectionNav sections={sections} value={section.id} onChange={setTab} dirty={dirty} invalid={invalid} />
        </div>
        <div className="min-w-0">
          {isFormSection && !canSaveHere && (
            <p className="mb-3 text-[13px] text-ink-500">
              {section.id === "checks" ? "Changing safety limits needs the admin access security permission" : "Changing these settings needs an administrator or the admin access security permission"}
              {canEdit && !clientId && !allClients ? ", and access to all clients." : "."}
            </p>
          )}
          {canSaveHere && !isAdmin && isFormSection && section.id !== "checks" && (
            <p className="mb-3 text-[13px] text-ink-500">You can make these values stricter than the values for all clients. Loosening them is an administrator change.</p>
          )}
          <fieldset disabled={!canSaveHere && section.id !== "keys"} className="min-w-0">
            {body}
          </fieldset>
          {dirty.size > 0 && (
            <div className="sticky bottom-0 z-10 mt-4 flex flex-wrap items-center justify-end gap-x-3 gap-y-2 rounded-xl border border-ink-200 bg-white/95 px-4 py-3 shadow-card backdrop-blur">
              <ErrorNote error={error} className="w-full" />
              <span className="mr-auto text-[13px] text-ink-700">
                {blocked
                  ? <span className="text-red-700">Fix the marked values first: {[...dirty].filter((id) => invalid.has(id)).map(sectionName).join(", ")}.</span>
                  : <>Unsaved changes: {[...dirty].map(sectionName).join(", ")}.</>}
              </span>
              <Button variant="ghost" disabled={busy} onClick={discard}>Discard</Button>
              <Button variant="primary" icon={Save} loading={busy} disabled={blocked} onClick={save}>Save changes</Button>
            </div>
          )}
          {dirty.size === 0 && <ErrorNote error={error} className="mt-3" />}
        </div>
      </div>
    </>
  );
}
