// Rule editor: every field a rule records (design 8.4), the simulation of what it would change, and the review flow.
// Exact digests and exact arguments are the defaults; anything broader is marked. The author cannot approve their own rule.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Archive, ArrowLeft, Check, FlaskConical, ListChecks, Monitor, Save, Send, Upload, UserCheck } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router";
import { LookupSelect, TagsInput } from "@/components/form";
import { Badge, Button, Card, Checkbox, cx, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, PageHeader, Select, Textarea, useFeedback } from "@/components/ui";
import { api, ApiError, errorMessage, type List } from "@/lib/api";
import { dateInput, fmtDate, fmtDateTime, plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useMode, useScope, useUser } from "@/lib/scope";
import { DevicePickerDialog, deviceLabel } from "@/pages/automation/DevicePicker";
import { UserSelect, useTechnicians } from "@/pages/psa/pickers";
import { DeviceLink } from "@/pages/rmm/parts";
import { FolderIndex, FolderSelect, useFolders } from "@/pages/rmm/folders";
import { isStale, jitApi, withGlobal, jitKey, PERM, secondsToMinutes, type CatalogItem, type NamedItem, type Rule, type RuleAction, type RuleDetail, type ScopeType, type Simulation, type SourceRequest } from "./api";
import { ItemContent } from "./itemContent";
import { DigestReputation } from "./reputation";
import { ACTIONS, actionLabel, forceState, isAutomatic, MATCHES, matchStrength, scopeText, type MatchStrength } from "./ruleParts";
import { Advanced } from "./settingsParts";
import { CATEGORIES, CATEGORY_LABELS, categoryOf, TYPE_LABELS, typeOf } from "./catalogParts";
import { MultiCombobox, type ComboOption } from "@/components/MultiCombobox";
import { hasHiddenChars, kindLabel, PlainText, reasonLabel, RuleStateBadge, SCOPE_LABELS, sentence, useAllClients, When } from "./shared";
import type { Route } from "./contract";
import { NATIVE_AUTOMATIC, NATIVE_RULE_NOTE, ROUTE_LABELS, routeLabel } from "./native";

const HEX64 = /^[0-9a-f]{64}$/;
const HEX40 = /^[0-9a-f]{40}$/;
const SID = /^S-1-\d+(-\d+)+$/i;
const OFFLINE_MAX_S = 1800;

/**
 * The routes each kind of rule may cover (docs/api/jit.md, Rules), and the routes a new rule of the kind starts with.
 * The native route is never a default, only an editor adds it.
 */
const KIND_ROUTES: Record<Rule["kind"], { allowed: Route[]; default: Route[] }> = {
  app: { allowed: ["managed_launch", "native_uac"], default: ["managed_launch"] },
  techmode_launch: { allowed: ["managed_launch"], default: ["managed_launch"] },
  task: { allowed: ["fixed_task"], default: ["fixed_task"] },
};
const ROUTE_HINTS: Partial<Record<Route, string>> = {
  managed_launch: "Admin Access checks the file and starts it itself.",
  native_uac: "The user chose Request access from IT on a UAC prompt; Windows starts the program.",
  fixed_task: "A fixed operation that Admin Access runs.",
};
/** The routes a rule covers, limited to what its kind allows. A rule without `routes` covers none (fail closed). */
const routesFor = (kind: Rule["kind"], routes: Route[] | null | undefined): Route[] =>
  (routes ?? []).filter((x) => KIND_ROUTES[kind].allowed.includes(x));
/** A trial rule (pilot) whose trial ended is out of force until a later revision is approved and published. */
const pilotEnded = (until: string | null | undefined) => !!until && new Date(until).getTime() <= Date.now();

export function blankRule(clientId?: number): Rule {
  return {
    name: "", purpose: "", owner_id: null,
    scope_type: clientId ? "client" : "global", scope_id: clientId ?? null,
    kind: "app", routes: ["managed_launch"], match: { sha256: [], signer_subject: [], signer_thumbprint: [], item_ids: [], arguments_exact: "" },
    requester_sids: [], privilege_mode: "elevated_app", action: "support_approval", child_policy: "none",
    require_scan: true, require_strict_descendants: false, offline: false, max_seconds: 900, persistence: "none",
    effective_from: null, effective_until: null, review_date: null, overrides_rule_id: null, rollout_ring: "all", user_message: "",
  };
}

/**
 * Start and end dates: the form edits a calendar day; the server takes RFC 3339. A day means the start of that day in
 * this browser's time zone, sent as UTC, and a timestamp from the server shows as its local calendar day.
 */
export function dayToRfc3339(day: string | null): string | null {
  if (!day) return null;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return day;
  const d = new Date(`${day}T00:00:00`);
  return isNaN(d.getTime()) ? null : d.toISOString();
}

export function rfc3339ToDay(v: string | null | undefined): string | null {
  if (!v) return null;
  if (/^\d{4}-\d{2}-\d{2}$/.test(v)) return v;
  const d = new Date(v);
  if (isNaN(d.getTime())) return null;
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
}

/** A rule body with every list present, whatever the server left out. */
function normalize(r: Partial<Rule> | null | undefined): Rule {
  const b = blankRule();
  const m: Partial<Rule["match"]> = r?.match ?? {};
  return {
    ...b, ...r,
    match: {
      sha256: m.sha256 ?? [], signer_subject: m.signer_subject ?? [], signer_thumbprint: m.signer_thumbprint ?? [], item_ids: m.item_ids ?? [],
      arguments_exact: m.arguments_exact === undefined ? "" : m.arguments_exact,
      path: typeof m.path === "string" && m.path ? m.path : null,
    },
    requester_sids: r?.requester_sids ?? [],
    routes: routesFor((r?.kind ?? b.kind) as Rule["kind"], r?.routes),
    effective_from: rfc3339ToDay(r?.effective_from),
    effective_until: rfc3339ToDay(r?.effective_until),
  } as Rule;
}

const automatic = (a: RuleAction) => isAutomatic(a);
/** Deny and security review restrict; they take SHA-1 thumbprints and never a path (D29). */
const restricting = (a: RuleAction) => a === "deny" || a === "security_review";

/**
 * Why a rule path is not an exact full path, as the server refuses it after normalizing: a drive-letter path, no
 * wildcards, no `.` or `..` components. Null when it is acceptable.
 */
export function pathProblem(p: string): string | null {
  if (!/^[A-Za-z]:[\\/]/.test(p)) return "The path must be a full path that starts with a drive letter, such as C:\\Program Files\\Vendor\\tool.exe.";
  if (/[*?]/.test(p)) return "The path cannot contain * or ?: it is compared exactly.";
  if (p.split(/[\\/]/).some((s) => s === "." || s === "..")) return "The path cannot contain . or .. folders. Give the file's full path.";
  if (p.length > 1024) return "The path is too long.";
  return null;
}

/** Problems that block saving (errors) and choices the author should look at twice (warnings). */
function check(r: Rule, strength: MatchStrength): { errors: string[]; warnings: string[] } {
  const errors: string[] = [];
  const warnings: string[] = [];
  const m = r.match;
  if (!r.name.trim()) errors.push("Give the rule a name.");
  if (!r.purpose.trim()) errors.push("Say what the rule is for (purpose).");
  if (r.scope_type !== "global" && !r.scope_id) errors.push(`Choose the ${SCOPE_LABELS[r.scope_type].toLowerCase()} the rule applies to.`);
  const routes = r.routes ?? [];
  if (!routes.length) errors.push("Choose at least one method the rule covers.");
  const path = m.path?.trim() || null;
  if (path && restricting(r.action)) errors.push(`${ACTIONS[r.action].label} rules cannot name a file path: they apply to the program wherever it is.`);
  else if (path) {
    const problem = pathProblem(path);
    if (problem) errors.push(problem);
  }
  if (routes.includes("native_uac") && automatic(r.action) && !path) {
    errors.push(`${ACTIONS[r.action].label} for ${ROUTE_LABELS.native_uac} requests must name the file's exact path, with its SHA-256 digest and exact arguments.`);
  }
  if (routes.includes("native_uac") && automatic(r.action)) {
    warnings.push(`This rule does not approve ${ROUTE_LABELS.native_uac} requests by itself: a technician decides each one. ${NATIVE_AUTOMATIC.reason}`);
  }
  const badSid = r.requester_sids.filter((s) => !SID.test(s));
  if (badSid.length) errors.push(`These are not Windows SIDs: ${badSid.join(", ")}.`);
  if (strength === "catalog") {
    if (!m.item_ids.length) errors.push("Choose at least one catalog item.");
  } else if (strength === "exact_digest") {
    if (!m.sha256.length) errors.push("Add at least one SHA-256 digest.");
    if (m.sha256.some((h) => !HEX64.test(h))) errors.push("Each digest must be 64 hexadecimal characters.");
  } else {
    if (!m.signer_subject.length && !m.signer_thumbprint.length) errors.push("Enter the publisher (signer subject or thumbprint).");
    // SHA-1 thumbprints only where the rule cannot approve: deny and security review (D29).
    if (restricting(r.action)) {
      if (m.signer_thumbprint.some((h) => !HEX40.test(h) && !HEX64.test(h))) errors.push("A thumbprint is 40 (SHA-1) or 64 (SHA-256) hexadecimal characters.");
    } else if (m.signer_thumbprint.some((h) => !HEX64.test(h))) {
      errors.push("A rule that can approve takes SHA-256 thumbprints only: 64 hexadecimal characters.");
    }
    warnings.push(`${MATCHES.publisher.label}: ${MATCHES.publisher.hint}`);
  }
  if (automatic(r.action)) {
    const exact = (strength === "exact_digest" && m.arguments_exact !== null) || (strength === "catalog" && m.item_ids.length > 0);
    if (!exact) errors.push(`${ACTIONS[r.action].label} needs an exact match: SHA-256 digests with exact arguments (or none), or catalog items.`);
    if (!r.review_date) warnings.push(`${ACTIONS[r.action].label} without a review date stays in force until someone archives it.`);
    if (r.scope_type !== "device") warnings.push("Automatic approval for more than one device needs a second person with publish rights.");
  }
  if (strength !== "catalog" && m.arguments_exact === null) warnings.push("Any arguments: the program may be started with arguments that change what it does.");
  if (r.offline) {
    if (r.action !== "auto_approve") errors.push("Only automatic-approval rules can work offline.");
    if (strength === "publisher") errors.push("Offline rules need an exact match.");
    if (r.max_seconds > OFFLINE_MAX_S) errors.push(`Offline access lasts at most ${OFFLINE_MAX_S / 60} minutes.`);
    if ((r.routes ?? []).includes("native_uac")) errors.push(`Offline rules cannot cover ${ROUTE_LABELS.native_uac}s: a technician decides each one.`);
  }
  if (r.max_seconds !== 0 && !(r.max_seconds >= 60 && r.max_seconds <= 3600)) errors.push("Maximum duration must be between 1 and 60 minutes, or empty for the client's maximum.");
  if (r.offline && r.max_seconds === 0) errors.push(`Offline rules need a maximum duration of at most ${OFFLINE_MAX_S / 60} minutes.`);
  if (r.effective_from && r.effective_until && r.effective_until < r.effective_from) errors.push("The end date is before the start date.");
  if (r.require_strict_descendants) warnings.push("Strict control of child programs is not available in this build, so every request this rule matches is denied.");
  if (r.persistence === "allowed") warnings.push("Allowing persistent changes lets the program install services, tasks, or accounts that outlast the admin session.");
  return { errors, warnings };
}

/** Which routes the rule covers. The native route is opt-in and brings its note and, for automatic rules, the reason it is technician only. */
function RoutesField({ rule, disabled, onChange }: { rule: Rule; disabled: boolean; onChange: (v: Route[]) => void }) {
  const routes = rule.routes ?? [];
  const allowed = KIND_ROUTES[rule.kind].allowed;
  const native = routes.includes("native_uac");
  return (
    <div>
      <p className="mb-1.5 text-[13px] font-medium text-ink-700">How it is started<span className="ml-0.5 text-brand-600">*</span>
        <HelpTip>The methods this rule covers. A rule applies only to the methods it lists; no rule covers UAC prompts until an editor adds them.</HelpTip>
      </p>
      <div className="space-y-1.5">
        {allowed.map((x) => (
          <div key={x}>
            <Checkbox checked={routes.includes(x)} disabled={disabled || (allowed.length === 1 && routes.includes(x))}
              onChange={(v) => onChange(v ? [...routes.filter((y) => y !== x), x] : routes.filter((y) => y !== x))}
              label={ROUTE_LABELS[x]} help={ROUTE_HINTS[x]} />
          </div>
        ))}
      </div>
      {native && (
        <div className="mt-2 space-y-1.5 rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[13px] text-sky-900">
          <p>{NATIVE_RULE_NOTE}</p>
          {automatic(rule.action) && (
            <p className="flex items-start gap-1.5 text-amber-900">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
              <span><strong className="font-semibold">A technician decides every UAC prompt.</strong> {NATIVE_AUTOMATIC.reason}</span>
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function Section({ title, children, help }: { title: string; children: ReactNode; help?: ReactNode }) {
  return (
    <fieldset className="min-w-0 space-y-3 border-b border-ink-100 pb-5 last:border-0 last:pb-0">
      <legend className="mb-1 flex items-center gap-1.5 text-[15px] font-semibold text-ink-900">{title}{help && <HelpTip>{help}</HelpTip>}</legend>
      {children}
    </fieldset>
  );
}

/** The device name for a device scope (the rule only stores the id). */
function useDeviceName(id: number | null, enabled: boolean) {
  return useQuery({
    queryKey: ["rmm-device", id, "name"],
    queryFn: () => api.get<{ hostname: string; display_name: string | null; client_id: number }>(`/rmm/devices/${id}`),
    enabled: enabled && !!id,
    staleTime: 60_000,
    retry: false,
  });
}

function ScopePicker({ rule, clientId, setClientId, set, disabled, locked, savedScope }: {
  rule: Rule; clientId: number | null; setClientId: (v: number | null) => void; set: (patch: Partial<Rule>) => void; disabled: boolean;
  /** A saved rule cannot move to another client. */ locked: boolean;
  /** A saved rule stays global or stays within its client. */ savedScope?: ScopeType;
}) {
  const savedGlobal = savedScope === "global";
  const allClients = useAllClients();
  const { single, companyId } = useMode();
  const [picking, setPicking] = useState(false);
  const cid = clientId ?? (single ? companyId ?? null : null);
  const folders = useFolders(cid, rule.scope_type === "folder" && !!cid);
  const index = useMemo(() => new FolderIndex(folders.data?.items ?? []), [folders.data]);
  const dev = useDeviceName(rule.scope_id, rule.scope_type === "device");
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <Field label="Applies to">
        <Select
          value={rule.scope_type}
          disabled={disabled}
          onChange={(e) => {
            const t = e.target.value as ScopeType;
            set({ scope_type: t, scope_id: t === "client" ? cid : null });
          }}
        >
          {!single && <option value="global" disabled={(!!savedScope && !savedGlobal) || !allClients}>All clients{allClients ? "" : " (needs access to all clients)"}</option>}
          <option value="client" disabled={savedGlobal}>{single ? "The whole company" : "One client"}</option>
          <option value="folder" disabled={savedGlobal}>A device folder (site)</option>
          <option value="device" disabled={savedGlobal}>One device</option>
        </Select>
      </Field>
      {rule.scope_type !== "global" && !single && (
        <Field label="Client" required hint={locked ? "A saved rule cannot move to another client." : undefined}>
          {locked && cid ? (
            <LookupSelect lookup={{ path: "/clients" }} value={cid} onChange={() => undefined} />
          ) : (
            <LookupSelect
              lookup={{ path: "/clients" }}
              value={cid}
              placeholder="Choose a client"
              onChange={(v) => { setClientId(v); set({ scope_id: rule.scope_type === "client" ? v : null }); }}
            />
          )}
        </Field>
      )}
      {rule.scope_type === "folder" && cid && (
        <Field label="Folder" required>
          <FolderSelect folders={index} clientId={cid} value={rule.scope_id ? String(rule.scope_id) : ""} allowEmpty emptyLabel="Choose a folder" disabled={disabled}
            onChange={(v) => set({ scope_id: v ? Number(v) : null })} />
        </Field>
      )}
      {rule.scope_type === "device" && (
        <Field label="Device" required>
          <div className="flex items-center gap-2">
            {rule.scope_id ? <DeviceLink id={rule.scope_id} clientId={cid} name={dev.data ? deviceLabel(dev.data) : `Device ${rule.scope_id}`} tab="admin-access" /> : <span className="text-[13px] text-ink-500">None chosen</span>}
            {!disabled && <Button size="sm" icon={Monitor} onClick={() => setPicking(true)}>{rule.scope_id ? "Change" : "Choose"}</Button>}
          </div>
        </Field>
      )}
      <DevicePickerDialog
        open={picking}
        onClose={() => setPicking(false)}
        title="Choose the device"
        clientId={cid ?? undefined}
        onPick={([d]) => {
          setPicking(false);
          if (d) {
            if (!locked) setClientId(d.client_id);
            set({ scope_id: d.id });
          }
        }}
      />
    </div>
  );
}

/**
 * "Created from request #123": fills the rule's user and device from that request in one click. It only adds: SIDs
 * already listed stay, and the change is an ordinary edit (undo by editing, or leave without saving).
 */
function SourceRequestFill({ src, rule, savedScope, lockedClient, onFill }: {
  src: SourceRequest; rule: Rule; savedScope?: ScopeType; lockedClient: number | null;
  onFill: (patch: Partial<Rule>) => void;
}) {
  const scope = useScope();
  const [done, setDone] = useState<string | null>(null);
  const hasSid = rule.requester_sids.some((s) => s.toUpperCase() === src.requester_sid.toUpperCase());
  const onDevice = rule.scope_type === "device" && rule.scope_id === src.device_id;
  // A saved rule keeps its client and stays global or per client.
  const blocked = savedScope === "global" ? "This rule applies to every client, so it cannot be narrowed to one device."
    : lockedClient !== null && lockedClient !== src.client_id ? "The request's device belongs to another client than this rule."
    : null;
  const matches = hasSid && onDevice;

  const fill = () => {
    const changes: string[] = [];
    const patch: Partial<Rule> = {};
    if (!hasSid) {
      patch.requester_sids = [...rule.requester_sids, src.requester_sid];
      changes.push(`added the user ${src.requester_name} (${src.requester_sid})`);
    }
    if (!onDevice) {
      patch.scope_type = "device";
      patch.scope_id = src.device_id;
      const before = rule.scope_type === "device" ? (rule.scope_id ? `device #${rule.scope_id}` : "no device chosen") : SCOPE_LABELS[rule.scope_type].toLowerCase();
      changes.push(`set the scope to the device ${src.device_name} (it was ${before})`);
    }
    onFill(patch);
    setDone(`Filled from request #${src.id}: ${changes.join(" and ")}. Save the draft to keep it, or change the fields back.`);
  };

  return (
    <div className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-2.5 text-[13px] text-sky-950">
      <p>
        Created from <Link className="font-medium underline underline-offset-2" to={scope.forClient(src.client_id, `/jit/requests/${src.id}`)}>request #{src.id}</Link>:{" "}
        <PlainText value={src.requester_name} /> (<span className="font-mono text-[12px] break-all">{src.requester_sid}</span>) on <PlainText value={src.device_name} />
      </p>
      <div className="mt-1.5 flex flex-wrap items-center gap-2">
        <Button size="sm" icon={UserCheck} disabled={matches || !!blocked} onClick={fill}>Fill user and device from request #{src.id}</Button>
        {matches && <span className="text-[12.5px] text-sky-900">The rule already names this user and device.</span>}
        {!matches && blocked && <span className="text-[12.5px] text-sky-900">{blocked}</span>}
      </div>
      {done && <p role="status" className="mt-1.5 text-[12.5px] font-medium text-sky-900">{done}</p>}
    </div>
  );
}

/**
 * The rule's catalog items: search by title, type, path, digest, or item ID, narrowed by category. Each selected chip
 * expands to the item's content; for a saved rule the server's copy (named_items) is what reviewers approve.
 */
function CatalogItemPicker({ items, named, value, onChange, disabled }: {
  items: CatalogItem[]; named: NamedItem[]; value: string[]; onChange: (v: string[]) => void; disabled: boolean;
}) {
  const [category, setCategory] = useState("");
  const options: ComboOption[] = items
    .filter((c) => !category || categoryOf(c) === category)
    .sort((a, b) => CATEGORIES.findIndex((x) => x.id === categoryOf(a)) - CATEGORIES.findIndex((x) => x.id === categoryOf(b)) || a.title.localeCompare(b.title))
    .map((c) => ({
      value: c.item_id,
      label: c.title,
      group: CATEGORY_LABELS[categoryOf(c)],
      detail: [TYPE_LABELS[typeOf(c)] ?? c.adapter, c.item_id, c.client_id === null ? "every client" : c.client_name, c.enabled ? "" : "disabled"].filter(Boolean).join(" · "),
      keywords: [c.adapter, typeof c.allowed?.path === "string" ? c.allowed.path : "", typeof c.allowed?.sha256 === "string" ? c.allowed.sha256 : ""].join(" "),
    }));
  const titles = new Map([...named.map((n) => [String(n.id), n.title] as const), ...items.map((c) => [c.item_id, c.title] as const)]);
  const byId = new Map<string, CatalogItem | NamedItem>([...items.map((c) => [c.item_id, c] as const), ...named.map((n) => [String(n.id), n] as const)]);
  return (
    <MultiCombobox
      label="Catalog items"
      options={options}
      value={value}
      onChange={onChange}
      disabled={disabled}
      placeholder="Search by name, type, path, digest, or ID…"
      emptyText={items.length ? "No catalog item matches." : "No catalog items for this client."}
      labelFor={(id) => titles.get(id) ?? id}
      chipDetail={(id) => {
        const c = byId.get(id);
        return c ? <ItemContent item={c} /> : <p className="text-[12.5px] text-ink-600">This item is not in the catalog for this client, or you cannot see it.</p>;
      }}
      filters={
        <Select aria-label="Category" className="w-60" value={category} disabled={disabled} onChange={(e) => setCategory(e.target.value)}>
          <option value="">All categories</option>
          {CATEGORIES.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
        </Select>
      }
    />
  );
}

function useClientName(id: number | null, enabled: boolean) {
  return useQuery({
    queryKey: ["clients", id, "name"],
    queryFn: () => api.get<{ id: number; name: string }>(`/clients/${id}`),
    enabled: enabled && !!id,
    staleTime: 60_000,
    retry: false,
  });
}

/** A calendar day from the form ("2026-12-31") in this browser's format, read as a local day. */
const dayText = (d: string) => fmtDate(/^\d{4}-\d{2}-\d{2}$/.test(d) ? `${d}T00:00:00` : d);

const B = ({ children }: { children: ReactNode }) => <strong className="font-semibold text-ink-900">{children}</strong>;
const Warn = ({ children }: { children: ReactNode }) => <span className="font-medium text-amber-800">{children}</span>;

/** Joins phrases as "a", "a and b", "a, b, and c". */
function joined(parts: ReactNode[], word = "and"): ReactNode {
  return parts.map((x, i) => (
    <span key={i}>{i > 0 && (parts.length === 2 ? ` ${word} ` : i === parts.length - 1 ? `, ${word} ` : ", ")}{x}</span>
  ));
}

/**
 * The rule read as a sentence, kept in step with the form: what it decides, for whom, where, for what, and how long
 * access lasts. It only describes the form; the fields and the checks below are what is saved.
 */
function RuleSentence({ rule, clientId, itemTitles }: { rule: Rule; clientId: number | null; itemTitles: Map<string, string> }) {
  const { single, companyId } = useMode();
  const cid = clientId ?? (single ? companyId ?? null : null);
  const client = useClientName(cid, rule.scope_type !== "global" && !single);
  const folders = useFolders(cid, rule.scope_type === "folder" && !!cid);
  const dev = useDeviceName(rule.scope_id, rule.scope_type === "device");
  const m = rule.match;
  const strength = matchStrength(rule);
  const approving = rule.action === "auto_approve" || rule.action === "user_confirm" || rule.action === "support_approval";

  const who = rule.requester_sids.length ? <B>{plural(rule.requester_sids.length, "listed user")}</B> : <B>anyone signed in</B>;
  const notChosen = <Warn>not chosen yet</Warn>;
  const folderName = folders.data?.items.find((f) => f.id === rule.scope_id)?.name;
  const where = rule.scope_type === "global" ? <>on <B>every client's devices</B></>
    : rule.scope_type === "client" ? (single ? <>on <B>the company's devices</B></> : <>on devices of {cid ? <B>{client.data?.name ?? "the chosen client"}</B> : <>a client {notChosen}</>}</>)
    : rule.scope_type === "folder" ? <>on devices in the folder {rule.scope_id ? <B><PlainText value={folderName ?? `#${rule.scope_id}`} /></B> : notChosen}</>
    : <>on the device {rule.scope_id ? <B>{dev.data ? deviceLabel(dev.data) : `#${rule.scope_id}`}</B> : notChosen}</>;

  let what: ReactNode;
  if (strength === "catalog") {
    const ids = m.item_ids;
    const noun = rule.kind === "task" ? "catalog task" : "catalog item";
    what = !ids.length ? <>a {noun} {notChosen}</>
      : ids.length <= 3 ? <>the {ids.length === 1 ? noun : `${noun}s`} {joined(ids.map((id) => <B key={id}><PlainText value={itemTitles.get(id) ?? id} /></B>))}</>
      : <B>{plural(ids.length, noun)}</B>;
  } else if (strength === "publisher") {
    const subject = m.signer_subject[0];
    what = <><B>any program signed by {subject ? <PlainText value={subject} /> : "the publisher"}</B>{m.signer_subject.length > 1 ? ` (or ${plural(m.signer_subject.length - 1, "other publisher")})` : ""} <Warn>(any version)</Warn></>;
  } else {
    what = m.sha256.length ? <B>a program matching {plural(m.sha256.length, "exact file")}</B> : <>a program {notChosen}</>;
  }
  const args = strength === "catalog" ? null
    : m.arguments_exact === null ? <>, <Warn>with any arguments</Warn></>
    : m.arguments_exact.trim() === "" ? <>, with <B>no arguments</B></>
    : <>, with exactly the arguments <B><PlainText value={m.arguments_exact} mono exact /></B></>;
  const path = strength !== "catalog" && m.path ? <>, at <B><PlainText value={m.path} mono path /></B></> : null;
  const routes = rule.routes ?? [];
  const methods = rule.kind === "app" && routes.length
    ? <>, {joined(routes.map((x) => <B key={x}>{x === "native_uac" ? "requested from a UAC prompt" : x === "managed_launch" ? "started by Admin Access" : routeLabel(x)}</B>), "or")}</>
    : null;
  const minutes = secondsToMinutes(rule.max_seconds);

  const notes: ReactNode[] = [];
  if (routes.includes("native_uac") && automatic(rule.action)) notes.push(<Warn>UAC prompts still go to a technician: automatic rules do not approve them.</Warn>);
  if (approving) notes.push(rule.require_scan ? "A malware scan result is required first." : <Warn>No malware scan result is required.</Warn>);
  if (rule.offline) notes.push("The device may also approve it on its own when it cannot reach the server.");
  if (rule.persistence === "allowed") notes.push(<Warn>The program may make changes that outlast the admin session.</Warn>);
  if (rule.child_policy === "each_needs_rule") notes.push("Programs it starts each need their own rule.");
  if (rule.child_policy === "manifest") notes.push("Only the child programs the package lists may start.");
  if (rule.effective_from || rule.effective_until) {
    notes.push(<>Applies {rule.effective_from && <>from <B>{dayText(rule.effective_from)}</B></>}{rule.effective_from && rule.effective_until && " "}{rule.effective_until && <>until <B>{dayText(rule.effective_until)}</B></>}.</>);
  }

  return (
    <section aria-label="This rule in a sentence" className="rounded-lg border border-brand-200 bg-brand-50/50 px-4 py-3 text-[14px] leading-relaxed text-ink-800">
      <p>
        <B>{ACTIONS[rule.action].verb}</B> when {who} {where} asks to run {what}{rule.kind === "techmode_launch" && <> in a <B>Technician Mode session</B></>}{args}{path}{methods}.
        {approving && <> Access lasts at most <B>{minutes ? plural(minutes, "minute") : "the client's maximum"}</B>.</>}
      </p>
      {notes.length > 0 && <ul className="mt-1.5 space-y-0.5 text-[13px] text-ink-700">{notes.map((n, i) => <li key={i}>{n}</li>)}</ul>}
    </section>
  );
}

/** The review steps a revision goes through, with the current one marked. */
const STEPS = [
  { id: "draft", label: "Draft" },
  { id: "in_review", label: "In review" },
  { id: "approved", label: "Approved" },
  { id: "published", label: "Published" },
];

function ReviewSteps({ rule }: { rule: RuleDetail }) {
  const current = rule.revision_state === "superseded" ? "published" : rule.revision_state;
  const at = STEPS.findIndex((x) => x.id === current);
  return (
    <ol aria-label="Review steps" className="mb-3 flex flex-wrap items-center gap-x-1.5 gap-y-1 text-[12.5px]">
      {STEPS.map((x, i) => (
        <li key={x.id} className="flex items-center gap-1.5" aria-current={i === at ? "step" : undefined}>
          {i > 0 && <span className="text-ink-300" aria-hidden>→</span>}
          <span className={cx("rounded-full px-2 py-0.5", i === at ? "bg-brand-600 font-semibold text-white" : i < at ? "bg-ink-100 text-ink-700" : "text-ink-500")}>
            {i < at && <Check className="mr-0.5 inline size-3" aria-hidden />}{x.label}
          </span>
        </li>
      ))}
    </ol>
  );
}

function SimulationPanel({ rule }: { rule: Rule }) {
  const scope = useScope();
  const [result, setResult] = useState<Simulation | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [ranOn, setRanOn] = useState<string>("");
  const current = JSON.stringify(rule);
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setResult(await jitApi.simulate(rule));
      setRanOn(current);
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  const changed = result && ranOn !== current;
  const names = new Map(result?.devices.map((d) => [d.id, d.name]) ?? []);
  const shown = result ? [...result.requests.filter((r) => r.changed), ...result.requests.filter((r) => !r.changed)].slice(0, 50) : [];
  return (
    <Card title="Simulation" actions={<Button size="sm" icon={FlaskConical} loading={busy} onClick={run}>{result ? "Run again" : "Run simulation"}</Button>}>
      {!result && !error && <p className="text-[13px] text-ink-500">Shows the devices this rule would reach and how the last 90 days of matching requests would be decided with it in place, using today's policy. Nothing is saved or sent.</p>}
      <ErrorNote error={error} />
      {result && (
        <div className="space-y-4 text-[13px]">
          {changed && <p className="flex items-center gap-1.5 text-amber-800"><AlertTriangle className="size-3.5" aria-hidden />The rule changed since this simulation ran.</p>}
          {result.needs_second_person && <p className="flex items-start gap-1.5 text-amber-900"><AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />Publishing needs approval by a second person with publish rights.</p>}
          {result.in_bundle !== undefined && (
            <p className="text-ink-600">{result.in_bundle ? "Devices also decide this rule themselves (it goes into their signed policy), so it works offline where allowed." : "The server decides this rule; it does not go into device policy."}</p>
          )}
          <div>
            <p className="mb-1 font-medium text-ink-800">{plural(result.device_count, "device")} in scope</p>
            <ul className="flex flex-wrap gap-x-3 gap-y-1">
              {result.devices.slice(0, 30).map((d) => (
                <li key={d.id}>
                  <DeviceLink id={d.id} clientId={d.client_id} name={d.name} tab="admin-access" />
                  {d.jit_registered === false && <span className="text-[12px] text-ink-500"> (not set up)</span>}
                </li>
              ))}
              {result.device_count > Math.min(30, result.devices.length) && <li className="text-ink-500">and {result.device_count - Math.min(30, result.devices.length)} more</li>}
            </ul>
          </div>
          <div>
            <p className="mb-1 font-medium text-ink-800">{plural(result.request_count, "request")} in the last 90 days; {result.changed_count} would be decided differently</p>
            {shown.length > 0 && (
              <div className="overflow-x-auto rounded-lg border border-ink-200">
                <table className="w-full text-left text-[12.5px]">
                  <thead className="bg-ink-50 text-[11px] tracking-wider text-ink-500 uppercase">
                    <tr><th className="px-2.5 py-1.5">Request</th><th className="px-2.5 py-1.5">Device</th><th className="px-2.5 py-1.5">Before</th><th className="px-2.5 py-1.5">With this rule</th></tr>
                  </thead>
                  <tbody>
                    {shown.map((m) => (
                      <tr key={m.request_id} className="border-t border-ink-100 align-top">
                        <td className="px-2.5 py-1.5">
                          <Link className="font-medium text-brand-700 hover:underline" to={scope.to(`/jit/requests/${m.request_id}`)}><PlainText value={m.display_name} empty={`#${m.request_id}`} /></Link>
                          <div className="text-ink-500"><When ts={m.created_at} /></div>
                        </td>
                        <td className="px-2.5 py-1.5">{names.get(m.device_id) ?? `Device ${m.device_id}`}</td>
                        <td className="px-2.5 py-1.5">{actionLabel(m.original_result)}</td>
                        <td className={cx("px-2.5 py-1.5", m.changed && "font-semibold")}>
                          {actionLabel(m.effective_result)}{m.changed && <span className="ml-1 text-[11px] font-normal text-ink-500">(changes)</span>}
                          {m.reason_code && <div className="font-normal text-ink-500">{reasonLabel(m.reason_code)}</div>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </Card>
  );
}

function ReviewPanel({ rule, dirty, onChanged }: { rule: RuleDetail; dirty: boolean; onChanged: (r: RuleDetail) => void }) {
  const user = useUser();
  const canAuthor = useCanEdit(PERM.policy);
  const canPublish = useCanEdit(PERM.publish);
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const [busy, setBusy] = useState<string | null>(null);
  const [stale, setStale] = useState(false);
  const isAuthor = !!rule.author_id && rule.author_id === user.id;
  const technicians = useTechnicians();
  const isEditor = isAuthor || !!rule.editor_ids?.includes(user.id);
  const editorNames = rule.editor_ids?.length
    ? rule.editor_ids.map((id) => (id === user.id ? "you" : technicians.find((t) => t.id === id)?.name ?? `technician #${id}`))
    : rule.author_name ? [rule.author_name] : [];
  const needsSecond = rule.needs_second_person ?? ((automatic(rule.action) && rule.scope_type !== "device") || !!rule.body?.overrides_rule_id);
  const approved = rule.revision_state === "approved";
  const inReview = rule.revision_state === "in_review" || approved;

  const step = async (s: "submit" | "approve" | "publish" | "archive") => {
    if (s === "publish" && !(await confirm({
      title: "Publish this rule?",
      message: "Devices in scope get a new signed policy with this rule. It takes effect on each device once that device acknowledges the policy; offline devices pick it up when they reconnect.",
      confirmLabel: "Publish",
    }))) return;
    if (s === "archive" && !(await confirm({ title: "Archive this rule?", message: "It stops applying, and devices stop using it with their next policy. The rule and its history stay readable.", confirmLabel: "Archive", danger: true }))) return;
    setBusy(s);
    try {
      // Approve and publish name exactly what this reviewer loaded (D21).
      const seen = s === "approve" || s === "publish" ? { revision: rule.revision, content_hash: rule.content_hash ?? null } : undefined;
      const next = await jitApi.ruleStep(rule.id, s, seen);
      toast({ submit: "Submitted for review.", approve: "Approved.", publish: "Published.", archive: "Archived." }[s]);
      invalidate("jit", "list");
      if (next && typeof next === "object" && "state" in next) onChanged(next);
    } catch (e) {
      if (isStale(e)) setStale(true);
      toast(
        isStale(e) ? "This rule, or a catalog item it names, changed since you opened it; reload and review it again."
          : e instanceof ApiError && e.code === "reputation_malicious" ? "A digest in this rule is at or above the VirusTotal deny threshold, so the rule cannot be published as an automatic rule."
          : errorMessage(e),
        "error",
      );
    } finally {
      setBusy(null);
    }
  };

  const published = rule.revisions?.find((v) => v.state === "published");
  // Reviewers approve item content, not titles: every named item must be visible here before Approve or Publish.
  const namedIds = rule.body?.match?.item_ids ?? [];
  const named = rule.named_items ?? [];
  const missingItems = namedIds.length > 0 && named.length < namedIds.length;
  // Of the items not shown: those deleted since the rule was written (the rule must be edited) and those the viewer
  // cannot see (someone else must review).
  const deletedIds = rule.missing_item_ids ?? [];
  const hiddenCount = Math.max(0, namedIds.length - named.length - deletedIds.length);
  const changedItems = named.filter((n) => n.changed_since_approval);
  return (
    <Card title="Review and publish" help="A draft is submitted, approved by someone who did not write or edit it, then published. Publishing does not apply a rule everywhere at once: each device applies it when it confirms the new policy.">
      {rule.state === "archived" ? <p className="mb-3 text-[13px] font-medium text-ink-700">Archived: this rule no longer applies.</p> : <ReviewSteps rule={rule} />}
      <p className="mb-3 rounded-md bg-ink-50 px-3 py-2 text-[13px] text-ink-800">
        {needsSecond
          ? <>A <strong className="font-semibold">second person</strong> with publish rights must approve it: someone who did not write or edit this revision{editorNames.length > 0 && <> (not {editorNames.join(", ")})</>}.</>
          : <>Anyone with publish rights can publish it: no second person is needed for this scope and decision.</>}
      </p>
      <ol className="mb-3 space-y-1.5 text-[13px]">
        <li>Working revision {rule.revision}: <strong className="font-medium">{sentence(rule.revision_state)}</strong></li>
        <li>In force: {rule.published_revision ? <>revision {rule.published_revision}{published?.published_by_name ? `, published by ${published.published_by_name}` : ""}{rule.published_at ? ` ${fmtDateTime(rule.published_at)}` : ""}</> : <span className="text-ink-500">nothing yet</span>}</li>
        <li>Author: <strong className="font-medium">{rule.author_name ?? "—"}</strong>{rule.updated_at && <> · <When ts={rule.updated_at} /></>}</li>
        <li>Submitted: {rule.submitted_at ? fmtDateTime(rule.submitted_at) : <span className="text-ink-500">not yet</span>}</li>
        <li>
          Approved by: {approved && rule.approved_by_name ? <strong className="font-medium">{rule.approved_by_name}</strong>
            : rule.revision_state === "published" && published?.approved_by_name ? <strong className="font-medium">{published.approved_by_name}</strong>
            : needsSecond ? <span className="text-amber-800">nobody yet</span> : <span className="text-ink-500">not required</span>}
        </li>
      </ol>
      {namedIds.length > 0 && (
        <p className="mb-3 text-[12px] text-ink-500">This rule is bound to the content of the catalog items it names: editing one of them takes the rule out of force until it is approved and published again.</p>
      )}
      {namedIds.length > 0 && (
        <section aria-label="Catalog items this rule names" className="mb-3">
          <p className="mb-1.5 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">What the named items do ({named.length})</p>
          {changedItems.length > 0 && (
            <p role="status" className="mb-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-[12.5px] text-red-900">
              {changedItems.length === 1 ? "One item" : `${changedItems.length} items`} changed after this revision was approved. Check the content below; the rule must be approved again.
            </p>
          )}
          {deletedIds.length > 0 && (
            <p role="alert" className="mb-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[12.5px] text-amber-950">
              {deletedIds.length === 1 ? "Catalog item " : "Catalog items "}
              <PlainText value={deletedIds.join(", ")} mono />
              {deletedIds.length === 1 ? " no longer exists. " : " no longer exist. "}
              Edit the rule to remove {deletedIds.length === 1 ? "it" : "them"} before it can be approved.
            </p>
          )}
          {missingItems && hiddenCount > 0 && (
            <p role="alert" className="mb-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[12.5px] text-amber-950">
              {hiddenCount === 1 ? "One catalog item this rule names is" : `${hiddenCount} catalog items this rule names are`} not
              shown to you. Approve only content you have seen: ask someone who can see every item to review it.
            </p>
          )}
          <ul className="space-y-2">
            {named.map((n) => (
              <li key={String(n.id)} className={cx("rounded-lg border px-3 py-2", n.changed_since_approval ? "border-red-300" : "border-ink-200")}>
                <p className="mb-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]">
                  <strong className="font-medium text-ink-900"><PlainText value={n.title} /></strong>
                  <span className="font-mono text-[12px] text-ink-500"><PlainText value={String(n.id)} /></span>
                </p>
                <ItemContent item={n} />
              </li>
            ))}
          </ul>
        </section>
      )}
      {dirty && <p className="mb-2 text-[12.5px] text-amber-800">Save your changes before moving the rule to the next step.</p>}
      {stale && (
        <div className="mb-2 flex flex-wrap items-center gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[12.5px] text-amber-950">
          This rule, or a catalog item it names, changed since you opened it; reload and review it again.
          <Button size="sm" onClick={() => { setStale(false); invalidate("jit"); }}>Reload</Button>
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        {rule.revision_state === "draft" && rule.state !== "archived" && canAuthor && <Button icon={Send} loading={busy === "submit"} disabled={dirty} onClick={() => step("submit")}>Submit for review</Button>}
        {rule.revision_state === "in_review" && canPublish && (
          isEditor
            ? <p className="text-[12.5px] text-ink-600">You {isAuthor ? "wrote" : "edited"} this revision, so someone else with publish rights must approve it.</p>
            : <Button icon={Check} loading={busy === "approve"} disabled={dirty || stale || missingItems} onClick={() => step("approve")}>Approve</Button>
        )}
        {inReview && canPublish && (approved || !needsSecond) && (
          <Button variant="primary" icon={Upload} loading={busy === "publish"} disabled={dirty || stale || missingItems || changedItems.length > 0} onClick={() => step("publish")}>Publish</Button>
        )}
        {rule.state !== "archived" && (rule.state === "published" ? canPublish : canAuthor || canPublish) && (
          <Button variant="ghost" icon={Archive} loading={busy === "archive"} onClick={() => step("archive")}>Archive</Button>
        )}
      </div>
      {rule.revisions && rule.revisions.length > 0 && (
        <div className="mt-4 border-t border-ink-100 pt-3">
          <p className="mb-1.5 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">Revisions</p>
          <ul className="space-y-1 text-[12.5px]">
            {rule.revisions.map((v) => (
              <li key={v.revision} className="flex flex-wrap items-center gap-2">
                <span className="tabular-nums">#{v.revision}</span><Badge>{sentence(v.state)}</Badge>
                <span className="text-ink-600">{v.author_name ?? ""} · <When ts={v.created_at} /></span>
                {v.approved_by_name && <span className="text-ink-600">approved by {v.approved_by_name}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}

export default function RuleEditor() {
  const { id: idParam } = useParams();
  const isNew = idParam === "new";
  const id = isNew ? null : Number(idParam);
  const scope = useScope();
  const { single, companyId } = useMode();
  const navigate = useNavigate();
  const location = useLocation();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const canAuthor = useCanEdit(PERM.policy);
  const allClients = useAllClients();

  // Never refreshed in the background: approving and publishing name the revision and content the reviewer is looking
  // at, so the screen changes only when the reviewer reloads or acts.
  const q = useQuery({ queryKey: jitKey("rule", id), queryFn: () => jitApi.rule(id!), enabled: !isNew && Number.isFinite(id), staleTime: Infinity, refetchOnWindowFocus: false });
  const [detail, setDetail] = useState<RuleDetail | null>(null);
  const prefill = isNew ? (location.state as { prefill?: Partial<Rule> } | null)?.prefill : undefined;
  const [rule, setRule] = useState<Rule | null>(() => (isNew ? normalize({ ...blankRule(scope.clientId ?? (single ? companyId : undefined)), ...(allClients || scope.clientId || single ? {} : { scope_type: "client" as const }), ...prefill }) : null));
  const [clientId, setClientId] = useState<number | null>(isNew ? prefill?.client_id ?? scope.clientId ?? null : null);
  const [strength, setStrengthState] = useState<MatchStrength>(() => (rule ? matchStrength(rule) : "exact_digest"));
  const [saved, setSaved] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const catalog = useQuery({
    queryKey: ["list", jitApi.catalogPath, "rule-editor", clientId ?? 0],
    queryFn: () => api.get<List<CatalogItem>>(jitApi.catalogPath, withGlobal({ client_id: clientId ?? undefined, limit: 500 })),
    enabled: strength === "catalog",
  });

  const load = (d: RuleDetail) => {
    const body = normalize({ ...d.body, id: d.id, revision: d.revision });
    setDetail(d);
    setRule(body);
    setClientId(d.client_id);
    setStrengthState(matchStrength(body));
    setSaved(JSON.stringify(body));
  };
  useEffect(() => {
    if (q.data) load(q.data);
  }, [q.data]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!isNew && (!Number.isFinite(id) || (id ?? 0) <= 0)) return <EmptyState icon={ListChecks} title="Rule not found" />;
  if (!isNew && q.isLoading) return <Loading />;
  if (!isNew && q.error) return <EmptyState icon={ListChecks} title="Could not load the rule">{errorMessage(q.error)}</EmptyState>;
  if (!rule) return <Loading />;

  // A global rule is for technicians with access to every client (the server refuses the others).
  const readOnly = !canAuthor || detail?.state === "archived" || (detail?.scope_type === "global" && !allClients);
  const dirty = JSON.stringify(rule) !== saved;
  // Only the server sets the pilot end (on the rule row and record, never in the body) and the time it expired.
  const pilotUntil = detail?.pilot_until ?? null;
  const pilotExpiredAt = detail?.pilot_expired_at ?? null;
  const pilotOver = !!pilotExpiredAt || pilotEnded(pilotUntil);
  const pilotEnd = pilotExpiredAt ?? pilotUntil;
  const { errors, warnings } = check(rule, strength);
  const set = (patch: Partial<Rule>) => setRule((r) => (r ? { ...r, ...patch } : r));
  const setMatch = (patch: Partial<Rule["match"]>) => setRule((r) => (r ? { ...r, match: { ...r.match, ...patch } } : r));
  const setStrength = (s: MatchStrength) => {
    setStrengthState(s);
    // Only one way of matching is kept, so a broad list never rides along unseen with an exact one.
    if (s === "exact_digest") setMatch({ signer_subject: [], signer_thumbprint: [], item_ids: [] });
    if (s === "publisher") setMatch({ sha256: [], item_ids: [] });
    if (s === "catalog") setMatch({ sha256: [], signer_subject: [], signer_thumbprint: [], arguments_exact: "", path: null });
  };
  // Task rules name task items, application rules application items; Technician Mode launches may name either.
  const items = (catalog.data?.items ?? []).filter((c) => (rule.kind === "techmode_launch" ? true : c.kind === (rule.kind === "task" ? "task" : "app")));
  const minutes = secondsToMinutes(rule.max_seconds);
  const body = (): Rule => ({
    ...rule,
    id: detail?.id ?? null,
    client_id: rule.scope_type === "global" ? null : clientId,
    effective_from: dayToRfc3339(rule.effective_from),
    effective_until: dayToRfc3339(rule.effective_until),
    match: { ...rule.match, sha256: rule.match.sha256.map((h) => h.trim().toLowerCase()), arguments_exact: rule.match.arguments_exact === null ? null : rule.match.arguments_exact.trim() === "" ? "" : rule.match.arguments_exact,
      path: rule.match.path?.trim() || null },
  });

  // The exact path is an essential when an automatic rule covers UAC prompts (it is required) or when one is set;
  // otherwise it is an optional narrowing under Advanced. Deny and security review rules never take one.
  const pathRequired = !!rule.routes?.includes("native_uac") && automatic(rule.action);
  const pathShown = strength !== "catalog" && (pathRequired || !!rule.match.path);
  const pathField = (
    <Field label={pathRequired ? "Exact file path" : "Exact file path (optional)"}
      hint="The program's full path, such as C:\Program Files\Vendor\tool.exe. Compared ignoring case; no wildcards. It narrows the rule, never matches alone."
      help="Required for automatic approval of UAC prompt requests: the rule must bind the file's SHA-256 digest, its path, and the exact command line.">
      <Input className="font-mono" value={rule.match.path ?? ""} disabled={readOnly} maxLength={1024} placeholder="C:\Program Files\..."
        onChange={(e) => setMatch({ path: e.target.value || null })} />
    </Field>
  );
  const advancedSet = [rule.child_policy !== "none", rule.persistence !== "none", rule.require_strict_descendants, !!rule.overrides_rule_id, !!rule.user_message.trim()].filter(Boolean).length;
  const itemTitles = new Map<string, string>([...(catalog.data?.items ?? []).map((c) => [c.item_id, c.title] as const), ...(detail?.named_items ?? []).map((n) => [String(n.id), n.title] as const)]);

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      const next = detail ? await jitApi.saveRule(detail.id, body()) : await jitApi.createRule(body());
      toast(detail ? "Saved." : "Draft created.");
      invalidate("jit", "list");
      if (!detail && next?.id) navigate(scope.to(`/jit/rules/${next.id}`), { replace: true });
      else if (next) load(next);
    } catch (e) {
      setError(isStale(e) ? new Error("This rule changed; reload to see the current state.") : new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader
        icon={ListChecks}
        title={isNew ? "New rule" : <PlainText value={rule.name} empty="Unnamed rule" />}
        subtitle={detail && (
          <>
            <RuleStateBadge state={detail.state} />
            {(() => {
              const f = forceState(detail);
              return <span className={cx("inline-flex items-center gap-1 font-medium", f.on ? "text-green-700" : f.tone === "red" ? "text-red-700" : "text-ink-600")}><f.icon className="size-3.5" aria-hidden />{f.label}{f.why ? ` · ${f.why}` : ""}</span>;
            })()}
            <span>Revision {detail.revision}</span>
            <span>{scopeText(detail)}</span>
          </>
        )}
        actions={
          <>
            <Link to={scope.to("/jit/rules")}><Button variant="ghost" icon={ArrowLeft}>Rules</Button></Link>
            {!readOnly && <Button variant="primary" icon={Save} loading={busy} disabled={errors.length > 0 || (!dirty && !!detail)} onClick={save}>{detail ? "Save draft" : "Create draft"}</Button>}
          </>
        }
      />
      {prefill && !detail && (
        <p className="mb-3 rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[13px] text-sky-900">
          Prefilled from a catalog item{automatic(rule.action) ? ", as an automatic-approval rule" : ""}. Check where it applies, who it covers, and the review date before saving.
        </p>
      )}
      {pilotEnd && (pilotOver ? (
        <div className="mb-3 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-[13px] text-red-900">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
          <span>
            <strong className="font-semibold">Not in force: the trial ended <When ts={pilotEnd} />.</strong> This rule was drafted from a request as a trial rule.
            Review what it matched, then submit, approve, and publish a revision to put it back in force.
          </span>
        </div>
      ) : (
        <p className="mb-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
          <strong className="font-semibold">Trial rule.</strong> Drafted from a request, it goes out of force <When ts={pilotUntil} /> unless a later revision is approved and published.
          Review what it matched before then.
        </p>
      ))}
      {detail?.items_changed && (
        <div className="mb-3 flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-[13px] text-red-900">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
          <span>
            <strong className="font-semibold">Not in force: catalog items changed.</strong> A catalog item this rule names was edited after the rule was approved, so the rule no longer applies.
            Review the items, then submit, approve, and publish the rule again.
          </span>
        </div>
      )}
      {detail?.state === "published" && canAuthor && (
        <p className="mb-3 rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[13px] text-sky-900">
          Saving a change starts a new draft revision. The published revision stays in force until the new one is published.
        </p>
      )}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <Card className="min-w-0">
          <RuleSentence rule={rule} clientId={clientId} itemTitles={itemTitles} />
          {(errors.length > 0 || warnings.length > 0) && !readOnly && (
            <div className="mt-3 space-y-2">
              {warnings.length > 0 && (
                <div className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-950">
                  <p className="font-semibold">Check these choices</p>
                  <ul className="mt-1 list-disc pl-5">{warnings.map((w) => <li key={w}>{w}</li>)}</ul>
                </div>
              )}
              {errors.length > 0 && (
                <div className="rounded-md border border-red-200 bg-red-50 px-3 py-2 text-[13px] text-red-900">
                  <p className="font-semibold">Fix before saving</p>
                  <ul className="mt-1 list-disc pl-5">{errors.map((e) => <li key={e}>{e}</li>)}</ul>
                </div>
              )}
            </div>
          )}
          <fieldset disabled={readOnly} className="mt-5 min-w-0 space-y-5">
            <Section title="Name and purpose">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Name" required><Input maxLength={200} value={rule.name} onChange={(e) => set({ name: e.target.value })} /></Field>
                <Field label="Owner" help="Who answers for this rule when it is reviewed.">
                  <UserSelect value={rule.owner_id} onChange={(v) => set({ owner_id: v })} placeholder="No owner" disabled={readOnly} />
                </Field>
              </div>
              <Field label="Purpose" required help="Why the rule exists, for whoever reviews it next."><Textarea rows={2} maxLength={2000} value={rule.purpose} onChange={(e) => set({ purpose: e.target.value })} /></Field>
            </Section>

            <Section title="What it matches">
              <Field label="Kind of request">
                <Select value={rule.kind} onChange={(e) => {
                  const kind = e.target.value as Rule["kind"];
                  set({ kind, privilege_mode: kind === "task" ? "task" : "elevated_app", routes: routesFor(kind, rule.routes).length ? routesFor(kind, rule.routes) : [...KIND_ROUTES[kind].default] });
                  if (kind === "task") setStrength("catalog");
                }}>
                  {(["app", "task", "techmode_launch"] as const).map((k) => <option key={k} value={k}>{kindLabel(k)}</option>)}
                </Select>
              </Field>
              {rule.kind !== "task" && (
                <div role="radiogroup" aria-label="How to recognize the program" className="space-y-1.5">
                  <p className="text-[13px] font-medium text-ink-700">How to recognize the program</p>
                  {(Object.keys(MATCHES) as MatchStrength[]).map((k) => (
                    <label key={k} className={cx("flex cursor-pointer items-start gap-2.5 rounded-lg border px-3 py-2 text-[13px]", strength === k ? "border-brand-500 bg-brand-50/40" : "border-ink-200")}>
                      <input type="radio" name="strength" className="mt-0.5" checked={strength === k} onChange={() => setStrength(k)} />
                      <span>
                        <span className="font-medium text-ink-900">{MATCHES[k].label}</span>
                        {k === "exact_digest" && <Badge tone="green" className="ml-2">Recommended</Badge>}
                        {MATCHES[k].broad && <Badge tone="yellow" className="ml-2"><AlertTriangle className="size-3" aria-hidden />Broader match</Badge>}
                        <span className="block text-ink-500">{MATCHES[k].hint}</span>
                      </span>
                    </label>
                  ))}
                </div>
              )}
              {strength === "catalog" && (
                <div>
                  <p className="mb-1.5 text-[13px] font-medium text-ink-700">Catalog items<span className="ml-0.5 text-brand-600">*</span></p>
                  {catalog.isLoading ? <p className="text-[13px] text-ink-500">Loading…</p> : (
                    <CatalogItemPicker items={items} named={detail?.named_items ?? []} value={rule.match.item_ids} disabled={readOnly} onChange={(ids) => setMatch({ item_ids: ids })} />
                  )}
                </div>
              )}
              {strength === "exact_digest" && (
                <>
                  <Field label="SHA-256 digests" required hint="One per file version. Press Enter after each.">
                    {/* Digests are long: let each chip wrap instead of widening the form. */}
                    <div className="min-w-0 [&_span]:max-w-full [&_span]:break-all">
                    <TagsInput value={rule.match.sha256} disabled={readOnly} placeholder="64 hexadecimal characters" onChange={(v) => setMatch({ sha256: v.map((h) => h.trim().toLowerCase()) })} />
                    </div>
                  </Field>
                  {rule.match.sha256.length > 0 && (
                    <div className="space-y-1.5 rounded-md bg-ink-50 px-3 py-2">
                      <p className="text-[12px] font-semibold tracking-wide text-ink-500 uppercase">VirusTotal</p>
                      {rule.match.sha256.map((h) => (
                        <div key={h} className="text-[12.5px]">
                          <span className="font-mono text-ink-600">{h.slice(0, 12)}…</span> <DigestReputation sha256={h} />
                        </div>
                      ))}
                      {automatic(rule.action) && <p className="text-[12px] text-ink-500">A digest at or above the VirusTotal deny threshold cannot be published in an automatic-approval rule.</p>}
                    </div>
                  )}
                </>
              )}
              {strength === "publisher" && (
                <>
                  <Field label="Signer subjects" hint="As shown in a request's signature check. Only trusted signatures count.">
                    <TagsInput value={rule.match.signer_subject} disabled={readOnly} placeholder="CN=…" onChange={(v) => setMatch({ signer_subject: v })} />
                  </Field>
                  <Field label="Signer thumbprints (optional)" hint={restricting(rule.action) ? "Narrows the match to specific certificates." : "Narrows the match to specific certificates. SHA-256 thumbprints only (64 characters)."}>
                    <TagsInput value={rule.match.signer_thumbprint} disabled={readOnly} placeholder="64 hexadecimal characters" onChange={(v) => setMatch({ signer_thumbprint: v.map((h) => h.trim().toLowerCase()) })} />
                  </Field>
                </>
              )}
              {strength !== "catalog" && (
                <div className="grid gap-3 sm:grid-cols-[15rem_1fr]">
                  <Field label="Arguments">
                    <Select value={rule.match.arguments_exact === null ? "any" : rule.match.arguments_exact === "" ? "none" : "exact"}
                      onChange={(e) => setMatch({ arguments_exact: e.target.value === "any" ? null : e.target.value === "none" ? "" : rule.match.arguments_exact || " " })}>
                      <option value="none">No arguments</option>
                      <option value="exact">Exactly these</option>
                      <option value="any">Any arguments (broad)</option>
                    </Select>
                  </Field>
                  {rule.match.arguments_exact !== null && rule.match.arguments_exact !== "" && (
                    <Field label="Exact argument string" hint="Compared character for character.">
                      <Input className="font-mono" value={rule.match.arguments_exact.trim() === "" ? "" : rule.match.arguments_exact} onChange={(e) => setMatch({ arguments_exact: e.target.value || " " })} />
                      {hasHiddenChars(rule.match.arguments_exact, true) && (
                        <div className="mt-1 text-[12.5px] text-red-800">Contains characters that do not show: <PlainText value={rule.match.arguments_exact} mono exact /></div>
                      )}
                    </Field>
                  )}
                  {rule.match.arguments_exact === null && (
                    <p className="flex items-start gap-1.5 self-end pb-2 text-[12.5px] text-amber-900">
                      <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />The program may be started with arguments that change what it does.
                    </p>
                  )}
                </div>
              )}
              {pathShown && pathField}
              <RoutesField rule={rule} disabled={readOnly} onChange={(routes) => set({ routes })} />
            </Section>

            <Section title="What it decides">
              <Field label="Decision" hint={ACTIONS[rule.action].hint}>
                <Select className="sm:max-w-sm" value={rule.action} onChange={(e) => set({ action: e.target.value as RuleAction })}>
                  {(Object.keys(ACTIONS) as RuleAction[]).map((a) => <option key={a} value={a}>{ACTIONS[a].label}</option>)}
                </Select>
              </Field>
              {automatic(rule.action) && (
                <p className="text-[12.5px] text-ink-600">Safety limits still apply: a rule cannot loosen them (for example, if unsigned files are never approved automatically, this rule sends them to a technician).</p>
              )}
              <div className="flex flex-col gap-2">
                <Checkbox checked={rule.require_scan} disabled={readOnly} onChange={(v) => set({ require_scan: v })} label="Require a malware scan result before launch" />
                <Checkbox checked={rule.offline} disabled={readOnly} onChange={(v) => set({ offline: v, max_seconds: v ? Math.min(rule.max_seconds, OFFLINE_MAX_S) : rule.max_seconds })}
                  label="Works offline" help={`The device approves on its own when it cannot reach the server. Automatic approval with an exact match only, at most ${OFFLINE_MAX_S / 60} minutes, and not on virtual machines unless a safety limit allows it.`} />
              </div>
            </Section>

            {detail?.source_request && (
              <SourceRequestFill
                src={detail.source_request}
                rule={rule}
                savedScope={detail.scope_type}
                lockedClient={detail.client_id}
                onFill={(patch) => { set(patch); setClientId(detail.source_request!.client_id); }}
              />
            )}

            <Section title="Where and for whom" help="Keep it as narrow as the work allows: automatic approval for more than one device, and any rule that replaces another, needs a second person to approve it.">
              <ScopePicker rule={rule} clientId={clientId} setClientId={setClientId} set={set} disabled={readOnly} locked={!!detail && detail.client_id !== null} savedScope={detail?.scope_type} />
              <Field label="Users (SIDs)" hint="Empty: anyone signed in on the devices in scope." help="Windows security identifiers, as shown under Requested by on a request. Rules that name users are decided by the server only, never offline on the device."><TagsInput value={rule.requester_sids} disabled={readOnly} placeholder="S-1-5-21-… and press Enter" onChange={(v) => set({ requester_sids: v })} /></Field>
            </Section>

            <Section title="How long and when">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Longest access (minutes)" hint="Empty: the client's maximum.">
                  <Input type="number" min={1} max={rule.offline ? OFFLINE_MAX_S / 60 : 60} value={minutes || ""} placeholder="Client maximum" onChange={(e) => set({ max_seconds: e.target.value.trim() ? Math.round(Number(e.target.value) * 60) : 0 })} />
                </Field>
                <Field label="Starts" help="From the start of this day, in your time zone."><Input type="date" value={dateInput(rule.effective_from)} onChange={(e) => set({ effective_from: e.target.value || null })} /></Field>
                <Field label="Ends" help="The rule stops applying at the start of this day, in your time zone."><Input type="date" value={dateInput(rule.effective_until)} onChange={(e) => set({ effective_until: e.target.value || null })} /></Field>
                <Field label="Review by" help="When the owner should check that the rule is still needed. Overdue rules are marked in the rule list."><Input type="date" value={dateInput(rule.review_date)} onChange={(e) => set({ review_date: e.target.value || null })} /></Field>
              </div>
            </Section>
          </fieldset>
          <Advanced title="Advanced options" setCount={advancedSet} note="changed">
            <fieldset disabled={readOnly} className="min-w-0 space-y-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Runs as" help="Programs run under a temporary administrator account created for the admin session and removed afterwards; the user is never made an administrator. Catalog tasks run inside Admin Access as fixed operations.">
                  <p className="flex h-9 items-center text-[13px] text-ink-800">{rule.kind === "task" ? "Restricted task" : "Program as administrator (temporary account)"}</p>
                </Field>
                <Field label="Child programs" help="Programs the elevated program starts. They always run inside the admin session and end with it; this decides which may start at all.">
                  <Select value={rule.child_policy} onChange={(e) => set({ child_policy: e.target.value as Rule["child_policy"] })}>
                    <option value="none">Allowed inside the admin session</option>
                    <option value="each_needs_rule">Each needs its own rule</option>
                    <option value="manifest">Only those the package lists</option>
                  </Select>
                </Field>
                <Field label="Persistent changes" help="Services, scheduled tasks, or accounts that the program creates and that outlast the admin session.">
                  <Select value={rule.persistence} onChange={(e) => set({ persistence: e.target.value as Rule["persistence"] })}>
                    <option value="none">Not allowed</option>
                    <option value="allowed">Allowed</option>
                  </Select>
                </Field>
                <Field label="Replaces rule number (optional)" help="The number of a broader allow rule that this narrower rule overrides where both match. A deny rule can never be replaced. Needs a second person to approve.">
                  <Input type="number" min={1} value={rule.overrides_rule_id ?? ""} onChange={(e) => set({ overrides_rule_id: e.target.value ? Number(e.target.value) : null })} />
                </Field>
              </div>
              <Checkbox checked={rule.require_strict_descendants} disabled={readOnly} onChange={(v) => set({ require_strict_descendants: v })} label="Require strict control of child programs"
                help="Not available in this build: every request this rule matches is denied." />
              {!pathShown && strength !== "catalog" && !restricting(rule.action) && pathField}
              <Field label="Message to the user (optional)" hint="Shown on the device with the decision. Plain text.">
                <Textarea rows={2} maxLength={500} value={rule.user_message} onChange={(e) => set({ user_message: e.target.value })} />
              </Field>
            </fieldset>
          </Advanced>
          <ErrorNote error={error} className="mt-4" />
        </Card>
        <div className="min-w-0 space-y-4">
          {detail && <ReviewPanel rule={detail} dirty={dirty} onChanged={load} />}
          {canAuthor && <SimulationPanel rule={body()} />}
        </div>
      </div>
    </>
  );
}
