// Patch approval rules: the Auto approve and Blocked tabs of the Patching page, and the scope picker that
// "Create approval rule" in the approve/reject dialog shares.
import { useQuery } from "@tanstack/react-query";
import { Ban, CheckCheck, Pencil, Plus, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { LevelSlider, PATCH_LEVELS } from "@/components/LevelSlider";
import { MultiFilter } from "@/components/MultiFilter";
import { SoftwareIcon, WindowsLogo } from "@/components/SoftwareIcon";
import { DataTable, type Column } from "@/components/table";
import { Badge, Button, Checkbox, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, Modal, Select, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCan, useInvalidate } from "@/lib/scope";
import { NumberInput, Segmented } from "../automation/shared";
import { DEVICE_CLASSES } from "../automation/policy/types";
import { ChocoPackageInput } from "./ChocoPackageInput";
import { useAll, useLocalList } from "./lists";
import { Ago, dash, LabelBadge } from "./parts";
import {
  DEFERRAL, OPTIONAL_HELP, OPTIONAL_LABEL, PACKAGE_ID, PATCH_CATEGORIES, patchCategoryName, patchSeverityLabel, patchSeverityTone, RULE_ORDER_HELP, ruleTabLabel,
  UNRATED_COUNTS_AS, updateKindLabel,
} from "./patchTerms";
import type { Policy } from "./types";

export type RuleAction = "approve" | "reject";

export type PatchRule = {
  id: number; action: RuleAction; match_type: "update" | "severity" | "category"; match: string; kind: "os" | "software" | null; kb: string | null; title: string | null;
  global: boolean; note: string | null; policies: { id: number; name: string }[]; created_at: string; updated_at: string; created_by_name: string | null;
  /** Severity and category rules: also approves optional and preview updates a policy holds back. */
  optional: boolean;
  /** Severity and category rules: days after release before the approval takes effect; null waits each policy's deferral. */
  defer_days: number | null;
};

export type RuleScope = { global: boolean; policy_ids: number[] };

const categoryLabel = patchCategoryName;

/** A category rule's match: "rollups", "security:important+" for Important and above in the category, or
 * "security:important" for that one severity (rules saved before 0.1.7). */
const splitCategory = (match: string) => {
  const [category = "", severity = ""] = match.split(":");
  return { category, severity };
};

/** What a rule's severity covers: "important+" is Important and above; "important" alone, saved before 0.1.7, is that
 * one severity. Critical is the same either way. `every` is set for every severity. */
function ruleSeverity(sev: string) {
  const andAbove = sev.endsWith("+");
  const key = andAbove ? sev.slice(0, -1) : sev;
  const label = patchSeverityLabel[key] ?? key;
  return { key, label, every: !sev || (andAbove && key === "unspecified"), qualifier: key === "critical" ? "" : andAbove ? "and above" : "only" };
}

/** A broad rule's options in words, or "" when it leaves optional updates to each policy. Its deferral has a column of its own. */
function ruleOptions(rule: Pick<PatchRule, "optional">): string {
  return rule.optional ? "Optional and preview updates too" : "";
}

/** How long a rule waits after an update's release before approving it: its own days, each policy's deferral (null),
 * or no wait at all for a rule that names one update and for definition updates (decidePatchAt and deferralEnd in
 * server/internal/rmm). `sort` orders the column: no wait, then by days, then the policies'. */
function ruleDeferral(r: PatchRule): { days: number | null; why?: string; sort: number } {
  if (r.match_type === "update") return { days: 0, why: "A rule for one update approves it right away.", sort: 0 };
  if (r.match_type === "category" && splitCategory(r.match).category === "definitions") {
    return { days: 0, why: "Definition updates never wait.", sort: 0 };
  }
  return r.defer_days === null ? { days: null, sort: 10_000 } : { days: r.defer_days, sort: r.defer_days };
}

function RuleDeferralCell({ rule }: { rule: PatchRule }) {
  const { days, why } = ruleDeferral(rule);
  if (days === null) {
    return (
      <Tooltip content="Waits out the deferral of each device's policy.">
        <span className="whitespace-nowrap text-ink-500">Each policy's</span>
      </Tooltip>
    );
  }
  const text = <span className="whitespace-nowrap text-ink-700">{days === 0 ? "None" : plural(days, "day")}</span>;
  return why ? <Tooltip content={why}>{text}</Tooltip> : text;
}

/** The kind of updates a rule is about, for the list's Type filter. */
type RuleType = "os" | "drivers" | "definitions" | "software";
const RULE_TYPES: { value: RuleType; label: string }[] = [
  { value: "os", label: updateKindLabel.os }, { value: "drivers", label: patchCategoryName.drivers! },
  { value: "definitions", label: patchCategoryName.definitions! }, { value: "software", label: updateKindLabel.software },
];

function ruleType(r: PatchRule): RuleType {
  if (r.match_type === "category") {
    const { category } = splitCategory(r.match);
    return category === "drivers" ? "drivers" : category === "definitions" ? "definitions" : "os";
  }
  if (r.match_type === "severity" || r.kind === "os") return "os";
  if (r.kind === "software") return "software";
  // Not seen on a device yet: a KB number or a Windows update ID (a GUID) is a Windows update, anything else a package.
  return /^KB\d+$/i.test(r.match) || /^[0-9a-f]{8}-[0-9a-f]{4}-/i.test(r.match) ? "os" : "software";
}

/** Orders the Approves column: Windows updates by severity, then by category, then single updates, then drivers,
 * definitions, and third-party updates; within each by name, highest severity first. */
function approvesSortKey(r: PatchRule): string {
  const type = RULE_TYPES.findIndex((t) => t.value === ruleType(r));
  const shape = r.match_type === "severity" ? 0 : r.match_type === "category" ? 1 : 2;
  const { category, severity } = r.match_type === "severity" ? { category: "", severity: r.match } : r.match_type === "category" ? splitCategory(r.match) : { category: "", severity: "" };
  const name = r.match_type === "update" ? (r.title || r.kb || r.match) : categoryLabel[category] ?? category;
  const rank = severity ? PATCH_LEVELS.findIndex((l) => l.key === severity.replace(/\+$/, "")) : -1;
  return `${type}${shape}|${name.toLowerCase()}|${9 - rank}`;
}

const classLabel = Object.fromEntries(DEVICE_CLASSES.map((c) => [c.value, c.label]));

type PolicyRow = Policy & { parent_name?: string | null };

export function usePolicies() {
  return useQuery({ queryKey: ["rmm-policies"], queryFn: () => api.get<List<PolicyRow>>("/rmm/policies", { limit: 500 }), staleTime: 30_000 });
}

export const scopeReady = (s: RuleScope) => s.global || s.policy_ids.length > 0;

/** A label for a group of controls; Field's <label> would send clicks to the first control inside it. */
function Group({ label, hint, children }: { label: ReactNode; hint?: ReactNode; children: ReactNode }) {
  return (
    <div>
      <div className="mb-1 text-[13px] font-medium text-ink-700">{label}</div>
      {children}
      {hint && <div className="mt-1 text-xs text-ink-500">{hint}</div>}
    </div>
  );
}

/** Global, or a choice of policies (a rule on a policy also covers the policies that inherit from it). */
export function ScopePicker({ value, onChange }: { value: RuleScope; onChange: (s: RuleScope) => void }) {
  const policies = usePolicies();
  const rows = [...(policies.data?.items ?? [])].sort((a, b) => a.name.localeCompare(b.name));
  const toggle = (id: number, on: boolean) =>
    onChange({ ...value, policy_ids: on ? [...value.policy_ids, id] : value.policy_ids.filter((p) => p !== id) });
  return (
    <Group
      label="Applies to"
      hint={value.global ? "Every device, whatever its policy." : "Devices on the chosen policies and on policies that inherit from them."}
    >
      <Segmented<"global" | "policies">
        label="Applies to"
        value={value.global ? "global" : "policies"}
        onChange={(v) => onChange({ ...value, global: v === "global" })}
        options={[{ value: "global", label: "Global" }, { value: "policies", label: "Specific policies" }]}
      />
      {!value.global && (
        <div className="mt-2 max-h-48 divide-y divide-ink-100 overflow-y-auto rounded-lg border border-ink-200">
          {policies.error ? <ErrorNote error={policies.error} className="m-2" /> : policies.isLoading ? <Loading /> : rows.map((p) => (
            <div key={p.id} className="px-3 py-1.5">
              <Checkbox
                checked={value.policy_ids.includes(p.id)}
                onChange={(on) => toggle(p.id, on)}
                label={
                  <span>
                    {p.name}
                    <span className="ml-1.5 text-[12px] text-ink-500">
                      {classLabel[p.device_class] ?? p.device_class}{p.parent_name ? `, inherits from ${p.parent_name}` : ""}{p.enabled ? "" : ", turned off"}
                    </span>
                  </span>
                }
              />
            </div>
          ))}
        </div>
      )}
    </Group>
  );
}

/** What a rule covers: a severity or category of Windows updates, or one update by title with its KB or package ID. */
function RuleTarget({ rule, options = true }: { rule: PatchRule; options?: boolean }) {
  if (rule.match_type === "severity" || rule.match_type === "category") {
    const { category, severity } = rule.match_type === "severity" ? { category: "", severity: rule.match } : splitCategory(rule.match);
    const sev = ruleSeverity(severity);
    const extra = options ? ruleOptions(rule) : "";
    return (
      <div className="flex gap-2">
        <WindowsLogo className="mt-0.5" />
        <div>
          <span className="inline-flex items-center gap-2 whitespace-nowrap">
            <span className="font-medium text-ink-900">{category ? categoryLabel[category] ?? category : "Windows updates"}</span>
            {sev.every ? (
              <span className="text-[12.5px] text-ink-500">any severity</span>
            ) : (
              <span className="inline-flex items-center gap-1.5">
                <LabelBadge value={sev.key} tones={patchSeverityTone} />
                {sev.qualifier && <span className="text-[12.5px] text-ink-600">{sev.qualifier}</span>}
              </span>
            )}
          </span>
          {extra && <div className="text-[12px] text-ink-500">{extra}</div>}
        </div>
      </div>
    );
  }
  const icon = ruleType(rule) === "software" ? <SoftwareIcon name={rule.title ?? rule.match} packageId={rule.match} className="mt-0.5" /> : <WindowsLogo className="mt-0.5" />;
  if (!rule.title) {
    return (
      <div className="flex max-w-xl min-w-56 gap-2">
        {icon}
        <div>
          <code className="text-[13px] font-medium text-ink-900">{rule.match}</code>
          <div className="text-[12px] text-ink-500">Not seen on any device yet</div>
        </div>
      </div>
    );
  }
  // A Windows update without a KB (a driver, say) is known by its title alone; its update ID means nothing to people.
  const id = rule.kb || (rule.kind === "software" ? rule.match : null);
  const kind = rule.kind ? updateKindLabel[rule.kind].replace(/s$/, "") : null;
  return (
    <div className="flex max-w-xl min-w-56 gap-2">
      {icon}
      <div>
        <div className="font-medium text-ink-900">{rule.title}</div>
        {(id || kind) && (
          <div className="text-[12px] text-ink-500">
            {id && <code className="text-[12px]">{id}</code>}
            {id && kind && ", "}
            {kind}
          </div>
        )}
      </div>
    </div>
  );
}

function RuleScopeCell({ rule }: { rule: PatchRule }) {
  if (rule.global) return <Badge tone="brand">Global</Badge>;
  if (!rule.policies.length) {
    return (
      <Tooltip content="The rule's policies were deleted, so it applies nowhere. Edit it to choose policies, or delete it.">
        <span className="text-ink-500">No policies</span>
      </Tooltip>
    );
  }
  return (
    <span className="inline-flex flex-wrap gap-1">
      {rule.policies.map((p) => <Badge key={p.id}>{p.name}</Badge>)}
    </span>
  );
}

/** What a new rule names: Windows updates by category and severity, one Windows update by KB, or one third-party package. */
type RuleMode = "category" | "kb" | "software";
const kbPattern = /^(?:kb)?\s*(\d{4,8})$/i;

function RuleDialog({ action, rule, open, onClose }: { action: RuleAction; rule: PatchRule | null; open: boolean; onClose: () => void }) {
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const approve = action === "approve";
  const [mode, setMode] = useState<RuleMode>("category");
  const [pkg, setPkg] = useState("");
  const [pkgName, setPkgName] = useState<{ id: string; name: string } | null>(null);
  const [category, setCategory] = useState("");
  const [level, setLevel] = useState(TOP);
  const [optional, setOptional] = useState(false);
  const [deferDays, setDeferDays] = useState<number | null>(null);
  const [match, setMatch] = useState("");
  const [scope, setScope] = useState<RuleScope>({ global: true, policy_ids: [] });
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!open) return;
    setMode(approve ? "category" : "kb");
    setPkg("");
    setPkgName(null);
    setCategory("");
    setLevel(TOP);
    setOptional(rule?.optional ?? false);
    setDeferDays(rule?.defer_days ?? null);
    setMatch("");
    setScope(rule ? { global: rule.global, policy_ids: rule.policies.map((p) => p.id) } : { global: true, policy_ids: [] });
    setNote(rule?.note ?? "");
    setError(null);
  }, [open, rule, approve]);

  // By severity alone, by category (every severity), or by category and a severity and above. Critical and above is
  // Critical; Unspecified and above in a category is the category alone.
  const sev = PATCH_LEVELS[level]!.key;
  const kb = kbPattern.exec(match.trim())?.[1];
  const target = () =>
    mode === "kb"
      ? { match_type: "update", match: `KB${kb}`, kind: "os" }
      : mode === "software"
        ? { match_type: "update", match: pkg.trim(), kind: "software", title: pkgName?.id === pkg.trim() ? pkgName.name : "" }
        : category
          ? { match_type: "category", match: level === 0 ? category : `${category}:${sev}+` }
          : { match_type: "severity", match: level === TOP ? sev : `${sev}+` };
  const broad = rule ? rule.match_type !== "update" : mode === "category";
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = {
        global: scope.global, policy_ids: scope.global ? [] : scope.policy_ids, note: note.trim(),
        ...(broad ? { optional, defer_days: deferDays } : {}),
      };
      const res = rule
        ? await api.patch<{ updated: number }>(`/rmm/patch-rules/${rule.id}`, body)
        : await api.post<{ updated: number }>("/rmm/patch-rules", { ...body, action, ...target() });
      const now = res.updated ? `; ${approve ? "approved" : "blocked"} on ${plural(res.updated, "device")} now` : "";
      toast(`${rule ? "Rule saved" : approve ? "Rule added" : "Update blocked"}${now}`);
      invalidate("rmm-patch-rules", "list", "rmm-", "nav-counts");
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const named = rule || mode === "category" || (mode === "kb" ? !!kb : !!pkg.trim());
  const ready = scopeReady(scope) && named && (!broad || deferDays === null || Number.isInteger(deferDays));
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title={rule ? (approve ? `Edit ${ruleTabLabel.approve} rule` : "Edit blocked update") : approve ? `Add ${ruleTabLabel.approve} rule` : "Block an update"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant={approve ? "primary" : "danger"} type="submit" form="patch-rule-form" loading={busy} disabled={!ready}>
            {rule ? "Save" : approve ? "Add rule" : "Block update"}
          </Button>
        </>
      }
    >
      <form id="patch-rule-form" onSubmit={submit} className="space-y-4">
        {rule ? (
          <Group label={approve ? "Approves" : "Blocks"}><RuleTarget rule={rule} options={false} /></Group>
        ) : (
          <>
            <Group label={approve ? "Approve" : "Block"}>
              <Segmented<RuleMode>
                label={approve ? "Approve" : "Block"}
                value={mode}
                onChange={setMode}
                options={[
                  ...(approve ? [{ value: "category" as const, label: "Update category" }] : []),
                  { value: "kb", label: "Single KB" },
                  { value: "software", label: "Third party" },
                ]}
              />
            </Group>
            {mode === "category" ? (
              <>
                <Field
                  label="Category"
                  help="Without a category the rule covers every category but drivers, feature packs, upgrades, and definition updates, which keep following each policy's own settings."
                >
                  <Select
                    value={category}
                    onChange={(e) => {
                      const next = e.target.value;
                      setCategory(next);
                      // Most updates outside security and critical updates carry no severity, so those start at every
                      // severity; the rest start at Critical.
                      setLevel(next && next !== "security" && next !== "critical_updates" ? 0 : TOP);
                    }}
                  >
                    <option value="">Any category</option>
                    {PATCH_CATEGORIES.map((c) => <option key={c.key} value={c.key}>{c.label}</option>)}
                  </Select>
                </Field>
                <Group
                  label={
                    <span className="inline-flex items-center gap-1">
                      Severity
                      <HelpTip>The rule approves the chosen severity and every one above it. {UNRATED_COUNTS_AS}</HelpTip>
                    </span>
                  }
                >
                  <LevelSlider label="Approve updates at or above this severity" labels={PATCH_LEVELS.map((l) => l.label)} level={level} onChoose={setLevel} />
                  <p className="mt-2 text-[12.5px] text-ink-600">{levelSentence(category, level)}</p>
                </Group>
              </>
            ) : mode === "kb" ? (
              <Field
                label="KB number"
                required
                hint="The Windows update's KB number, such as KB5046617."
                error={match.trim() && !kb ? "Enter KB and 4 to 8 digits, or the digits alone." : undefined}
              >
                <Input required autoFocus className="font-mono" placeholder="KB5046617" value={match} onChange={(e) => setMatch(e.target.value)} />
              </Field>
            ) : (
              <Field label="Software" required hint={`Pick from your package list or the software on devices, or search the Chocolatey community repository. Or type its ${PACKAGE_ID}.`}>
                <ChocoPackageInput required autoFocus value={pkg} onChange={setPkg} onPick={(p) => setPkgName(p)} placeholder="Type a name or package ID" />
              </Field>
            )}
          </>
        )}
        {broad && <RuleOptions optional={optional} onOptional={setOptional} deferDays={deferDays} onDeferDays={setDeferDays} />}
        <ScopePicker value={scope} onChange={setScope} />
        <Field label="Note">
          <Input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} placeholder={approve ? "Optional" : "Optional, for example: breaks the label printers"} />
        </Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

/** The slider's top stop, Critical. */
const TOP = PATCH_LEVELS.length - 1;

/** What a new rule at this level approves, in a sentence. */
function levelSentence(category: string, level: number): string {
  const what = category ? (categoryLabel[category] ?? category).toLowerCase() : "Windows updates";
  if (level === 0) {
    return category
      ? `Approves every ${what.replace(/s$/, "")}, whatever its severity.`
      : "Approves Windows updates of every severity, except drivers, feature packs, upgrades, and definition updates; each policy decides those.";
  }
  const names = PATCH_LEVELS.slice(level).map((l) => l.label).reverse();
  const list = names.length <= 2 ? names.join(" and ") : `${names.slice(0, -1).join(", ")}, and ${names.at(-1)}`;
  return `Approves ${list} ${what}.`;
}

/** A broad rule's options, as a policy offers them: optional and preview updates, and the deferral. */
function RuleOptions({ optional, onOptional, deferDays, onDeferDays }: {
  optional: boolean; onOptional: (v: boolean) => void; deferDays: number | null; onDeferDays: (v: number | null) => void;
}) {
  return (
    <>
      <Group
        label={
          <span className="inline-flex items-center gap-1">
            {OPTIONAL_LABEL}
            <HelpTip>{OPTIONAL_HELP} A policy can hold them for a technician or reject them; Approve them too approves them anyway.</HelpTip>
          </span>
        }
      >
        <Segmented<"policy" | "approve">
          label={OPTIONAL_LABEL}
          value={optional ? "approve" : "policy"}
          onChange={(v) => onOptional(v === "approve")}
          options={[{ value: "policy", label: "Each policy decides" }, { value: "approve", label: "Approve them too" }]}
        />
      </Group>
      <Group
        label={
          <span className="inline-flex items-center gap-1">
            {DEFERRAL}
            <HelpTip>Updates this rule approves wait this many days after their release; definition updates never wait. When several rules approve an update, the shortest wait applies.</HelpTip>
          </span>
        }
        hint={deferDays === null ? "Waits out the deferral of each device's policy." : deferDays === 0 ? "Installs at the first install window after release." : undefined}
      >
        <div className="flex flex-wrap items-center gap-2">
          <Segmented<"policy" | "own">
            label={DEFERRAL}
            value={deferDays === null ? "policy" : "own"}
            onChange={(v) => onDeferDays(v === "policy" ? null : 0)}
            options={[{ value: "policy", label: "Each policy's" }, { value: "own", label: "Its own" }]}
          />
          {deferDays !== null && (
            <NumberInput
              ariaLabel="Days after release"
              value={deferDays}
              min={0}
              max={365}
              suffix="days after release"
              keepWhenEmpty
              onChange={(n) => onDeferDays(n === undefined ? 0 : Math.round(n))}
            />
          )}
        </div>
      </Group>
    </>
  );
}

/** Which decision an update gets when several rules and the policy could decide it. */
export function RuleOrder() {
  return (
    <span className="inline-flex items-center gap-1 text-[12.5px] text-ink-500">
      Which rule wins
      <HelpTip>{RULE_ORDER_HELP}</HelpTip>
    </span>
  );
}

/** The Auto approve (approve) or Blocked (reject) tab. */
export function PatchRules({ action }: { action: RuleAction }) {
  const canWrite = useCan("automation.edit");
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const approve = action === "approve";
  const fetched = useAll<PatchRule>("rmm-patch-rules", "/rmm/patch-rules", { action });
  const rows = useMemo(
    () => fetched.data?.map((r) => ({ ...r, type: ruleType(r), approves_sort: approvesSortKey(r), deferral_sort: ruleDeferral(r).sort })),
    [fetched.data],
  );
  const [types, setTypes] = useState<string[]>([]);
  const list = useLocalList({ ...fetched, data: rows }, {
    text: (r) => `${r.match} ${r.match_type === "category" ? categoryLabel[splitCategory(r.match).category] ?? "" : ""} ${r.kb ?? ""} ${r.title ?? ""} ${r.note ?? ""} ${r.global ? "global" : r.policies.map((p) => p.name).join(" ")}`,
    filter: types.length ? (r) => types.includes(r.type) : undefined,
    sort: "approves_sort",
  });
  const [selected, setSelected] = useState<Set<string | number>>(new Set());
  const picked = (rows ?? []).filter((r) => selected.has(r.id));
  const [dialog, setDialog] = useState<{ rule: PatchRule | null } | null>(null);

  const describe = (r: PatchRule) => {
    if (r.match_type === "severity" || r.match_type === "category") {
      const { category, severity } = r.match_type === "severity" ? { category: "", severity: r.match } : splitCategory(r.match);
      const what = category ? categoryLabel[category] ?? category : "Windows updates";
      const sev = ruleSeverity(severity);
      return sev.every ? `${what}, any severity` : `${what}, ${[sev.label, sev.qualifier].filter(Boolean).join(" ")}`;
    }
    return r.kb || r.title || r.match;
  };
  const remove = async (r: PatchRule) => {
    const ok = await confirm({
      title: approve ? `Delete the rule for ${describe(r)}?` : `Unblock ${describe(r)}?`,
      message: "Future scans go back to the policies' approval settings for these updates. Decisions already made on devices stay as they are.",
      confirmLabel: approve ? "Delete rule" : "Unblock",
      danger: approve,
    });
    if (!ok) return;
    try {
      await api.del(`/rmm/patch-rules/${r.id}`);
      toast(approve ? "Rule deleted" : "Update unblocked");
      invalidate("rmm-patch-rules");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const removeMany = async (rules: PatchRule[]) => {
    const ok = await confirm({
      title: approve ? `Delete ${plural(rules.length, "rule")}?` : `Unblock ${plural(rules.length, "update")}?`,
      message: "Future scans go back to the policies' approval settings for these updates. Decisions already made on devices stay as they are.",
      confirmLabel: approve ? "Delete rules" : "Unblock",
      danger: approve,
    });
    if (!ok) return;
    let done = 0;
    try {
      for (const r of rules) {
        await api.del(`/rmm/patch-rules/${r.id}`);
        done++;
      }
      toast(approve ? `${plural(done, "rule")} deleted` : `${plural(done, "update")} unblocked`);
      setSelected(new Set());
    } catch (e) {
      toast(done ? `${errorMessage(e)} (${done} of ${rules.length} done before this)` : errorMessage(e), "error");
    } finally {
      invalidate("rmm-patch-rules");
    }
  };

  const columns: Column<PatchRule>[] = [
    { key: "match", header: approve ? "Approves" : "Update", sort: "approves_sort", cell: (r) => <RuleTarget rule={r} /> },
    ...(approve ? [{
      key: "deferral",
      header: DEFERRAL,
      help: "Days after an update's release before the rule approves it; Each policy's means the deferral of each device's policy. When several rules approve an update, the shortest wait applies.",
      sort: "deferral_sort",
      cell: (r: PatchRule) => <RuleDeferralCell rule={r} />,
    } satisfies Column<PatchRule>] : []),
    { key: "scope", header: "Applies to", cell: (r) => <RuleScopeCell rule={r} /> },
    // From 1280px, so Edit and Delete stay in view at 1024px; the note is in the rule's dialog too.
    { key: "note", header: "Note", className: "hidden min-w-48 xl:table-cell", cell: (r) => (r.note ? <span className="text-ink-700">{r.note}</span> : dash) },
    {
      key: "created_at", header: "Added", sort: true, className: "hidden xl:table-cell",
      cell: (r) => (
        <div className="whitespace-nowrap text-ink-600">
          <Ago ts={r.created_at} />
          {r.created_by_name && <div className="text-[12px] text-ink-500">by {r.created_by_name}</div>}
        </div>
      ),
    },
    ...(canWrite ? [{
      key: "actions", header: "", className: "w-20 text-right",
      cell: (r: PatchRule) => (
        <div className="flex justify-end gap-0.5" onClick={(e) => e.stopPropagation()}>
          <Button variant="ghost" size="sm" icon={Pencil} aria-label={`Edit the rule for ${describe(r)}`} onClick={() => setDialog({ rule: r })} />
          <Button variant="ghost" size="sm" icon={Trash2} aria-label={approve ? `Delete the rule for ${describe(r)}` : `Unblock ${describe(r)}`} onClick={() => void remove(r)} />
        </div>
      ),
    } satisfies Column<PatchRule>] : []),
  ];

  const addLabel = approve ? "Add rule" : "Block an update";
  const add = canWrite && <Button variant="primary" icon={Plus} onClick={() => setDialog({ rule: null })}>{addLabel}</Button>;
  return (
    <>
      <DataTable
        columns={columns}
        list={list}
        onRowClick={canWrite ? (r) => setDialog({ rule: r }) : undefined}
        searchPlaceholder={approve ? "Search rules…" : "Search blocked updates…"}
        selected={canWrite ? selected : undefined}
        onSelect={canWrite ? setSelected : undefined}
        bulk={<Button size="sm" icon={Trash2} variant={approve ? "danger" : undefined} onClick={() => void removeMany(picked)}>{approve ? "Delete" : "Unblock"}</Button>}
        toolbar={
          <>
            <MultiFilter className="w-48" label="Type" anyLabel="Any type" options={RULE_TYPES} value={types} onChange={(v) => { setTypes(v); setSelected(new Set()); }} />
            <RuleOrder />
          </>
        }
        actions={add}
        empty={
          <EmptyState icon={approve ? CheckCheck : Ban} title={list.q || types.length ? "Nothing matches" : approve ? `No ${ruleTabLabel.approve} rules` : "No blocked updates"} action={!list.q && !types.length ? add : undefined}>
            {list.q || types.length
              ? null
              : approve
                ? "Approve Windows updates by severity, category, or both, a single KB, or a third-party update, everywhere or on chosen policies, before each policy decides."
                : "A blocked update is never installed where the rule applies, whatever the policy says."}
          </EmptyState>
        }
      />
      <RuleDialog action={action} rule={dialog?.rule ?? null} open={!!dialog} onClose={() => setDialog(null)} />
    </>
  );
}
