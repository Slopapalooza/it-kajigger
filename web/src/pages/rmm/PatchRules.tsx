// Patch approval rules: the Auto approve and Blocked tabs of the Patching page, and the scope picker that
// "Create approval rule" in the approve/reject dialog shares.
import { useQuery } from "@tanstack/react-query";
import { Ban, CheckCheck, Pencil, Plus, Trash2 } from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { DataTable, type Column } from "@/components/table";
import { Badge, Button, Checkbox, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, Modal, Select, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCan, useInvalidate } from "@/lib/scope";
import { Segmented } from "../automation/shared";
import { DEVICE_CLASSES } from "../automation/policy/types";
import { useAll, useLocalList } from "./lists";
import { Ago, dash, LabelBadge, patchSeverityTone } from "./parts";
import type { Policy } from "./types";

export type RuleAction = "approve" | "reject";

export type PatchRule = {
  id: number; action: RuleAction; match_type: "update" | "severity" | "category"; match: string; kind: "os" | "software" | null; kb: string | null; title: string | null;
  global: boolean; note: string | null; policies: { id: number; name: string }[]; created_at: string; updated_at: string; created_by_name: string | null;
};

export type RuleScope = { global: boolean; policy_ids: number[] };

const SEVERITIES = [
  { value: "critical", label: "Critical" },
  { value: "important", label: "Important" },
  { value: "moderate", label: "Moderate" },
  { value: "low", label: "Low" },
  { value: "unspecified", label: "Unspecified (no rating)" },
];

const severityLabel: Record<string, string> = { critical: "Critical", important: "Important", moderate: "Moderate", low: "Low", unspecified: "Unspecified" };

/** The categories a rule can name, as patching.approvals keys them (server/internal/rmm/patch_categories.go). */
const CATEGORIES = [
  { value: "security", label: "Security updates" },
  { value: "critical_updates", label: "Critical updates" },
  { value: "rollups", label: "Update rollups" },
  { value: "updates", label: "Updates" },
  { value: "service_packs", label: "Service packs" },
  { value: "feature_packs", label: "Feature packs" },
  { value: "upgrades", label: "Upgrades" },
  { value: "drivers", label: "Drivers" },
  { value: "definitions", label: "Definition updates" },
  { value: "tools", label: "Tools" },
];
const categoryLabel = Object.fromEntries(CATEGORIES.map((c) => [c.value, c.label]));

/** A category rule's match: "rollups", or "security:important" for one severity in the category. */
const splitCategory = (match: string) => {
  const [category = "", severity = ""] = match.split(":");
  return { category, severity };
};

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
      label="Scope"
      hint={value.global ? "Every device, whatever its policy." : "Devices on the chosen policies and on policies that inherit from them."}
    >
      <Segmented<"global" | "policies">
        label="Scope"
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
function RuleTarget({ rule }: { rule: PatchRule }) {
  if (rule.match_type === "severity" || rule.match_type === "category") {
    const { category, severity } = rule.match_type === "severity" ? { category: "", severity: rule.match } : splitCategory(rule.match);
    return (
      <span className="inline-flex items-center gap-2 whitespace-nowrap">
        {severity && <LabelBadge value={severity} tones={patchSeverityTone} />}
        <span className="font-medium text-ink-900">{category ? categoryLabel[category] ?? category : "Windows updates"}</span>
      </span>
    );
  }
  if (!rule.title) {
    return (
      <div className="max-w-xl min-w-56">
        <code className="text-[13px] font-medium text-ink-900">{rule.match}</code>
        <div className="text-[12px] text-ink-500">Not seen on any device yet</div>
      </div>
    );
  }
  // A Windows update without a KB (a driver, say) is known by its title alone; its update ID means nothing to people.
  const id = rule.kb || (rule.kind === "software" ? rule.match : null);
  const kind = rule.kind === "os" ? "Windows update" : rule.kind === "software" ? "Software" : null;
  return (
    <div className="max-w-xl min-w-56">
      <div className="font-medium text-ink-900">{rule.title}</div>
      {(id || kind) && (
        <div className="text-[12px] text-ink-500">
          {id && <code className="text-[12px]">{id}</code>}
          {id && kind && ", "}
          {kind}
        </div>
      )}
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

function RuleDialog({ action, rule, open, onClose }: { action: RuleAction; rule: PatchRule | null; open: boolean; onClose: () => void }) {
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const approve = action === "approve";
  const [matchType, setMatchType] = useState<"severity" | "update">("severity");
  const [category, setCategory] = useState("");
  const [severity, setSeverity] = useState("critical");
  const [match, setMatch] = useState("");
  const [scope, setScope] = useState<RuleScope>({ global: true, policy_ids: [] });
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!open) return;
    setMatchType(approve && rule?.match_type !== "update" ? "severity" : "update");
    setCategory("");
    setSeverity("critical");
    setMatch("");
    setScope(rule ? { global: rule.global, policy_ids: rule.policies.map((p) => p.id) } : { global: true, policy_ids: [] });
    setNote(rule?.note ?? "");
    setError(null);
  }, [open, rule, approve]);

  // By severity alone, by category (any severity), or by category and severity.
  const target = () =>
    matchType === "update"
      ? { match_type: "update", match: match.trim() }
      : category
        ? { match_type: "category", match: severity ? `${category}:${severity}` : category }
        : { match_type: "severity", match: severity };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = { global: scope.global, policy_ids: scope.global ? [] : scope.policy_ids, note: note.trim() };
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

  const ready = scopeReady(scope) && (rule || matchType === "severity" || match.trim());
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title={rule ? (approve ? "Edit auto approve rule" : "Edit blocked update") : approve ? "Add auto approve rule" : "Block an update"}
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
          <Group label={approve ? "Approves" : "Blocks"}><RuleTarget rule={rule} /></Group>
        ) : (
          <>
            {approve && (
              <Group label="Approve">
                <Segmented<"severity" | "update">
                  label="Approve"
                  value={matchType}
                  onChange={setMatchType}
                  options={[{ value: "severity", label: "Windows updates by severity or category" }, { value: "update", label: "One update" }]}
                />
              </Group>
            )}
            {matchType === "severity" ? (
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
                      // Most updates outside security updates carry no severity, so those start at Any severity.
                      if (!next && !severity) setSeverity("critical");
                      else if (next && next !== "security") setSeverity("");
                    }}
                  >
                    <option value="">Any category</option>
                    {CATEGORIES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                  </Select>
                </Field>
                <Field
                  label="Severity"
                  help="The severity Microsoft gave the update; most updates other than security updates have none (Unspecified). Approved updates still wait out each policy's deferral, except definition updates, and optional updates a policy holds for a technician stay held."
                >
                  <Select value={severity} onChange={(e) => setSeverity(e.target.value)}>
                    {category && <option value="">Any severity</option>}
                    {SEVERITIES.map((s) => <option key={s.value} value={s.value}>{s.label}</option>)}
                  </Select>
                </Field>
              </>
            ) : (
              <Field label="KB number or package ID" required hint="For a Windows update, the KB number (KB5046617). For software, the Chocolatey package ID (googlechrome).">
                <Input required autoFocus className="font-mono" value={match} onChange={(e) => setMatch(e.target.value)} />
              </Field>
            )}
          </>
        )}
        <ScopePicker value={scope} onChange={setScope} />
        <Field label="Note">
          <Input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} placeholder={approve ? "Optional" : "Optional, for example: breaks the label printers"} />
        </Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

/** Which decision an update gets when several rules and the policy could decide it. */
export function RuleOrder() {
  return (
    <span className="inline-flex items-center gap-1 text-[12.5px] text-ink-500">
      Which rule wins
      <HelpTip>
        For each update, a rule for that exact update decides first: the one on the device's strongest policy, then its parent policies, then
        the next policy, then global. At the same place, Blocked wins over Auto approve. Severity and category rules come next, then the policy's
        own approval settings. A technician's rejection always stands.
      </HelpTip>
    </span>
  );
}

/** The Auto approve (approve) or Blocked (reject) tab. */
export function PatchRules({ action }: { action: RuleAction }) {
  const canWrite = useCan("automation.edit");
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const approve = action === "approve";
  const all = useAll<PatchRule>("rmm-patch-rules", "/rmm/patch-rules", { action });
  const list = useLocalList(all, {
    text: (r) => `${r.match} ${r.match_type === "category" ? categoryLabel[splitCategory(r.match).category] ?? "" : ""} ${r.kb ?? ""} ${r.title ?? ""} ${r.note ?? ""} ${r.global ? "global" : r.policies.map((p) => p.name).join(" ")}`,
  });
  const [dialog, setDialog] = useState<{ rule: PatchRule | null } | null>(null);

  const describe = (r: PatchRule) => {
    if (r.match_type === "severity") return `${severityLabel[r.match] ?? r.match} Windows updates`;
    if (r.match_type === "category") {
      const { category, severity } = splitCategory(r.match);
      const what = categoryLabel[category] ?? category;
      return severity ? `${severityLabel[severity] ?? severity} ${what.toLowerCase()}` : what;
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

  const columns: Column<PatchRule>[] = [
    { key: "match", header: approve ? "Approves" : "Update", cell: (r) => <RuleTarget rule={r} /> },
    { key: "scope", header: "Applies to", cell: (r) => <RuleScopeCell rule={r} /> },
    { key: "note", header: "Note", wide: true, cell: (r) => (r.note ? <span className="text-ink-700">{r.note}</span> : dash) },
    { key: "created_at", header: "Added", sort: true, cell: (r) => <span className="whitespace-nowrap text-ink-600"><Ago ts={r.created_at} />{r.created_by_name ? ` by ${r.created_by_name}` : ""}</span> },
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
        toolbar={<RuleOrder />}
        actions={add}
        empty={
          <EmptyState icon={approve ? CheckCheck : Ban} title={list.q ? "Nothing matches" : approve ? "No auto approve rules" : "No blocked updates"} action={!list.q ? add : undefined}>
            {list.q
              ? null
              : approve
                ? "Approve every Windows update of a severity or category, or one update, on all devices or on chosen policies. Rules come before each policy's approval settings."
                : "A blocked update is never installed on devices in the rule's scope, whatever their policy says."}
          </EmptyState>
        }
      />
      <RuleDialog action={action} rule={dialog?.rule ?? null} open={!!dialog} onClose={() => setDialog(null)} />
    </>
  );
}
