// Group Policy settings from imported administrative templates (docs/api/rmm.md "Policy templates"): their shapes, and
// the registry values a choice means. The server translates again when a configuration is saved (server/internal/admx);
// the editor does it here to show the values, and to notice two sections that set the same one, while a technician is
// still choosing. Both sides pass the cases in server/internal/admx/testdata/cases.json (policyTemplates.test.mjs).
// Plain syntax only: Node strips the types when it loads this file.

/** What a template writes for a choice: a value of a registry type, or its deletion. */
export type PolicyData = { delete?: boolean; type?: "sz" | "dword" | "qword"; data?: string | number };
export type PolicyItem = { key: string; value_name: string; value: PolicyData };
export type PolicyChoice = { id: string; label: string; value: PolicyData; list?: PolicyItem[] };
export type PolicyOption = {
  id: string; kind: "boolean" | "decimal" | "long_decimal" | "text" | "multi_text" | "enum" | "list";
  label: string; key: string; value_name: string; required: boolean; default: boolean | number | string | null;
  true_value?: PolicyData; false_value?: PolicyData; true_list?: PolicyItem[]; false_list?: PolicyItem[];
  /** decimal: numbers; long_decimal: decimal text. */
  min?: number | string; max?: number | string; as_text?: boolean;
  max_length?: number; max_strings?: number; expandable?: boolean; suggestions?: string[];
  choices?: PolicyChoice[];
  /** Lists: entries have a name and a value (named), are numbered after prefix, or are their own value names (no prefix). */
  named?: boolean; prefix?: string; additive?: boolean;
};
export type PolicyHive = "machine" | "user";
/** Why no configuration can use a setting in a hive: `type` is the part type that owns its place, if one does. */
export type PolicyRefusal = { type: string; reason: string };
export type PolicyHit = {
  policy: string; title: string; class: PolicyHive | "both"; category: string; supported_on: string; refused: Partial<Record<PolicyHive, PolicyRefusal>>;
};
export type PolicySetting = PolicyHit & {
  explain: string; needs_extension: boolean; key: string; value_name: string; enabled_value: PolicyData | null; disabled_value: PolicyData | null;
  enabled_list: PolicyItem[]; disabled_list: PolicyItem[]; options: PolicyOption[];
  /** The form's lines: a text of its own, or an option by its id. */
  layout: { text?: string; option?: string }[];
};
export type PolicySearch = { items: PolicyHit[]; total: number; categories: { category: string; name: string; count: number }[]; settings: number };

/** An imported template file. */
export type PolicyTemplate = {
  id: number; file_name: string; namespace: string; language: string; size: number; settings: number; problems: { policy: string; reason: string }[];
  imported_at: string; imported_by_name: string | null; used_by_count: number;
};
export type PolicyImport = {
  imported: { id: number; file_name: string; settings: number; problems: { policy: string; reason: string }[]; replaced: boolean }[];
  refused: { file_name: string; reason: string }[]; settings: number;
};

export type RegistryValue = { path: string; name: string; action: "set" | "delete"; type?: string; data?: string | number | string[] };
export type NamedEntry = { name: string; value: string };
export type OptionValues = Record<string, unknown>;
export type PolicyState = "enabled" | "disabled";

const lower = (s: string) => s.toLowerCase();
const length = (s: string) => [...s].length;

/** A list's entries checked: the problem with them, or null. */
function listProblem(o: PolicyOption, names: string[]): string | null {
  const seen = new Set<string>();
  for (const n of names) {
    if (!n) return "an entry is empty";
    if ((o.named || o.prefix === undefined) && length(n) > 255) return "each name is at most 255 characters";
    if (seen.has(lower(n))) return `${n} is listed twice`;
    seen.add(lower(n));
  }
  return null;
}

/** One option's value as the server would store it, or what is wrong with it. */
function normalizeOption(o: PolicyOption, given: unknown): { value?: unknown; error?: string } {
  const v = given === undefined || given === null ? undefined : given;
  switch (o.kind) {
    case "boolean":
      return typeof (v ?? false) === "boolean" ? { value: v ?? o.default === true } : { error: "must be true or false" };
    case "decimal":
    case "long_decimal": {
      if (v === undefined) return o.default === null ? { error: `enter a number from ${o.min} to ${o.max}` } : { value: o.default };
      const text = String(v);
      if (!/^\d{1,30}$/.test(text) || BigInt(text) < BigInt(o.min ?? 0) || BigInt(text) > BigInt(o.max ?? 0)) return { error: `must be a whole number from ${o.min} to ${o.max}` };
      return { value: o.kind === "decimal" ? Number(text) : BigInt(text).toString() };
    }
    case "text": {
      const text = v ?? o.default ?? "";
      if (typeof text !== "string") return { error: "must be text" };
      if (!text && o.required) return { error: "required" };
      return o.max_length && length(text) > o.max_length ? { error: `at most ${o.max_length} characters` } : { value: text };
    }
    case "multi_text": {
      const lines = (v ?? []) as string[];
      if (!lines.length && o.required) return { error: "required" };
      if (o.max_strings && lines.length > o.max_strings) return { error: `at most ${o.max_strings} lines` };
      return lines.includes("") ? { error: "a line is empty" } : { value: lines };
    }
    case "enum": {
      const id = v ?? o.default;
      if (!id) return { error: "choose a value" };
      return o.choices?.some((c) => c.id === id) ? { value: id } : { error: `"${id}" is not one of its choices` };
    }
    case "list": {
      const problem = listProblem(o, o.named ? ((v ?? []) as NamedEntry[]).map((e) => e.name) : ((v ?? []) as string[]));
      return problem ? { error: problem } : { value: v ?? [] };
    }
  }
}

/** An enabled setting's options with the template's defaults filled in, and what is wrong by option id. */
export function normalizeOptions(s: PolicySetting, given: OptionValues): { options: OptionValues; errors: Record<string, string> } {
  const options: OptionValues = {};
  const errors: Record<string, string> = {};
  for (const o of s.options) {
    const { value, error } = normalizeOption(o, given[o.id]);
    options[o.id] = error ? given[o.id] : value;
    if (error) errors[o.id] = error;
  }
  for (const id of Object.keys(given)) if (!s.options.some((o) => o.id === id)) errors[id] = "the setting has no such option";
  return { options, errors };
}

const ONE: PolicyData = { type: "dword", data: 1 };
const DELETE: PolicyData = { delete: true };

/** The registry values Group Policy would write or delete for a choice (Setting.Values in server/internal/admx). */
export function registryValues(s: PolicySetting, state: PolicyState, options: OptionValues): RegistryValue[] {
  const out: RegistryValue[] = [];
  const at = (path: string, name: string) => out.findIndex((v) => lower(v.path) === lower(path) && lower(v.name) === lower(name));
  const put = (path: string, name: string, type?: string, data?: RegistryValue["data"]) => {
    const v: RegistryValue = type ? { path, name, action: "set", type, data } : { path, name, action: "delete" };
    const i = at(path, name);
    if (i < 0) out.push(v);
    else out[i] = v;
  };
  const write = (path: string, name: string, d: PolicyData) => (d.delete ? put(path, name) : put(path, name, d.type, d.data));
  const list = (items: PolicyItem[] | undefined) => items?.forEach((i) => write(i.key, i.value_name, i.value));

  if (state === "disabled") {
    if (s.value_name) write(s.key, s.value_name, s.disabled_value ?? DELETE);
    list(s.disabled_list);
    for (const o of s.options) {
      if (o.kind === "boolean") list(o.false_list);
      if (o.kind === "list" || !o.value_name || at(o.key, o.value_name) >= 0) continue;
      write(o.key, o.value_name, (o.kind === "boolean" && o.false_value) || DELETE);
    }
    return out;
  }
  if (s.value_name) write(s.key, s.value_name, s.enabled_value ?? ONE);
  list(s.enabled_list);
  for (const o of s.options) {
    const v = options[o.id];
    const text = o.expandable ? "expand_sz" : "sz";
    switch (o.kind) {
      case "boolean":
        if (o.value_name) write(o.key, o.value_name, v === true ? o.true_value ?? ONE : o.false_value ?? DELETE);
        list(v === true ? o.true_list : o.false_list);
        break;
      case "decimal":
      case "long_decimal":
        if (o.as_text) put(o.key, o.value_name, "sz", String(v));
        else put(o.key, o.value_name, o.kind === "decimal" ? "dword" : "qword", v as number | string);
        break;
      case "text":
        put(o.key, o.value_name, text, v as string);
        break;
      case "multi_text":
        put(o.key, o.value_name, "multi_sz", v as string[]);
        break;
      case "enum": {
        const c = o.choices?.find((x) => x.id === v);
        if (c) {
          write(o.key, o.value_name, c.value);
          list(c.list);
        }
        break;
      }
      case "list":
        if (o.named) for (const e of v as NamedEntry[]) put(o.key, e.name, text, e.value);
        else (v as string[]).forEach((e, i) => put(o.key, o.prefix === undefined ? e : `${o.prefix}${i + 1}`, text, e));
        break;
    }
  }
  return out;
}

// ---------------------------------------------------------------- a section of the editor

export const MAX_POLICIES = 200;
export const MAX_POLICY_VALUES = 500;

/**
 * A setting in a section. `values` are the ones its choice means, kept up to date while it is edited, so a setting
 * whose template was removed still has the ones it was saved with. `errors` are by option id ("" for the setting).
 */
export type PolicyEntry = {
  uid: string; policy: string; title: string; category: string; state: PolicyState; options: OptionValues; values: RegistryValue[]; errors: Record<string, string>;
};
export type GroupPolicyDraft = { hive: PolicyHive; skip_admins: boolean; policies: PolicyEntry[] };

/** An entry after a change of its state or options, by its template. */
export function chooseIn(s: PolicySetting, e: PolicyEntry, change: { state?: PolicyState; options?: OptionValues }): PolicyEntry {
  const state = change.state ?? e.state;
  const next = { ...e, title: s.title, category: s.category, state };
  if (state === "disabled") {
    // The options stay in the form, in case the technician goes back to Enabled; they are not saved.
    const values = registryValues(s, state, {});
    return { ...next, values, errors: values.length ? {} : { "": "Disabled sets no registry value here. Remove the setting instead: devices then drop what it set." } };
  }
  const { options, errors } = normalizeOptions(s, change.options ?? e.options);
  if (Object.keys(errors).length) return { ...next, options, values: [], errors };
  const values = registryValues(s, state, options);
  return { ...next, options, values, errors: values.length ? {} : { "": "Add at least one entry." } };
}

/** A setting as it starts when a technician picks it: Enabled, with the template's defaults. */
export const pickSetting = (s: PolicySetting, uid: string): PolicyEntry =>
  chooseIn(s, { uid, policy: s.policy, title: s.title, category: s.category, state: "enabled", options: {}, values: [], errors: {} }, {});

export const groupPolicyDraftOf = (s: Record<string, any>, uid: () => string): GroupPolicyDraft => ({
  hive: s.hive === "user" ? "user" : "machine", skip_admins: !!s.skip_admins,
  policies: (s.policies ?? []).map((p: any) => ({
    uid: uid(), policy: p.policy ?? "", title: p.title || p.policy || "", category: p.category ?? "", state: p.state === "disabled" ? "disabled" : "enabled",
    options: p.options ?? {}, values: p.values ?? [], errors: {},
  })),
});

export const groupPolicySettings = (d: GroupPolicyDraft): Record<string, unknown> => ({
  hive: d.hive, ...(d.hive === "user" ? { skip_admins: d.skip_admins } : {}),
  policies: d.policies.map((e) => ({
    policy: e.policy, title: e.title, category: e.category, state: e.state, options: e.state === "enabled" ? e.options : {}, values: e.values,
  })),
});

export const placeKey = (hive: PolicyHive, v: { path: string; name: string }) => lower(`registry:${hive === "machine" ? "hklm" : "hku"}:${v.path}|${v.name}`);
export const groupPolicyKeys = (d: GroupPolicyDraft) => d.policies.flatMap((e) => e.values.map((v) => placeKey(d.hive, v)));

/** A group_policy part in words: its first setting. */
export function groupPolicyLabel(policies: { title?: string }[] | null | undefined): string {
  if (!policies?.length) return "";
  return `${policies[0]!.title ?? ""}${policies.length > 1 ? ` and ${policies.length - 1} more` : ""}`;
}

/** Problems by "p-<uid>" (a setting) and "policies" (the section). */
export function groupPolicyProblems(d: GroupPolicyDraft): Record<string, string> {
  const out: Record<string, string> = {};
  const setBy = new Map<string, PolicyEntry>();
  let values = 0;
  for (const e of d.policies) {
    values += e.values.length;
    if (Object.keys(e.errors).length) {
      out[`p-${e.uid}`] = e.errors[""] ?? "Some options need a value.";
      continue;
    }
    for (const v of e.values) {
      const other = setBy.get(placeKey(d.hive, v));
      if (other && other !== e) out[`p-${e.uid}`] = `${other.title} sets the same registry value (${v.name}). Remove one of the two.`;
      setBy.set(placeKey(d.hive, v), e);
    }
  }
  if (d.policies.length < 1 || d.policies.length > MAX_POLICIES) out.policies = "Add 1 to 200 settings.";
  else if (values > MAX_POLICY_VALUES) out.policies = "These settings write more than 500 registry values. Split them into two sections.";
  return out;
}

/** A registry value in a line, below its key: "NoAutoUpdate = 1". */
export function valueText(v: RegistryValue): string {
  const name = v.name || "(Default)";
  if (v.action === "delete") return `${name}: deleted`;
  return `${name} = ${Array.isArray(v.data) ? (v.data.length ? v.data.join("; ") : "(empty)") : v.data === "" ? "(empty)" : v.data}`;
}
