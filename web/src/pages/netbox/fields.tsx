// Turns NetBox field metadata into form fields: which control each field gets, how record values become form
// values, and how form values become the JSON NetBox expects. Used by ObjectForm.
import type { ReactNode } from "react";
import { Checkbox, cx, Input, Select, Textarea } from "@/components/ui";
import type { Query } from "@/lib/api";
import { dateInput } from "@/lib/format";
import { isChoice } from "./cells";
import { ChoiceSelect, MultiRelationSelect, RelationSelect, TenantSelect, toRelation, type RelationValue } from "./RelationSelect";
import { fieldLabel, humanize, metaUnits, sentenceCase, type Choice, type Meta, type MetaField, type Registry, type RegistryEntry } from "./registry";

export type Kind =
  | "text" | "textarea" | "slug" | "int" | "decimal" | "bool" | "choice" | "multichoice" | "relation" | "multirelation" | "tenant" | "id"
  | "json" | "loose" | "list" | "date" | "datetime" | "generic";

export type Spec = {
  /** Field name; for a generic relation this is the content type field. */
  name: string;
  label: string;
  kind: Kind;
  field: MetaField;
  required: boolean;
  /** Shown in the first group; the rest sits under "More fields". */
  common: boolean;
  wide: boolean;
  /** A format the user needs while typing, shown under the input. */
  hint?: string;
  /** NetBox's own description of the field, behind a "?" after the label. */
  help?: string;
  /** relation, multirelation: the related type. */
  related?: RegistryEntry;
  /** generic: the field that holds the object id, and the content types to offer. */
  idField?: string;
  contentTypes?: Choice[];
};

export type GenericValue = { type: string; obj: RelationValue | null };
export type Values = Record<string, any>;

/**
 * Content types NetBox accepts for common generic relations, by field name. NetBox does not publish these, so
 * without a hint every registry type would be offered. Types the registry declares itself take precedence.
 */
const GENERIC_HINTS: Record<string, string[]> = {
  scope_type: ["dcim.site", "dcim.location", "dcim.region", "dcim.sitegroup"],
  assigned_object_type: ["dcim.interface", "virtualization.vminterface", "ipam.fhrpgroup", "ipam.vlan"],
  termination_type: ["dcim.site", "dcim.location", "dcim.region", "dcim.sitegroup", "circuits.providernetwork", "dcim.interface", "virtualization.vminterface"],
};

function contentTypeChoices(field: MetaField, entry: RegistryEntry, registry: Registry): Choice[] {
  const label = (ct: string) => (registry.byContentType[ct] ? sentenceCase(registry.byContentType[ct]!.label_singular) : ct === "tenancy.tenant" ? "Tenant" : ct);
  const fromList = (cts: string[]) => cts.map((ct) => ({ value: ct, label: label(ct) }));
  if (entry.generic?.type_field === field.name && entry.generic.content_types?.length) return fromList(entry.generic.content_types);
  if (field.choices?.length) {
    const known = field.choices.filter((c) => registry.byContentType[String(c.value)]);
    return known.length ? fromList(known.map((c) => String(c.value))) : field.choices;
  }
  if (GENERIC_HINTS[field.name]) return fromList(GENERIC_HINTS[field.name]!);
  return fromList(registry.all.filter((e) => e.scope !== "special" && !e.read_only).map((e) => e.content_type));
}

/** Builds the form fields of a type from its metadata. `clientId` is set in client scope, where the tenant is forced. */
export function buildSpecs(meta: Meta, registry: Registry, clientId: number | undefined): Spec[] {
  const entry = meta.type;
  // Files cannot be sent as JSON, so image fields are left to NetBox itself.
  const writable = meta.fields.filter((f) => !f.read_only && f.name !== "custom_fields" && !/upload|file/i.test(f.type));
  const names = new Set(writable.map((f) => f.name));
  const parentFields = new Set((entry.parents ?? []).map((p) => p.field).filter(Boolean) as string[]);
  const mustHaveParent = entry.scope === "parent" || entry.scope === "tenant_filter" || entry.special === "object_scoped";
  const commonNames = new Set<string>([...entry.columns.map((c) => c.split(".")[0]!), "name", "slug", "status", "description", ...parentFields]);
  if (entry.generic) commonNames.add(entry.generic.type_field);
  // Without a selected client nothing forces the tenant, so the picker belongs with the main fields.
  if (!clientId) commonNames.add("tenant");
  const units = metaUnits(meta);
  // Forms take the raw number NetBox stores, so the unit is spelled out when NetBox's label leaves it off.
  const withUnit = (f: MetaField, label: string) => (units[f.name] && !/\(.+\)\s*$/.test(label) ? `${label} (${units[f.name]})` : label);

  // Generic relations are a content type field plus an id field; they become one control.
  const genericIds = new Map<string, string>();
  for (const f of writable) {
    if (!f.name.endsWith("_type") || f.related || (f.type !== "field" && f.type !== "choice" && f.type !== "string")) continue;
    const idName = f.name.slice(0, -5) + "_id";
    if (names.has(idName)) genericIds.set(f.name, idName);
  }
  const consumed = new Set(genericIds.values());

  const specs: Spec[] = [];
  for (const f of writable) {
    if (consumed.has(f.name)) continue;
    const related = f.related ? registry.byEndpoint[f.related] : undefined;
    const base = { name: f.name, label: withUnit(f, fieldLabel(f, f.name)), field: f, required: f.required, common: f.required || commonNames.has(f.name), wide: false, ...helpOrHint(f.help_text) };
    let spec: Spec;

    if (f.related === "tenancy/tenants") {
      if (clientId) continue; // The server forces the client's tenant.
      spec = { ...base, kind: "tenant" };
    } else if (genericIds.has(f.name)) {
      if (clientId && entry.special === "tenant_assignment" && entry.generic?.type_field === f.name) continue; // Forced to the tenant.
      const idField = genericIds.get(f.name)!;
      const stem = f.name.slice(0, -5);
      const idMeta = meta.byName[idField];
      const forced = !!clientId && mustHaveParent && entry.generic?.type_field === f.name;
      spec = {
        ...base, kind: "generic", idField, wide: true, label: fieldLabel(meta.byName[stem], stem), contentTypes: contentTypeChoices(f, entry, registry),
        required: f.required || !!idMeta?.required || forced, common: base.common || !!idMeta?.required || forced || commonNames.has(stem),
      };
    } else if (f.type === "choice") {
      spec = { ...base, kind: f.many ? "multichoice" : "choice" };
    } else if (f.type === "object") {
      spec = related ? { ...base, kind: "relation", related } : { ...base, kind: "id", hint: `NetBox ID of the ${base.label.toLowerCase()}.` };
    } else if (f.type === "list" || (f.type === "field" && f.related)) {
      spec = related
        ? { ...base, kind: "multirelation", related, wide: true }
        : { ...base, kind: "list", hint: "Separate values with commas, or enter a JSON array." };
    } else if (f.type === "boolean") {
      spec = { ...base, kind: "bool" };
    } else if (f.type === "integer") {
      spec = { ...base, kind: "int" };
    } else if (f.type === "decimal" || f.type === "float") {
      spec = { ...base, kind: "decimal" };
    } else if (f.type === "date") {
      spec = { ...base, kind: "date" };
    } else if (f.type === "datetime") {
      spec = { ...base, kind: "datetime" };
    } else if (f.type === "slug") {
      spec = { ...base, kind: "slug" };
    } else if (f.type === "field") {
      // NetBox does not say what these hold. Names that suggest structured data get a JSON editor, the rest a plain input.
      spec = JSON_NAME.test(f.name)
        ? { ...base, kind: "json", wide: true, hint: "JSON value." }
        : { ...base, kind: "loose", hint: "Plain value, or JSON for structured data." };
    } else if (f.name === "comments") {
      spec = { ...base, kind: "textarea", wide: true, hint: "Markdown supported." };
    } else {
      spec = { ...base, kind: "text" };
    }

    // In client scope the server requires the parent that carries the tenant.
    if (clientId && mustHaveParent && parentFields.has(f.name)) spec = { ...spec, required: true, common: true };
    specs.push(spec);
  }
  return specs;
}

// ---------------------------------------------------------------- values

const JSON_NAME = /(data|context|schema|attributes|filter|default|config|parameters)$/;

const listToText = (v: unknown[]): string =>
  v.every((x) => typeof x === "string" || typeof x === "number") ? v.join(", ") : JSON.stringify(v);

/** Form value of a field taken from an existing record (or the empty value when there is no record). */
export function initialValue(spec: Spec, record: Record<string, any> | undefined): any {
  const v = record?.[spec.name];
  switch (spec.kind) {
    case "bool":
      return typeof v === "boolean" ? v : undefined;
    case "choice":
      return isChoice(v) ? v.value : (v ?? "");
    case "multichoice":
      return Array.isArray(v) ? v.map((x) => (isChoice(x) ? x.value : x)) : [];
    case "relation":
    case "tenant":
      return toRelation(v);
    case "multirelation":
      return Array.isArray(v) ? (v.map(toRelation).filter(Boolean) as RelationValue[]) : [];
    case "id":
      return v && typeof v === "object" ? (v.id ?? "") : (v ?? "");
    case "json":
      return v === null || v === undefined ? "" : JSON.stringify(v, null, 2);
    case "loose":
      if (v === null || v === undefined) return "";
      return typeof v === "string" ? v : isChoice(v) ? String(v.value) : JSON.stringify(v);
    case "list":
      return Array.isArray(v) ? listToText(v) : "";
    case "generic": {
      // The resolved object sits next to the pair: "assigned_object" for "assigned_object_type", "parent" for "parent_object_type".
      const stem = spec.name.slice(0, -5);
      const id = record?.[spec.idField!];
      const obj = toRelation(record?.[stem]) ?? toRelation(record?.[stem.replace(/_object$/, "")]) ?? (typeof id === "number" ? { id, display: `#${id}` } : null);
      return { type: typeof v === "string" ? v : "", obj } satisfies GenericValue;
    }
    case "int":
    case "decimal":
      return v === null || v === undefined ? "" : String(v);
    default:
      return v ?? "";
  }
}

export class FieldError extends Error {}

/** The JSON NetBox expects for a form value. Returns one entry per wire field (generic relations produce two). */
export function toWire(spec: Spec, value: any): Record<string, unknown> {
  const one = (v: unknown) => ({ [spec.name]: v });
  switch (spec.kind) {
    case "bool":
      return value === undefined ? {} : one(!!value);
    case "choice": {
      if (value === "" || value === null || value === undefined) return one(null);
      const match = spec.field.choices?.find((c) => String(c.value) === String(value));
      return one(match ? match.value : value);
    }
    case "multichoice":
      return one(Array.isArray(value) ? value : []);
    case "relation":
    case "tenant":
      return one(value ? (value as RelationValue).id : null);
    case "multirelation":
      return one(((value ?? []) as RelationValue[]).map((r) => r.id));
    case "id":
    case "int":
    case "decimal": {
      if (value === "" || value === null || value === undefined) return one(null);
      const n = Number(value);
      if (Number.isNaN(n)) throw new FieldError("Enter a number.");
      return one(n);
    }
    case "json": {
      const text = String(value ?? "").trim();
      if (!text) return one(null);
      try {
        return one(JSON.parse(text));
      } catch {
        throw new FieldError("This is not valid JSON.");
      }
    }
    case "loose": {
      const text = String(value ?? "").trim();
      if (!text) return one(null);
      if (/^[[{]/.test(text)) {
        try {
          return one(JSON.parse(text));
        } catch {
          throw new FieldError("This is not valid JSON.");
        }
      }
      return one(/^-?\d+(\.\d+)?$/.test(text) ? Number(text) : text === "true" ? true : text === "false" ? false : text);
    }
    case "list": {
      const text = String(value ?? "").trim();
      if (!text) return one([]);
      if (text.startsWith("[")) {
        try {
          const parsed = JSON.parse(text);
          if (Array.isArray(parsed)) return one(parsed);
        } catch { /* fall through to the error below */ }
        throw new FieldError("This is not a valid JSON array.");
      }
      return one(text.split(",").map((s) => s.trim()).filter(Boolean).map((s) => (/^-?\d+(\.\d+)?$/.test(s) ? Number(s) : s)));
    }
    case "generic": {
      const g = (value ?? { type: "", obj: null }) as GenericValue;
      return { [spec.name]: g.type || null, [spec.idField!]: g.obj ? g.obj.id : null };
    }
    case "date":
    case "datetime":
      return one(value || null);
    default:
      return one(value === "" || value === undefined ? null : value);
  }
}

export function isBlank(v: unknown): boolean {
  return v === null || v === undefined || v === "" || (Array.isArray(v) && v.length === 0);
}

/** Validates a field as the user leaves it (JSON and number formats). Returns a message or null. */
export function checkField(spec: Spec, value: any): string | null {
  try {
    toWire(spec, value);
    return null;
  } catch (e) {
    return e instanceof FieldError ? e.message : "Invalid value.";
  }
}

/** NetBox help text, unless it only restates the label ("Full name of the site"). */
function usefulHint(text: string | undefined): string | undefined {
  return text && !/^(full |the )?name of (the|this) [\w -]+\.?$/i.test(text.trim()) ? text : undefined;
}

/** A format the user needs while typing stays visible under the input; a description of the field goes behind a "?". */
function helpOrHint(text: string | undefined): { hint?: string; help?: string } {
  const t = usefulHint(text);
  if (!t) return {};
  return /format|e\.g\.|for example|\bxx|comma|separated|decimal|regular expression|regex|json|\bin (bytes|bits|mb|gb|kbps|mbps|seconds|minutes|hours|days|meters|watts)/i.test(t) ? { hint: t } : { help: t };
}

export function slugify(s: string): string {
  return s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9\s_-]/g, "").trim().replace(/[\s_]+/g, "-").replace(/-+/g, "-").slice(0, 100);
}

// ---------------------------------------------------------------- controls

/** Filters for a relation picker taken from what the form already holds: racks of the chosen site, interfaces of the chosen device. */
function contextQuery(spec: Spec, target: RegistryEntry, values: Values): Query {
  const q: Query = {};
  for (const ctx of ["site", "device", "virtual_machine"]) {
    const v = values[ctx];
    if (spec.name !== ctx && v && typeof v === "object" && typeof v.id === "number" && target.columns.includes(`${ctx}.name`)) q[`${ctx}_id`] = v.id;
  }
  return q;
}

function toLocalInput(iso: string): string {
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

type ControlProps = {
  spec: Spec;
  value: any;
  set: (v: any) => void;
  values: Values;
  registry: Registry;
  clientId?: number;
  invalid?: boolean;
  /** Called when the user leaves a free-text control, to validate it. */
  onBlur?: () => void;
  /** New record: booleans start as "use NetBox's default". */
  creating: boolean;
};

export function FieldControl({ spec, value, set, values, registry, clientId, invalid, onBlur, creating }: ControlProps): ReactNode {
  const f = spec.field;
  const bad = invalid ? "border-red-400" : undefined;
  switch (spec.kind) {
    case "textarea":
      return <Textarea rows={4} value={value ?? ""} className={bad} onChange={(e) => set(e.target.value)} />;
    case "json":
      return <Textarea rows={5} spellCheck={false} value={value ?? ""} className={cx("font-mono text-[13px]", bad)} onChange={(e) => set(e.target.value)} onBlur={onBlur} placeholder="{ }" />;
    case "list":
    case "loose":
      return <Input value={value ?? ""} className={bad} onChange={(e) => set(e.target.value)} onBlur={onBlur} />;
    case "int":
    case "decimal":
      return (
        <Input
          type="number" inputMode={spec.kind === "int" ? "numeric" : "decimal"} step={spec.kind === "int" ? 1 : "any"} min={f.min_value} max={f.max_value !== undefined && f.max_value < 1e12 ? f.max_value : undefined}
          value={value ?? ""} className={bad} onChange={(e) => set(e.target.value)}
        />
      );
    case "id":
      return <Input type="number" min={1} step={1} value={value ?? ""} className={bad} placeholder="ID" onChange={(e) => set(e.target.value)} />;
    case "bool":
      if (creating) {
        return (
          <Select value={value === undefined ? "" : value ? "true" : "false"} onChange={(e) => set(e.target.value === "" ? undefined : e.target.value === "true")}>
            <option value="">NetBox default</option>
            <option value="true">Yes</option>
            <option value="false">No</option>
          </Select>
        );
      }
      return <div className="flex h-9 items-center"><Checkbox checked={!!value} onChange={set} label={value ? "Yes" : "No"} /></div>;
    case "choice": {
      const choices = f.choices ?? [];
      if (choices.length > 25) {
        return <ChoiceSelect choices={choices} value={value === "" || value === null || value === undefined ? [] : [value]} onChange={(v) => set(v[0] ?? "")} invalid={invalid} ariaLabel={spec.label} />;
      }
      return (
        <Select value={value ?? ""} onChange={(e) => set(e.target.value)} className={invalid ? "[&>select]:border-red-400" : undefined}>
          <option value="">{spec.required ? "Select…" : "—"}</option>
          {choices.map((c) => <option key={String(c.value)} value={String(c.value)}>{c.label}</option>)}
        </Select>
      );
    }
    case "multichoice":
      return <ChoiceSelect multiple choices={f.choices ?? []} value={value ?? []} onChange={set} invalid={invalid} ariaLabel={spec.label} />;
    case "relation":
      return <RelationSelect type={spec.related!} clientId={clientId} extraQuery={contextQuery(spec, spec.related!, values)} value={value ?? null} onChange={set} invalid={invalid} ariaLabel={spec.label} />;
    case "multirelation":
      return <MultiRelationSelect type={spec.related!} clientId={clientId} extraQuery={contextQuery(spec, spec.related!, values)} value={value ?? []} onChange={set} invalid={invalid} ariaLabel={spec.label} />;
    case "tenant":
      return <TenantSelect value={value ?? null} onChange={set} invalid={invalid} ariaLabel={spec.label} placeholder="No tenant" />;
    case "generic":
      return <GenericControl spec={spec} value={value as GenericValue} set={set} registry={registry} clientId={clientId} invalid={invalid} />;
    case "date":
      return <Input type="date" value={dateInput(value)} className={bad} onChange={(e) => set(e.target.value)} />;
    case "datetime":
      return <Input type="datetime-local" value={value ? toLocalInput(value) : ""} className={bad} onChange={(e) => set(e.target.value ? new Date(e.target.value).toISOString() : "")} />;
    case "slug":
      return <Input value={value ?? ""} maxLength={f.max_length} className={cx("font-mono text-[13px]", bad)} onChange={(e) => set(e.target.value)} />;
    default:
      return (
        <Input
          type={f.type === "email" ? "email" : f.type === "url" ? "url" : "text"} autoComplete="off" maxLength={f.max_length}
          value={value ?? ""} className={bad} onChange={(e) => set(e.target.value)}
        />
      );
  }
}

/** A generic relation: choose the kind of object, then the object itself. */
function GenericControl({ spec, value: given, set, registry, clientId, invalid }: {
  spec: Spec; value: GenericValue | undefined; set: (v: GenericValue) => void; registry: Registry; clientId?: number; invalid?: boolean;
}) {
  const value: GenericValue = given ?? { type: "", obj: null };
  const target = value.type ? registry.byContentType[value.type] : undefined;
  const types = spec.contentTypes ?? [];
  const known = types.some((t) => t.value === value.type);
  return (
    <div className="grid gap-2 sm:grid-cols-[minmax(0,14rem)_1fr]">
      <Select value={value.type} aria-label={`${spec.label} type`} onChange={(e) => set({ type: e.target.value, obj: null })}>
        <option value="">{spec.required ? "Select a type…" : "None"}</option>
        {!known && value.type && <option value={value.type}>{value.type}</option>}
        {types.map((t) => <option key={String(t.value)} value={String(t.value)}>{t.label}</option>)}
      </Select>
      {target ? (
        <RelationSelect type={target} clientId={clientId} value={value.obj} onChange={(obj) => set({ ...value, obj })} invalid={invalid} placeholder={`Select ${target.label_singular.toLowerCase()}…`} ariaLabel={spec.label} />
      ) : (
        <Input
          type="number" min={1} disabled={!value.type} placeholder={value.type ? "Object ID" : "Choose a type first"} value={value.obj?.id ?? ""}
          onChange={(e) => set({ ...value, obj: e.target.value ? { id: Number(e.target.value), display: `#${e.target.value}` } : null })}
        />
      )}
    </div>
  );
}

// ---------------------------------------------------------------- custom fields

export type CustomFieldDef = { name: string; label?: string; type?: { value: string }; required?: boolean; description?: string; object_types?: string[] };

export function customFieldLabel(def: CustomFieldDef | undefined, name: string): string {
  return def?.label || humanize(name);
}

type CfKind = "text" | "longtext" | "number" | "bool" | "date" | "json";

export function customFieldKind(def: CustomFieldDef | undefined, current: unknown): CfKind {
  const t = def?.type?.value;
  if (t === "integer" || t === "decimal") return "number";
  if (t === "boolean") return "bool";
  if (t === "date") return "date";
  if (t === "longtext") return "longtext";
  if (t === "json" || t === "multiselect" || t === "object" || t === "multiobject") return "json";
  if (t) return "text";
  if (typeof current === "boolean") return "bool";
  if (typeof current === "number") return "number";
  if (current && typeof current === "object") return "json";
  return "text";
}

export function customFieldInitial(kind: CfKind, v: unknown): any {
  if (kind === "bool") return typeof v === "boolean" ? v : null;
  if (kind === "json") return v === null || v === undefined ? "" : JSON.stringify(v && typeof v === "object" && "id" in (v as object) ? (v as any).id : v, null, 2);
  return v === null || v === undefined ? "" : String(v);
}

export function customFieldWire(kind: CfKind, v: any): unknown {
  if (kind === "bool") return v;
  if (v === "" || v === null || v === undefined) return null;
  if (kind === "number") {
    const n = Number(v);
    if (Number.isNaN(n)) throw new FieldError("Enter a number.");
    return n;
  }
  if (kind === "json") {
    try {
      return JSON.parse(v);
    } catch {
      throw new FieldError("This is not valid JSON.");
    }
  }
  return v;
}

export function CustomFieldControl({ kind, value, set, invalid, onBlur }: { kind: CfKind; value: any; set: (v: any) => void; invalid?: boolean; onBlur?: () => void }) {
  const bad = invalid ? "border-red-400" : undefined;
  if (kind === "bool") {
    return (
      <Select value={value === null || value === undefined ? "" : value ? "true" : "false"} onChange={(e) => set(e.target.value === "" ? null : e.target.value === "true")}>
        <option value="">—</option>
        <option value="true">Yes</option>
        <option value="false">No</option>
      </Select>
    );
  }
  if (kind === "longtext") return <Textarea rows={3} value={value ?? ""} className={bad} onChange={(e) => set(e.target.value)} />;
  if (kind === "json") return <Textarea rows={3} spellCheck={false} value={value ?? ""} className={cx("font-mono text-[13px]", bad)} onChange={(e) => set(e.target.value)} onBlur={onBlur} />;
  return <Input type={kind === "number" ? "number" : kind === "date" ? "date" : "text"} step="any" value={value ?? ""} className={bad} onChange={(e) => set(e.target.value)} />;
}

/** Collapsible group used for the long tail of fields. */
export function Disclosure({ label, open, onToggle, children }: { label: ReactNode; open: boolean; onToggle: () => void; children: ReactNode }) {
  return (
    <div className="mt-5 border-t border-ink-100 pt-3">
      <button type="button" aria-expanded={open} onClick={onToggle} className="flex w-full items-center gap-2 text-left text-[13px] font-semibold text-ink-700 hover:text-ink-900">
        <span className={cx("inline-block text-ink-400 transition-transform", open && "rotate-90")}>›</span>
        {label}
      </button>
      {open && <div className="mt-3">{children}</div>}
    </div>
  );
}
