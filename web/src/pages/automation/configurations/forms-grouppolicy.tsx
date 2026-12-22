// The Group Policy settings section of a configuration (agent protocol 16.39): settings picked by name from the imported
// administrative templates, with the options and the explanation their template gives them. Shapes, checks, and the
// registry values a choice means are in lib/policyTemplates.ts.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, Plus, Trash2, X } from "lucide-react";
import { useId, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { SearchInput } from "@/components/table";
import { Badge, Button, Checkbox, cx, ErrorNote, Field, IconButton, Input, Loading, Select, Spinner, Switch, useDebounced, useFeedback } from "@/components/ui";
import { api, ApiError, errorMessage } from "@/lib/api";
import { CONFIG_TYPES, type ConfigType } from "@/lib/configurations";
import {
  chooseIn, groupPolicyDraftOf, groupPolicyKeys, groupPolicyLabel, groupPolicyProblems, groupPolicySettings, MAX_POLICIES, pickSetting, valueText,
  type GroupPolicyDraft, type NamedEntry, type OptionValues, type PolicyEntry, type PolicyHit, type PolicyHive, type PolicyOption, type PolicySearch, type PolicySetting,
  type PolicyState, type RegistryValue,
} from "@/lib/policyTemplates";
import { useIsAdmin, useScope } from "@/lib/scope";
import { randomId, Segmented, StringList } from "../shared";
import type { PartDef, PartFieldsProps } from "./forms";

const settingQuery = (policy: string) => ({
  queryKey: ["policy-setting", policy],
  queryFn: () => api.get<PolicySetting>("/rmm/policy-templates/setting", { policy }),
  staleTime: 60_000,
  retry: false,
});

const sentence = (s: string) => `${s.charAt(0).toUpperCase()}${s.slice(1)}${s.endsWith(".") ? "" : "."}`;
const optionLabel = (o: PolicyOption) => o.label.replace(/\s*:\s*$/, "") || o.value_name || "Value";

// ---------------------------------------------------------------- options

function NamedEntries({ value, onChange }: { value: NamedEntry[]; onChange: (v: NamedEntry[]) => void }) {
  const patch = (i: number, p: Partial<NamedEntry>) => onChange(value.map((e, j) => (j === i ? { ...e, ...p } : e)));
  return (
    <div className="space-y-2">
      {value.map((e, i) => (
        <div key={i} className="flex items-center gap-2">
          <Input aria-label="Name" className="w-2/5 font-mono text-[13px]" placeholder="Name" value={e.name} onChange={(x) => patch(i, { name: x.target.value })} />
          <Input aria-label="Value" className="w-0 min-w-0 flex-1 font-mono text-[13px]" placeholder="Value" value={e.value} onChange={(x) => patch(i, { value: x.target.value })} />
          <IconButton size="sm" icon={Trash2} label="Remove this entry" onClick={() => onChange(value.filter((_, j) => j !== i))} />
        </div>
      ))}
      <Button size="sm" icon={Plus} onClick={() => onChange([...value, { name: "", value: "" }])}>Add an entry</Button>
    </div>
  );
}

function OptionInput({ option: o, value, error, onChange }: { option: PolicyOption; value: unknown; error?: string; onChange: (v: unknown) => void }) {
  const listId = useId();
  if (o.kind === "boolean") {
    return <Checkbox checked={value === true} onChange={onChange} label={optionLabel(o)} />;
  }
  let control: ReactNode;
  let hint: string | undefined;
  switch (o.kind) {
    case "decimal":
    case "long_decimal":
      hint = `${o.min} to ${o.max}`;
      control = <Input className="max-w-52" inputMode="numeric" value={value === undefined || value === null ? "" : String(value)} onChange={(e) => onChange(e.target.value.trim())} />;
      break;
    case "text":
      control = (
        <>
          <Input value={typeof value === "string" ? value : ""} list={o.suggestions?.length ? listId : undefined} onChange={(e) => onChange(e.target.value)} />
          {o.suggestions?.length ? <datalist id={listId}>{o.suggestions.map((s) => <option key={s} value={s} />)}</datalist> : null}
        </>
      );
      break;
    case "enum":
      control = (
        <Select value={typeof value === "string" && o.choices?.some((c) => c.id === value) ? value : ""} onChange={(e) => onChange(e.target.value)}>
          <option value="" disabled>Choose…</option>
          {o.choices?.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
        </Select>
      );
      break;
    case "multi_text":
      control = <StringList value={(value as string[] | undefined) ?? []} onChange={onChange} placeholder="Entry" emptyText="No entries yet." />;
      break;
    case "list":
      if (!o.additive) hint = "Entries a device already has from elsewhere stay. Group Policy would remove them.";
      control = o.named
        ? <NamedEntries value={(value as NamedEntry[] | undefined) ?? []} onChange={onChange} />
        : <StringList value={(value as string[] | undefined) ?? []} onChange={onChange} placeholder="Entry" emptyText="No entries yet." />;
      break;
  }
  const required = o.required || o.kind === "enum" || o.kind === "decimal" || o.kind === "long_decimal";
  // A label around several controls would send every click to the first one.
  if (o.kind === "multi_text" || o.kind === "list") {
    return (
      <div role="group" aria-label={optionLabel(o)}>
        <p className="mb-1 text-[13px] font-medium text-ink-700">{optionLabel(o)}{required && <span className="ml-0.5 text-brand-600">*</span>}</p>
        {control}
        {error ? <p className="mt-1 text-xs text-red-600">{sentence(error)}</p> : hint && <p className="mt-1 text-xs text-ink-500">{hint}</p>}
      </div>
    );
  }
  return <Field label={optionLabel(o)} required={required} error={error && sentence(error)} hint={hint}>{control}</Field>;
}

// ---------------------------------------------------------------- one setting

function ValuesList({ hive, values }: { hive: PolicyHive; values: RegistryValue[] }) {
  const paths = [...new Set(values.map((v) => v.path))];
  return (
    <div>
      <p className="mb-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Registry values</p>
      <ul className="space-y-1.5 rounded-lg bg-ink-50 px-3 py-2 font-mono text-[12px] text-ink-700">
        {paths.map((p) => (
          <li key={p}>
            <div className="break-all text-ink-500">{hive === "user" ? "HKCU" : "HKLM"}\{p}</div>
            {values.filter((v) => v.path === p).map((v) => <div key={v.name} className="pl-3 break-all">{valueText(v)}</div>)}
          </li>
        ))}
      </ul>
    </div>
  );
}

function SettingBody({ e, hive, setting: s, onChange }: { e: PolicyEntry; hive: PolicyHive; setting: PolicySetting; onChange: (e: PolicyEntry) => void }) {
  const option = (id: string) => s.options.find((o) => o.id === id);
  const choose = (options: OptionValues) => onChange(chooseIn(s, e, { options }));
  return (
    <>
      <Segmented<PolicyState> label={s.title} value={e.state} onChange={(state) => onChange(chooseIn(s, e, { state }))}
        options={[{ value: "enabled", label: "Enabled" }, { value: "disabled", label: "Disabled" }]} />
      {e.state === "enabled" && s.layout.length > 0 && (
        <div className="space-y-3">
          {s.layout.map((row, i) => {
            const o = row.option ? option(row.option) : undefined;
            if (!o) return row.text ? <p key={i} className="text-[13px] text-ink-600">{row.text}</p> : null;
            return <OptionInput key={i} option={o} value={e.options[o.id]} error={e.errors[o.id]} onChange={(v) => choose({ ...e.options, [o.id]: v })} />;
          })}
        </div>
      )}
      {s.explain && <div className="max-h-72 overflow-y-auto rounded-lg border border-ink-100 px-3 py-2 text-[13px] whitespace-pre-line text-ink-700">{s.explain}</div>}
      {s.supported_on && <p className="text-[12.5px] text-ink-500">Works on: {s.supported_on}</p>}
      {s.needs_extension && (
        <p className="text-[12.5px] text-amber-800">
          Windows applies this setting through a Group Policy component, not from the registry alone. Try it on one device before you rely on it.
        </p>
      )}
      {e.values.length > 0 && <ValuesList hive={hive} values={e.values} />}
    </>
  );
}

function SettingCard({ e, hive, open, problem, onToggle, onChange, onRemove }: {
  e: PolicyEntry; hive: PolicyHive; open: boolean; problem?: string; onToggle: () => void; onChange: (e: PolicyEntry) => void; onRemove: () => void;
}) {
  const { data, error, isLoading } = useQuery({ ...settingQuery(e.policy), enabled: open });
  const gone = error instanceof ApiError && error.status === 404;
  return (
    <li className="px-3 py-2.5 sm:px-4">
      <div className="flex items-start gap-2">
        {/* Not a <button>: technicians who may only look at a configuration have its form disabled, and can still open a setting. */}
        <div role="button" tabIndex={0} aria-expanded={open} onClick={onToggle} className="flex min-w-0 flex-1 cursor-pointer items-start gap-1.5 text-left"
          onKeyDown={(k) => { if (k.key === "Enter" || k.key === " ") { k.preventDefault(); onToggle(); } }}>
          {open ? <ChevronDown className="mt-0.5 size-4 shrink-0 text-ink-400" aria-hidden /> : <ChevronRight className="mt-0.5 size-4 shrink-0 text-ink-400" aria-hidden />}
          <span className="min-w-0">
            <span className="block text-sm font-medium text-ink-900">{e.title}</span>
            {e.category && <span className="block text-[12px] text-ink-500">{e.category}</span>}
          </span>
        </div>
        <Badge tone={e.state === "enabled" ? "green" : "gray"}>{e.state === "enabled" ? "Enabled" : "Disabled"}</Badge>
        <IconButton size="sm" icon={Trash2} label="Remove this setting" onClick={onRemove} />
      </div>
      {problem && <p className="mt-1 pl-5.5 text-xs text-red-600">{problem}</p>}
      {open && (
        <div className="mt-3 space-y-3 sm:pl-5.5">
          {isLoading && <Loading />}
          {data && <SettingBody e={e} hive={hive} setting={data} onChange={onChange} />}
          {gone && (
            <p className="text-[13px] text-ink-600">
              The template that defines this setting is no longer imported. Devices keep these values; to change the setting, import its template again.
            </p>
          )}
          {gone && <ValuesList hive={hive} values={e.values} />}
          {error && !gone ? <ErrorNote error={error} /> : null}
        </div>
      )}
    </li>
  );
}

// ---------------------------------------------------------------- finding a setting

/** Why a setting cannot be picked, in words: the section that has it, or the server's reason. */
function refusalText(hit: PolicyHit, hive: PolicyHive): string | null {
  const r = hit.refused[hive];
  if (!r) return null;
  const owner = CONFIG_TYPES[r.type as ConfigType];
  return owner ? `Set this in the ${owner.section} section.` : sentence(r.reason);
}

function NoTemplates() {
  const scope = useScope();
  const admin = useIsAdmin();
  return (
    <p className="text-[13px] text-ink-600">
      No templates are imported yet, so there are no settings to choose from.{" "}
      {admin
        ? <Link to={scope.to("/admin/policy-templates")} className="font-medium text-brand-700 hover:underline">Import templates</Link>
        : "An administrator can import them on the Policy templates page."}
    </p>
  );
}

const PAGE = 25;

function SettingPicker({ hive, taken, onPick, onClose }: { hive: PolicyHive; taken: Set<string>; onPick: (s: PolicySetting) => void; onClose: () => void }) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const [q, setQ] = useState("");
  const [category, setCategory] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const [picking, setPicking] = useState("");
  const text = useDebounced(q);
  const { data, error, isFetching } = useQuery({
    queryKey: ["policy-settings", hive, text, category, limit],
    queryFn: ({ signal }) => api.get<PolicySearch>("/rmm/policy-templates/settings", { class: hive, q: text, category, limit }, signal),
    placeholderData: (before) => before,
  });
  const pick = async (hit: PolicyHit) => {
    setPicking(hit.policy);
    try {
      onPick(await qc.fetchQuery(settingQuery(hit.policy)));
    } catch (e) {
      toast(errorMessage(e), "error");
      setPicking("");
    }
  };
  if (data?.settings === 0) return <NoTemplates />;
  const trail = category ? category.split(" > ") : [];
  return (
    <div className="rounded-xl border border-ink-200 bg-white">
      <div className="space-y-2 border-b border-ink-100 p-3">
        <div className="flex items-center gap-2">
          <SearchInput className="min-w-0 flex-1" value={q} onChange={(v) => { setQ(v); setLimit(PAGE); }} placeholder="Search by name, description, or registry value…" />
          {isFetching && <Spinner className="size-4" />}
          <IconButton size="sm" icon={X} label="Close the search" onClick={onClose} />
        </div>
        <div className="flex flex-wrap items-center gap-1.5 text-[12.5px] text-ink-600">
          {trail.map((name, i) => (
            <button key={i} type="button" className="rounded-md bg-ink-100 px-1.5 py-0.5 text-left hover:bg-ink-200" aria-label={`Leave the category ${name}`}
              onClick={() => { setCategory(trail.slice(0, i).join(" > ")); setLimit(PAGE); }}>
              {name} <X className="inline size-3 text-ink-400" aria-hidden />
            </button>
          ))}
          {(data?.categories.length ?? 0) > 0 && (
            <Select aria-label="Category" className="w-60 max-w-full" value="" onChange={(e) => { setCategory(e.target.value); setLimit(PAGE); }}>
              <option value="">{trail.length ? "Narrow further…" : "All categories"}</option>
              {data!.categories.map((c) => <option key={c.category} value={c.category}>{c.name} ({c.count})</option>)}
            </Select>
          )}
        </div>
      </div>
      {error ? <div className="p-3"><ErrorNote error={error} /></div> : null}
      <ul className="max-h-96 divide-y divide-ink-100 overflow-y-auto">
        {data?.items.map((hit) => {
          const refused = refusalText(hit, hive);
          const added = taken.has(hit.policy.toLowerCase());
          return (
            <li key={hit.policy}>
              <button type="button" disabled={!!refused || added || !!picking} onClick={() => void pick(hit)}
                className={cx("block w-full px-4 py-2 text-left enabled:hover:bg-brand-50/60", (refused || added) && "bg-ink-50/60")}>
                <span className={cx("block text-[13.5px] font-medium", refused || added ? "text-ink-500" : "text-ink-900")}>{hit.title}{picking === hit.policy && <Spinner className="ml-2 inline size-3.5" />}</span>
                <span className="block text-[12px] text-ink-500">{hit.category || "No category"}</span>
                {added ? <span className="block text-[12px] text-ink-600">Already in this section.</span>
                  : refused && <span className="block text-[12px] break-words text-amber-800">{refused}</span>}
              </button>
            </li>
          );
        })}
      </ul>
      {data && (
        <div className="flex flex-wrap items-center gap-2 border-t border-ink-100 px-4 py-2 text-[12.5px] text-ink-500">
          <span>{data.total === 0 ? "No settings match." : `${Math.min(data.items.length, data.total).toLocaleString()} of ${data.total.toLocaleString()} settings`}</span>
          {data.items.length < data.total && limit < 200 && <Button size="sm" onClick={() => setLimit((n) => Math.min(200, n * 2))}>Show more</Button>}
          {data.items.length < data.total && limit >= 200 && <span>Search or choose a category to see the others.</span>}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- the section

function GroupPolicyFields({ draft: d, set, problems }: PartFieldsProps<GroupPolicyDraft>) {
  const [open, setOpen] = useState<string>("");
  const [adding, setAdding] = useState(d.policies.length === 0);
  const user = d.hive === "user";
  const taken = new Set(d.policies.map((e) => e.policy.toLowerCase()));
  const pick = (s: PolicySetting) => {
    const e = pickSetting(s, randomId("gp-"));
    set((x) => ({ ...x, policies: [...x.policies, e] }));
    setOpen(e.uid);
    setAdding(false);
  };
  return (
    <div className="space-y-4">
      <Field label="Where" hint={d.policies.length > 0
        ? "Each set is for one or the other. Add another set for the other kind."
        : user ? "Group Policy's User Configuration: at once for signed-in users, and at sign-in for the others." : "Group Policy's Computer Configuration."}>
        <Segmented<PolicyHive> label="Where" value={d.hive} disabled={d.policies.length > 0} onChange={(hive) => set((x) => ({ ...x, hive }))}
          options={[{ value: "machine", label: "The device" }, { value: "user", label: "Each user" }]} />
      </Field>
      <p className="text-[12.5px] text-ink-500">
        These work on every device, joined to a domain or not. Where a domain's Group Policy sets the same value, the domain wins.
      </p>
      {d.policies.length > 0 && (
        <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
          {d.policies.map((e) => (
            <SettingCard key={e.uid} e={e} hive={d.hive} open={open === e.uid} problem={problems[`p-${e.uid}`]}
              onToggle={() => setOpen((o) => (o === e.uid ? "" : e.uid))}
              onChange={(next) => set((x) => ({ ...x, policies: x.policies.map((p) => (p.uid === next.uid ? next : p)) }))}
              onRemove={() => set((x) => ({ ...x, policies: x.policies.filter((p) => p.uid !== e.uid) }))} />
          ))}
        </ul>
      )}
      {adding
        ? <SettingPicker key={d.hive} hive={d.hive} taken={taken} onPick={pick} onClose={() => setAdding(false)} />
        : <Button size="sm" icon={Plus} disabled={d.policies.length >= MAX_POLICIES} onClick={() => setAdding(true)}>Add a setting</Button>}
      {user && (
        <Switch checked={d.skip_admins} onChange={(skip_admins) => set((x) => ({ ...x, skip_admins }))}
          label="Leave administrators alone" help="Users in the device's local Administrators group keep their own values." />
      )}
      {problems.policies && <p className="text-[13px] text-red-600">{problems.policies}</p>}
    </div>
  );
}

export const groupPolicyDef: PartDef<GroupPolicyDraft> = {
  blank: () => ({ hive: "machine", skip_admins: false, policies: [] }),
  draftOf: (s) => groupPolicyDraftOf(s, () => randomId("gp-")),
  settingsOf: groupPolicySettings,
  labelOf: (d) => groupPolicyLabel(d.policies) || "New Group Policy settings",
  problemsOf: groupPolicyProblems,
  conflictKeys: groupPolicyKeys,
  Fields: GroupPolicyFields,
};
