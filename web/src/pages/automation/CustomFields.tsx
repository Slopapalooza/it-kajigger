// Custom field definitions for devices, clients, tickets, and contacts. Everyone sees them; device and client
// fields need "Edit automation", ticket and contact fields an administrator.
import { useQuery } from "@tanstack/react-query";
import { ListPlus, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { useSearchParams } from "react-router";
import { Badge, Button, Card, ErrorNote, HelpTip, Loading, PageHeader, Tabs, useFeedback } from "@/components/ui";
import { RecordForm, type FieldDef } from "@/components/form";
import type { CustomFieldType } from "@/components/CustomFieldsCard";
import { api, errorMessage, type List } from "@/lib/api";
import { useCanEdit, useInvalidate, useIsAdmin } from "@/lib/scope";
import { RowMenu } from "./shared";

export type CustomFieldEntity = "device" | "client" | "ticket" | "contact";

export type CustomFieldDef = {
  id: number; entity: CustomFieldEntity; key: string; label: string; type: CustomFieldType; options: string[]; description: string;
  technicians: "edit" | "read" | "hidden"; scripts: "none" | "read" | "read_write"; sort_order: number; required: boolean;
  env_name: string; value_count: number;
};

export const FIELD_TYPES: { value: CustomFieldType; label: string }[] = [
  { value: "text", label: "Text" }, { value: "multiline", label: "Multiple lines" }, { value: "number", label: "Number" },
  { value: "checkbox", label: "Yes or no" }, { value: "date", label: "Date" }, { value: "select", label: "List of options" },
  { value: "url", label: "Web address" }, { value: "secret", label: "Secret (sealed, revealed on request)" },
];
const typeLabel = (t: string) => FIELD_TYPES.find((x) => x.value === t)?.label.replace(/ \(.*/, "") ?? t;

const ENTITIES: { id: CustomFieldEntity; label: string; noun: string }[] = [
  { id: "device", label: "Devices", noun: "device" },
  { id: "client", label: "Clients", noun: "client" },
  { id: "ticket", label: "Tickets", noun: "ticket" },
  { id: "contact", label: "Contacts", noun: "contact" },
];
const scriptable = (e: unknown) => e === "device" || e === "client";

export function useCustomFieldDefs(entity?: CustomFieldEntity) {
  return useQuery({
    queryKey: ["list", "/custom-fields", entity ?? "all"],
    queryFn: () => api.get<List<CustomFieldDef>>("/custom-fields", entity ? { entity } : undefined),
    staleTime: 60_000,
  });
}

/** The definition form. `entities` are the ones this user may create fields for (ticket and contact need an administrator). */
/** An example label for each kind of record, shown in the empty Label field. */
const LABEL_EXAMPLE: Record<CustomFieldEntity, string> = { device: "Warranty end", client: "Contract number", ticket: "Order number", contact: "Employee ID" };

const formFields = (entities: CustomFieldEntity[], entity: CustomFieldEntity): FieldDef[] => [
  { name: "entity", label: "Applies to", type: "select", required: true, when: (v) => !v.id,
    options: ENTITIES.filter((e) => entities.includes(e.id)).map((e) => ({ value: e.id, label: e.label })) },
  { name: "label", label: "Label", required: true, placeholder: LABEL_EXAMPLE[entity] ?? "Warranty end" },
  { name: "key", label: "Key", mono: true, when: (v) => !v.id, placeholder: "Made from the label",
    hint: "Lowercase letters, digits, and underscores. It can't change later." },
  { name: "type", label: "Type", type: "select", required: true, options: FIELD_TYPES, hint: "The type can change only while no record has a value." },
  { name: "options", label: "Options", type: "tags", wide: true, when: (v) => v.type === "select", hint: "Press Enter after each option." },
  { name: "technicians", label: "Technicians", type: "select", help: "Whether technicians see the field on the record and can edit it. A field they only see, or that is hidden, is set by scripts or the API.", options: [
    { value: "edit", label: "See and edit" }, { value: "read", label: "See only (set by scripts or the API)" }, { value: "hidden", label: "Hidden (automation and API only)" },
  ] },
  { name: "scripts", label: "Scripts", type: "select", when: (v) => scriptable(v.entity), help: "Whether scripts get the value as an environment variable, and whether they can also set it.",
    hint: "A client field that scripts can set can be set by any device of the client, so scripts should treat its value as untrusted input. A secret reaches only scripts that name its variable, and ad hoc code only from technicians who may reveal secrets; choose No access unless scripts need it.", options: [
    { value: "read_write", label: "Read and set" }, { value: "read", label: "Read only" }, { value: "none", label: "No access" },
  ] },
  { name: "sort_order", label: "Order", type: "number", help: "Where the field appears among the others on the record. Lower numbers come first." },
  { name: "required", label: "Required", type: "checkbox", when: (v) => !scriptable(v.entity) && v.technicians === "edit",
    hint: "Technicians must fill it in when they create the record, and can't clear it." },
  { name: "description", label: "Description", type: "textarea", wide: true, help: "Shown to technicians when they edit the field." },
];

/** Turns a label into a key: "Warranty end" -> "warranty_end". */
function keyFrom(label: string): string {
  return label.toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^[^a-z]+/, "").replace(/_+$/, "").slice(0, 63);
}

function FieldTable({ entity, items, canEdit, onEdit, onDelete }: {
  entity: CustomFieldEntity; items: CustomFieldDef[]; canEdit: boolean; onEdit: (f: CustomFieldDef) => void; onDelete: (f: CustomFieldDef) => void;
}) {
  const scripts = scriptable(entity);
  const noun = ENTITIES.find((e) => e.id === entity)!.noun;
  return (
    <Card pad={false}>
      {items.length === 0 ? (
        <p className="px-4 py-6 text-center text-[13px] text-ink-500">No {noun} fields yet.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13.5px]">
            <thead><tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
              <th className="px-4 py-2">Field</th><th className="px-3 py-2">Type</th>
              <th className="px-3 py-2 max-sm:hidden"><span className="inline-flex items-center gap-1">Technicians<HelpTip>Whether technicians see the field on the {noun} and can edit it. A field they only see is set by scripts or the API.</HelpTip></span></th>
              {/* On phones the table keeps the field, its type and the menu; the rest is in the edit form. */}
              <th className="px-3 py-2 max-sm:hidden">
                {scripts
                  ? <span className="inline-flex items-center gap-1">Scripts<HelpTip>The environment variable a script reads the value from, and whether a script can also set it.</HelpTip></span>
                  : "Required"}
              </th>
              <th className="px-3 py-2 text-right max-sm:hidden"><span className="inline-flex items-center gap-1">Values<HelpTip>How many {noun}s have a value in this field.</HelpTip></span></th><th className="w-12" />
            </tr></thead>
            <tbody>
              {items.map((f) => (
                <tr key={f.id} className="border-b border-ink-100 align-top last:border-0">
                  <td className="px-4 py-2.5">
                    <span className="font-medium text-ink-900">{f.label}</span>
                    <span className="block font-mono text-[12px] text-ink-500">{f.key}</span>
                    {f.description && <span className="block text-[12.5px] text-ink-500">{f.description}</span>}
                  </td>
                  <td className="px-3 py-2.5 whitespace-nowrap">{typeLabel(f.type)}{f.type === "select" && <span className="block text-[12px] text-ink-500">{f.options.join(", ")}</span>}</td>
                  <td className="px-3 py-2.5 max-sm:hidden">{f.technicians === "edit" ? "Edit" : f.technicians === "read" ? <Badge>See only</Badge> : <Badge tone="yellow">Hidden</Badge>}</td>
                  <td className="px-3 py-2.5 max-sm:hidden">
                    {!scripts ? (f.required ? <Badge tone="brand">Required</Badge> : <span className="text-ink-400">Optional</span>)
                      : f.scripts === "none" ? <Badge>No access</Badge> : <>
                        <span className="font-mono text-[12px] text-ink-700">{f.env_name}</span>
                        <span className="block text-[12px] text-ink-500">{f.scripts === "read_write" ? "Read and set" : "Read only"}</span>
                      </>}
                  </td>
                  <td className="px-3 py-2.5 text-right tabular-nums max-sm:hidden">{f.value_count}</td>
                  <td className="px-3 py-2.5 text-right">
                    {canEdit && <RowMenu label={f.label} items={[{ label: "Edit", icon: Pencil, onSelect: () => onEdit(f) }, "separator",
                      { label: "Delete", icon: Trash2, danger: true, onSelect: () => onDelete(f) }]} />}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function ScriptsCard() {
  return (
    <Card title="In scripts">
      <div className="space-y-3 text-[13px] text-ink-600">
        <p>Scripts get the values as environment variables: <span className="font-mono text-[12px]">KJ_FIELD_&lt;KEY&gt;</span> for the device's fields and <span className="font-mono text-[12px]">KJ_CLIENT_FIELD_&lt;KEY&gt;</span> for its client's. A device whose agent is too old for this runs the script without them, and the job says so.</p>
        <p>To set a value, print a line starting with <span className="font-mono text-[12px]">KJ-FIELD</span>. An empty value clears the field; a value in double quotes is read as a JSON string, for line breaks.</p>
        <pre className="overflow-x-auto rounded-lg bg-ink-900 p-3 font-mono text-[12px] leading-relaxed text-ink-100">{`$end = $env:KJ_FIELD_WARRANTY_END
Write-Output "KJ-FIELD warranty_end=2027-03-31"
Write-Output "KJ-FIELD bitlocker=On"
Write-Output "KJ-CLIENT-FIELD site_code=HQ"`}</pre>
        <p>Any device of a client can set the client's fields that scripts can set, so treat their values as untrusted input: quote them, and never run them as commands.</p>
        <p>A secret value goes only to a script that has the variable's whole name in its text; one that lists the variables does not get it. Ad hoc code gets it only when the technician who runs it may also reveal secrets. A saved script that names a secret field fails, instead of running without the value, when the value cannot be read or the agent is too old. A secret value a script prints is masked in the job output. Policies can alert on a field with a <span className="font-medium">Custom field</span> condition, or run a check script on a schedule with a <span className="font-medium">Script check</span> condition.</p>
      </div>
    </Card>
  );
}

export default function CustomFields() {
  const invalidate = useInvalidate();
  const { confirm, toast } = useFeedback();
  const canAutomation = useCanEdit("automation.edit");
  const isAdmin = useIsAdmin();
  // What the server accepts: device and client fields need "Edit automation", ticket and contact fields an administrator.
  const creatable = ENTITIES.map((e) => e.id).filter((e) => (scriptable(e) ? canAutomation : isAdmin));
  const [params, setParams] = useSearchParams();
  const tab: CustomFieldEntity = ENTITIES.some((e) => e.id === params.get("entity")) ? params.get("entity") as CustomFieldEntity : "device";
  const setTab = (v: string) => setParams((p) => { p.set("entity", v); return p; }, { replace: true });
  const canEdit = scriptable(tab) ? canAutomation : isAdmin;
  const { data, error, isLoading } = useCustomFieldDefs();
  const [editing, setEditing] = useState<CustomFieldDef | null | undefined>(undefined);
  const items = data?.items ?? [];
  const shown = items.filter((f) => f.entity === tab);
  const noun = ENTITIES.find((e) => e.id === tab)!.noun;

  const remove = async (f: CustomFieldDef) => {
    const n = f.value_count;
    const what = ENTITIES.find((e) => e.id === f.entity)!.noun;
    const uses = scriptable(f.entity) ? ` Conditions and scripts that use ${f.key} stop finding it.` : "";
    if (!(await confirm({
      title: `Delete ${f.label}?`, confirmLabel: "Delete", danger: true,
      message: n ? `${n} ${what} value${n === 1 ? "" : "s"} will be deleted with it.${uses}` : `No ${what} has a value in it.`,
    }))) return;
    try {
      await api.del(`/custom-fields/${f.id}`);
      toast("Custom field deleted");
      invalidate("list", "custom-fields");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  return (
    <>
      <PageHeader icon={ListPlus} title="Custom fields"
        actions={canEdit && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New {noun} field</Button>} />
      <Tabs value={tab} onChange={setTab} tabs={ENTITIES.map((e) => ({ id: e.id, label: e.label, count: items.filter((f) => f.entity === e.id).length }))} />
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : scriptable(tab) ? (
        <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
          <div className="min-w-0">
            <FieldTable entity={tab} items={shown} canEdit={canEdit} onEdit={setEditing} onDelete={(f) => void remove(f)} />
          </div>
          <ScriptsCard />
        </div>
      ) : (
        <>
          <FieldTable entity={tab} items={shown} canEdit={canEdit} onEdit={setEditing} onDelete={(f) => void remove(f)} />
          {!canEdit && <p className="mt-3 text-[13px] text-ink-500">Only administrators can change {noun} fields.</p>}
        </>
      )}
      <RecordForm open={editing !== undefined} onClose={() => setEditing(undefined)} noun="custom field" fields={formFields(creatable, editing?.entity ?? tab)} path="/custom-fields"
        record={editing ?? null} defaults={{ entity: tab, type: "text", technicians: "edit", scripts: tab === "device" ? "read_write" : tab === "client" ? "read" : "none", sort_order: 0, options: [], required: false }}
        transform={(p) => {
          const out = editing ? p : { ...p, key: p.key || keyFrom(String(p.label ?? "")) };
          const entity = editing?.entity ?? out.entity;
          if (!scriptable(entity)) delete out.scripts;
          if (scriptable(entity) || out.technicians !== "edit") out.required = false;
          return out;
        }}
        onSaved={(row) => { invalidate("list", "custom-fields"); if (!editing && row?.entity && row.entity !== tab) setTab(String(row.entity)); }} />
    </>
  );
}
