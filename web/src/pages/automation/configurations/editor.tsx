// The bundle editor: name and description on top, then a section per part type on the left (like the policy editor),
// each "Not configured" until a part is added, and "Where it applies" last. The sections come from CONFIG_TYPES and
// PART_DEFS, so a new part type shows up here without changes to this file.
import { MapPin, Plus, Trash2 } from "lucide-react";
import { Button, Card, cx, IconButton, Select } from "@/components/ui";
import { CONFIG_TYPE_ORDER, CONFIG_TYPES, DEVICE_CLASS_LABEL, MAX_PARTS, type ConfigType, type Configuration } from "@/lib/configurations";
import { plural } from "@/lib/format";
import { useMode } from "@/lib/scope";
import { PanelHeader } from "../policy/frame";
import { NameFields, newPart, PART_DEFS, WhereFields, type ConfigForm, type FormProblems, type PartDraft, type SetForm } from "./forms";

export const WHERE = "where";
export type EditorSection = ConfigType | typeof WHERE;

/** The section to show: the one asked for if it exists, else the first part type the bundle has, else the first. */
export function pickSection(asked: string | null, f: ConfigForm): EditorSection {
  if (asked === WHERE || CONFIG_TYPE_ORDER.includes(asked as ConfigType)) return asked as EditorSection;
  return f.parts[0]?.type ?? CONFIG_TYPE_ORDER[0]!;
}

/** "Wi-Fi network", "Chrome and Edge": a part type's label inside a sentence. */
const noun = (t: ConfigType) => (t === "wifi" ? "Wi-Fi network" : CONFIG_TYPES[t].label);

function statusOf(t: ConfigType, n: number): string {
  if (!n) return "Not configured";
  return CONFIG_TYPES[t].multiple ? plural(n, t === "wifi" ? "network" : "part") : "Configured";
}

function PartCard({ part, title, canEdit, problems, onChange, onRemove }: {
  part: PartDraft; title: string; canEdit: boolean; problems: Record<string, string>; onChange: (p: PartDraft) => void; onRemove: () => void;
}) {
  const def = PART_DEFS[part.type];
  const Icon = CONFIG_TYPES[part.type].icon;
  // Not the Card title: that is set in capitals, and a network name's case matters.
  return (
    <Card>
      <div className="-mt-1 mb-3 flex items-center gap-2 border-b border-ink-100 pb-2.5">
        <Icon className="size-4 shrink-0 text-ink-400" aria-hidden />
        <h3 className="min-w-0 flex-1 truncate text-sm font-semibold text-ink-900">{title}</h3>
        {part.id === undefined && <span className="text-[11.5px] font-medium text-brand-700">New</span>}
        {canEdit && <IconButton size="sm" icon={Trash2} label={`Remove ${title} from this configuration`} onClick={onRemove} />}
      </div>
      {problems.conflict && <p className="mb-3 text-[13px] text-red-600">{problems.conflict}</p>}
      <def.Fields draft={part.draft} stored={part.stored} problems={problems} set={(fn: (d: any) => any) => onChange({ ...part, draft: fn(part.draft) })} />
    </Card>
  );
}

function TypePanel({ type, form, set, problems, canEdit }: { type: ConfigType; form: ConfigForm; set: SetForm; problems: FormProblems; canEdit: boolean }) {
  const meta = CONFIG_TYPES[type];
  const mine = form.parts.filter((p) => p.type === type);
  const full = form.parts.length >= MAX_PARTS;
  const add = () => set((f) => ({ ...f, parts: [...f.parts, newPart(type)] }));
  const change = (next: PartDraft) => set((f) => ({ ...f, parts: f.parts.map((p) => (p.uid === next.uid ? next : p)) }));
  const remove = (uid: string) => set((f) => ({ ...f, parts: f.parts.filter((p) => p.uid !== uid) }));
  return (
    <div>
      <PanelHeader title={meta.section} description={meta.blurb} />
      {mine.length === 0 ? (
        <div className="rounded-xl border border-dashed border-ink-300 bg-white px-6 py-8 text-center">
          <meta.icon className="mx-auto size-6 text-ink-300" aria-hidden />
          <p className="mt-2 text-sm font-medium text-ink-800">Not configured</p>
          <p className="mt-0.5 text-[13px] text-ink-500">This configuration leaves {meta.section} alone: devices keep what they have.</p>
          {canEdit && (
            <Button className="mt-3" variant="primary" icon={Plus} disabled={full} onClick={add}>
              {meta.multiple ? `Add ${noun(type)}` : `Configure ${meta.section}`}
            </Button>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          {mine.map((p) => (
            <PartCard key={p.uid} part={p} title={meta.multiple ? PART_DEFS[type].labelOf(p.draft) : meta.section} canEdit={canEdit}
              problems={problems.parts[p.uid] ?? {}} onChange={change} onRemove={() => remove(p.uid)} />
          ))}
          {canEdit && meta.multiple && <Button icon={Plus} disabled={full} onClick={add}>Add {noun(type)}</Button>}
          {mine.some((p) => p.id) && canEdit && (
            <p className="text-[12.5px] text-ink-500">
              Devices undo a saved part you remove once you save: values go back to what they were, and networks it added are removed.
            </p>
          )}
        </div>
      )}
    </div>
  );
}

export function BundleEditor({ form, set, problems, editing, canEdit, section, onSection }: {
  form: ConfigForm; set: SetForm; problems: FormProblems; editing?: Configuration; canEdit: boolean;
  section: EditorSection; onSection: (s: EditorSection) => void;
}) {
  const { single } = useMode();
  const sections: { id: EditorSection; label: string; icon: typeof MapPin; status: string; on: boolean; bad: boolean }[] = [
    ...CONFIG_TYPE_ORDER.map((t) => {
      const mine = form.parts.filter((p) => p.type === t);
      return {
        id: t as EditorSection, label: CONFIG_TYPES[t].section, icon: CONFIG_TYPES[t].icon, status: statusOf(t, mine.length), on: mine.length > 0,
        bad: mine.some((p) => problems.parts[p.uid]),
      };
    }),
    {
      id: WHERE, label: "Where it applies", icon: MapPin, on: true, bad: !!problems.general.clients,
      status: `${single ? "" : form.all_clients ? "All clients · " : `${plural(form.client_ids.length, "client")} · `}${DEVICE_CLASS_LABEL[form.device_class]}`,
    },
  ];
  return (
    <div className="space-y-4">
      <Card>
        <NameFields form={form} set={set} problems={problems.general} />
      </Card>
      {problems.general.parts && <p className="text-[13px] text-red-600">{problems.general.parts}</p>}
      <div className="grid items-start gap-4 lg:grid-cols-[250px_minmax(0,1fr)]">
        {/* On narrow screens the section list would push the fields far down, so it becomes a select. */}
        <Select aria-label="Configuration section" className="lg:hidden" value={section} onChange={(e) => onSection(e.target.value as EditorSection)}>
          {sections.map((s) => <option key={s.id} value={s.id}>{s.label} ({s.status})</option>)}
        </Select>
        <nav aria-label="Configuration sections" className="rounded-xl border border-ink-200 bg-white p-1.5 shadow-card max-lg:hidden lg:sticky lg:top-0">
          {sections.map((s) => {
            const active = s.id === section;
            return (
              <button
                key={s.id}
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => onSection(s.id)}
                className={cx(
                  "flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13.5px] transition-colors",
                  s.id === WHERE && "mt-1.5 border-t border-ink-100",
                  active ? "bg-brand-50 font-medium text-brand-800" : "text-ink-700 hover:bg-ink-50",
                )}
              >
                <s.icon className={cx("size-4 shrink-0", active ? "text-brand-600" : s.on ? "text-ink-500" : "text-ink-300")} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{s.label}</span>
                  <span className={cx("block truncate text-[11.5px] font-normal", s.id !== WHERE && s.on ? "text-brand-700" : "text-ink-400")}>{s.status}</span>
                </span>
                {s.bad && <span className="size-2 shrink-0 rounded-full bg-red-500" aria-label="needs attention" />}
              </button>
            );
          })}
        </nav>
        <div className="min-w-0">
          {section === WHERE ? (
            <div>
              <PanelHeader title="Where it applies" description="Which clients' devices may get it, and which of a policy's devices do." />
              <Card><WhereFields form={form} set={set} problems={problems.general} editing={editing} /></Card>
            </div>
          ) : (
            <TypePanel type={section} form={form} set={set} problems={problems} canEdit={canEdit} />
          )}
        </div>
      </div>
    </div>
  );
}
