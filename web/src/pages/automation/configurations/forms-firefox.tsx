// The Firefox section of a configuration (agent protocol 16.36): the common policies by what they do, and any other by
// its name. What each writes, how it is read back, and the checks are in lib/firefoxPolicies.ts.
import { Plus, Trash2 } from "lucide-react";
import { Button, HelpTip, IconButton, Input, Select, Textarea } from "@/components/ui";
import {
  blankOther, cleanName, extensionProblem, FIREFOX, FIREFOX_GROUPS, firefoxDraftOf, firefoxPolicies, firefoxProblems,
  type FirefoxDraft, type FirefoxOther, type FirefoxOtherType,
} from "@/lib/firefoxPolicies";
import { randomId, Segmented, StringList } from "../shared";
import { PolicyRow } from "./fields";
import type { PartDef, PartFieldsProps } from "./forms";

function OtherRow({ o, onChange, onRemove, error }: { o: FirefoxOther; onChange: (o: FirefoxOther) => void; onRemove: () => void; error?: string }) {
  return (
    <li className="space-y-2 px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input value={o.name} placeholder="Homepage\Additional" className="max-w-80 font-mono text-[13px]" aria-label="Policy name"
          onChange={(e) => onChange({ ...o, name: cleanName(e.target.value) })} />
        <Select value={o.type} aria-label="Value type" className="w-36" onChange={(e) => onChange({ ...o, type: e.target.value as FirefoxOtherType })}>
          <option value="bool">True or false</option>
          <option value="text">Text</option>
          <option value="number">Number</option>
          <option value="list">List</option>
          <option value="json">JSON</option>
        </Select>
        <IconButton size="sm" icon={Trash2} label="Remove this policy" onClick={onRemove} className="ml-auto" />
      </div>
      {o.type === "text" && <Input value={o.text} placeholder="Value" aria-label="Value" className="font-mono text-[13px]" onChange={(e) => onChange({ ...o, text: e.target.value })} />}
      {o.type === "number" && <Input value={o.text} inputMode="numeric" placeholder="0" aria-label="Value" className="max-w-40 font-mono text-[13px]" onChange={(e) => onChange({ ...o, text: e.target.value })} />}
      {o.type === "bool" && <Segmented<"true" | "false"> value={o.bool ? "true" : "false"} onChange={(v) => onChange({ ...o, bool: v === "true" })} options={[{ value: "true", label: "True" }, { value: "false", label: "False" }]} />}
      {o.type === "list" && <StringList value={o.list} onChange={(list) => onChange({ ...o, list })} placeholder="Entry" emptyText="No entries yet." />}
      {o.type === "json" && <Textarea value={o.text} rows={5} placeholder={'{ "*": { "installation_mode": "blocked" } }'} aria-label="Value" className="font-mono text-[13px]" onChange={(e) => onChange({ ...o, text: e.target.value })} />}
      {error && <p className="text-xs text-red-600">{error}</p>}
    </li>
  );
}

function FirefoxFields({ draft: f, set, problems }: PartFieldsProps<FirefoxDraft>) {
  return (
    <div className="space-y-4">
      <p className="text-[13px] text-ink-600">
        Firefox reads these when it starts, so users get a change the next time they open it. They work on every device,
        joined to a domain or not. To see what a device's Firefox took, open about:policies in it.
      </p>
      {FIREFOX_GROUPS.map((g) => (
        <section key={g}>
          <h3 className="mb-1.5 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{g}</h3>
          <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
            {FIREFOX.filter((x) => x.group === g).map((x) => (
              <PolicyRow key={x.key} def={x} value={f.curated[x.key]} error={problems[`cur-${x.key}`]} notSet="Not set: Firefox's own default, or what the user chose."
                validate={x.extensions && ((v) => extensionProblem(x.extensions!, v))}
                onChange={(v) => set((d) => ({ ...d, curated: { ...d.curated, [x.key]: v } }))} />
            ))}
          </ul>
        </section>
      ))}
      <section>
        <h3 className="mb-1 flex items-center gap-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
          Other policies
          <HelpTip>
            Any Firefox policy by the name Mozilla's policy list gives it for Windows, such as Homepage\Additional, for what the settings above do not
            cover. Choose JSON for the ones the list shows as REG_MULTI_SZ.
          </HelpTip>
        </h3>
        {f.other.length > 0 && (
          <ul className="mb-2 divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
            {f.other.map((o) => (
              <OtherRow key={o.uid} o={o} error={problems[`oth-${o.uid}`]}
                onChange={(next) => set((d) => ({ ...d, other: d.other.map((x) => (x.uid === o.uid ? next : x)) }))}
                onRemove={() => set((d) => ({ ...d, other: d.other.filter((x) => x.uid !== o.uid) }))} />
            ))}
          </ul>
        )}
        <Button size="sm" icon={Plus} onClick={() => set((d) => ({ ...d, other: [...d.other, blankOther(randomId("oth-"))] }))}>Add a policy</Button>
      </section>
      {problems.policies && <p className="text-[13px] text-red-600">{problems.policies}</p>}
    </div>
  );
}

export const firefoxDef: PartDef<FirefoxDraft> = {
  blank: () => ({ curated: {}, other: [] }),
  draftOf: (s) => firefoxDraftOf(s, () => randomId("oth-")),
  settingsOf: (d) => ({ policies: firefoxPolicies(d) }),
  labelOf: () => "Firefox",
  problemsOf: firefoxProblems,
  conflictKeys: (d) => firefoxPolicies(d).map((p) => `firefox:${p.name.toLowerCase()}`),
  Fields: FirefoxFields,
};
