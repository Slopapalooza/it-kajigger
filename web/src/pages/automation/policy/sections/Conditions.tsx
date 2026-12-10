import { useState } from "react";
import { severityTone, StatusBadge } from "@/components/bits";
import { randomId } from "../../shared";
import { useScriptLibrary } from "../../ScriptPicker";
import { ConditionDrawer, CONDITION_TYPES, conditionSummary, newCondition } from "../ConditionDrawer";
import { IdListView, ListInheritanceNote, PanelHeader, useIdList } from "../frame";
import { clone } from "../inherit";
import type { Condition } from "../types";

export default function ConditionsSection() {
  const list = useIdList<Condition>(["conditions"]);
  const scripts = useScriptLibrary();
  const [editing, setEditing] = useState<{ item: Condition; isNew: boolean; asOverride: boolean } | null>(null);
  const [open, setOpen] = useState(false);
  const start = (item: Condition, isNew: boolean, asOverride: boolean) => {
    setEditing({ item, isNew, asOverride });
    setOpen(true);
  };
  const scriptName = (id: number) => scripts.data?.items.find((s) => s.id === id)?.name ?? `script #${id}`;

  return (
    <>
      <PanelHeader
        title="Conditions"
        help="A condition is a check on each device under this policy, such as high CPU or low disk space. When it is met, the device gets an alert, and the condition can also notify, open a ticket or run a script."
      />
      {list.hasParent && <ListInheritanceNote parentName={list.parentName} noun="conditions" />}
      <IdListView<Condition>
        list={list}
        noun="condition"
        addLabel="Add condition"
        onAdd={() => start(newCondition(randomId("c"), "cpu"), true, false)}
        onEdit={(entry, asOverride) => start(clone(entry.item), false, asOverride)}
        empty="This policy has no conditions, so its devices raise no alerts."
        render={(c) => {
          const extras = [
            (c.notify ?? true) ? null : "no notifications",
            c.create_ticket ? "creates a ticket" : null,
            c.run_script_id ? `runs ${scriptName(c.run_script_id)}` : null,
            (c.auto_reset ?? true) ? null : "stays open until resolved by hand",
          ].filter(Boolean);
          const title = c.name || CONDITION_TYPES[c.type]?.label || c.type;
          // A condition named after what it checks ("Restart pending for 3 days") would repeat its name.
          const sum = conditionSummary(c);
          const parts = [sum.trim().toLowerCase() === title.trim().toLowerCase() ? "" : sum, extras.join(" · ")].filter(Boolean);
          return {
            title,
            meta: <StatusBadge value={c.severity} tones={severityTone} />,
            summary: parts.length > 0 ? <>{parts[0]}{parts[1] && <span className="text-ink-400"> · {parts[1]}</span>}</> : undefined,
          };
        }}
      />
      <ConditionDrawer
        open={open}
        onClose={() => setOpen(false)}
        initial={editing?.item ?? null}
        isNew={editing?.isNew ?? false}
        asOverride={editing?.asOverride ?? false}
        parentName={list.parentName}
        others={list.entries.map((e) => e.item)}
        onSave={list.save}
      />
    </>
  );
}
