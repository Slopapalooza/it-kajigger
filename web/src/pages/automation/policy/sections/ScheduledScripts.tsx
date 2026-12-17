import { useEffect, useState } from "react";
import { ScriptVariables } from "@/components/jobs";
import { Badge, Button, ErrorNote, Field, Input, Modal, Select } from "@/components/ui";
import { useLibraryFiles } from "@/lib/library";
import { describeSchedule, ScheduleEditor, validateSchedule } from "../../ScheduleEditor";
import { ScriptSelect, useScriptLibrary } from "../../ScriptPicker";
import { randomId } from "../../shared";
import { IdListView, ListInheritanceNote, PanelHeader, useIdList } from "../frame";
import { clone } from "../inherit";
import type { ScheduledScript } from "../types";

function ScheduledScriptDialog({ open, onClose, initial, isNew, asOverride, parentName, onSave }: {
  open: boolean; onClose: () => void; initial: ScheduledScript | null; isNew: boolean; asOverride: boolean; parentName: string; onSave: (s: ScheduledScript) => void;
}) {
  const scripts = useScriptLibrary(open);
  const [s, setS] = useState<ScheduledScript | null>(initial);
  const [nameTouched, setNameTouched] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (open) {
      setS(initial);
      setNameTouched(!isNew);
      setError(null);
    }
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!s) return null;
  const script = scripts.data?.items.find((x) => x.id === s.script_id);
  const variables = script?.variables ?? [];

  const submit = () => {
    if (!s.script_id) return setError("Choose a script to run.");
    const problem = validateSchedule(s.schedule);
    if (problem) return setError(problem);
    const names = new Set(variables.map((v) => v.name));
    const values = Object.fromEntries(Object.entries(s.variables ?? {}).filter(([k, v]) => names.has(k) && v !== ""));
    const missing = variables.find((v) => v.required && v.type !== "checkbox" && !(values[v.name] ?? v.default));
    if (missing) return setError(`Enter a value for ${missing.label || missing.name}.`);
    const out: ScheduledScript = { ...s, name: s.name.trim() || script?.name || "Scheduled script", variables: values };
    if (!out.run_as) delete out.run_as;
    if (!Object.keys(values).length) delete out.variables;
    onSave(out);
    onClose();
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={isNew ? "Schedule a script" : asOverride ? `Override: ${initial?.name}` : `Edit: ${initial?.name}`}
      description={asOverride ? `Saving creates this policy's own version. ${parentName} is not changed.` : undefined}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={submit}>{isNew ? "Add scheduled script" : asOverride ? "Override" : "Apply"}</Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Script" required>
            <ScriptSelect
              value={s.script_id || null}
              onChange={(id, row) => setS({ ...s, script_id: id ?? 0, variables: {}, name: nameTouched ? s.name : row?.name ?? "" })}
            />
          </Field>
          <Field label="Name" help="Shown on the jobs this creates.">
            <Input value={s.name} maxLength={120} placeholder={script?.name} onChange={(e) => { setS({ ...s, name: e.target.value }); setNameTouched(true); }} />
          </Field>
        </div>
        {script?.description && <p className="-mt-2 text-[12.5px] text-ink-500">{script.description}</p>}
        <div>
          <div className="mb-1 text-[13px] font-medium text-ink-700">Schedule</div>
          <ScheduleEditor
            value={s.schedule}
            onChange={(schedule) => setS({ ...s, schedule })}
            typeLabels={{ onboarding: "Once per device, when it first gets this policy", manual: "Not scheduled (kept for later)" }}
          />
        </div>
        {variables.length > 0 && (
          <div>
            <div className="mb-1.5 text-[13px] font-medium text-ink-700">Variables</div>
            <ScriptVariables variables={variables} values={s.variables ?? {}} onChange={(v) => setS({ ...s, variables: v })} />
          </div>
        )}
        <Field label="Run as" className="max-w-xs">
          <Select value={s.run_as ?? ""} onChange={(e) => setS({ ...s, run_as: e.target.value || undefined })}>
            <option value="">Script default{script ? ` (${script.default_run_as === "user" ? "signed-in user" : "system"})` : ""}</option>
            <option value="system">System</option>
            <option value="user">Signed-in user</option>
          </Select>
        </Field>
        {error && <ErrorNote error={new Error(error)} />}
      </div>
    </Modal>
  );
}

export default function ScheduledScriptsSection() {
  const list = useIdList<ScheduledScript>(["scripts"]);
  const scripts = useScriptLibrary();
  const typeOf = (s: ScheduledScript, name: string) => scripts.data?.items.find((x) => x.id === s.script_id)?.variables?.find((v) => v.name === name)?.type;
  // Library file values are file IDs: the summary shows the files' names.
  const library = useLibraryFiles(list.entries.some((e) => Object.keys(e.item.variables ?? {}).some((k) => typeOf(e.item, k) === "file")));
  const fileName = (id: string) => library.data?.items.find((f) => String(f.id) === id)?.name ?? `file #${id}`;
  const [editing, setEditing] = useState<{ item: ScheduledScript; isNew: boolean; asOverride: boolean } | null>(null);
  const [open, setOpen] = useState(false);
  const start = (item: ScheduledScript, isNew: boolean, asOverride: boolean) => {
    setEditing({ item, isNew, asOverride });
    setOpen(true);
  };
  return (
    <>
      <PanelHeader title="Scheduled scripts" help="Scripts from the library that run on a schedule on every device under this policy. For a schedule across chosen clients or devices, use Scheduled tasks." />
      {list.hasParent && <ListInheritanceNote parentName={list.parentName} noun="scheduled scripts" />}
      <IdListView<ScheduledScript>
        list={list}
        noun="scheduled script"
        addLabel="Schedule a script"
        onAdd={() => start({ id: randomId("s"), name: "", script_id: 0, schedule: { type: "weekly", days: [1], time: "09:00" } }, true, false)}
        onEdit={(entry, asOverride) => start(clone(entry.item), false, asOverride)}
        empty="No scripts are scheduled by this policy."
        render={(s) => {
          const script = scripts.data?.items.find((x) => x.id === s.script_id);
          const missing = scripts.data && !script && s.script_id > 0;
          const vars = Object.entries(s.variables ?? {});
          return {
            title: s.name || script?.name || "Scheduled script",
            meta: missing ? <Badge tone="red">Script archived or deleted</Badge> : undefined,
            summary: (
              <>
                {describeSchedule(s.schedule)}
                {script && script.name !== s.name && <> · runs {script.name}</>}
                {s.run_as && <> · as {s.run_as === "user" ? "the signed-in user" : "system"}</>}
                {vars.length > 0 && (
                  <span className="text-ink-400"> · {vars.map(([k, v]) => `${k}=${typeOf(s, k) === "secret" ? "••••" : typeOf(s, k) === "file" ? fileName(v) : v}`).join(", ")}</span>
                )}
              </>
            ),
          };
        }}
      />
      <ScheduledScriptDialog
        open={open}
        onClose={() => setOpen(false)}
        initial={editing?.item ?? null}
        isNew={editing?.isNew ?? false}
        asOverride={editing?.asOverride ?? false}
        parentName={list.parentName}
        onSave={list.save}
      />
    </>
  );
}
