// Full-page script editor: details, code, run-time variables, test run, and version history.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowLeft, ArrowUp, FlaskConical, History, Plus, RotateCcw, Save, SquareTerminal, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { CodeEditor } from "@/components/code";
import { TagsInput } from "@/components/form";
import { JobDrawer, ScriptVariables, SECRET_PLACEHOLDER } from "@/components/jobs";
import { LibraryFileSelect } from "@/components/LibraryFileSelect";
import { Badge, Button, Card, Checkbox, cx, Drawer, EmptyState, ErrorNote, Field, HelpTip, IconButton, Input, Loading, Modal, PageHeader, Select, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage, type List } from "@/lib/api";
import { fmtDateTime, fmtDuration, plural, timeAgo } from "@/lib/format";
import { useCan, useCanWrite, useInvalidate, useScope } from "@/lib/scope";
import { deviceLabel, DevicePickerDialog, type PickedDevice } from "./DevicePicker";
import { LANGUAGES, useScriptLibrary, type ScriptDetail, type ScriptVariable } from "./ScriptPicker";
import { isJsonEqual, randomId, SaveBar, useUnsavedGuard } from "./shared";

type VarRow = Required<Pick<ScriptVariable, "name" | "label" | "type" | "default" | "required">> & { options: string[]; key: string };

type Form = {
  name: string; description: string; category: string; language: string; os: string; default_run_as: string;
  timeout_seconds: number | undefined; content: string; variables: VarRow[];
};

const VAR_TYPES: { value: string; label: string }[] = [
  { value: "string", label: "Text" }, { value: "integer", label: "Whole number" }, { value: "decimal", label: "Decimal number" },
  { value: "checkbox", label: "Checkbox" }, { value: "date", label: "Date" }, { value: "dropdown", label: "Dropdown" },
  { value: "ip", label: "IP address" }, { value: "secret", label: "Secret (masked)" }, { value: "file", label: "Library file" },
];

const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

const blank: Form = {
  name: "", description: "", category: "", language: "powershell", os: "windows", default_run_as: "system", timeout_seconds: 900, content: "", variables: [],
};

function fromScript(s: ScriptDetail): Form {
  return {
    name: s.name ?? "", description: s.description ?? "", category: s.category ?? "", language: s.language, os: s.os, default_run_as: s.default_run_as,
    timeout_seconds: s.timeout_seconds, content: s.content ?? "",
    variables: (s.variables ?? []).map((v) => ({
      key: randomId("v"), name: v.name ?? "", label: v.label ?? "", type: v.type || "string", default: v.default ?? "", required: !!v.required, options: v.options ?? [],
    })),
  };
}

/** The payload sent to the server (and compared for unsaved changes). */
function toPayload(f: Form) {
  return {
    name: f.name.trim(), description: f.description.trim(), category: f.category.trim(), language: f.language, os: f.os, default_run_as: f.default_run_as,
    timeout_seconds: f.timeout_seconds, content: f.content,
    variables: f.variables.map((v) => ({
      name: v.name.trim(), label: v.label.trim(), type: v.type, default: v.default, required: v.required,
      ...(v.type === "dropdown" ? { options: v.options } : {}),
    })),
  };
}

function variableProblems(vars: VarRow[]): Record<string, string> {
  const out: Record<string, string> = {};
  const seen = new Set<string>();
  for (const v of vars) {
    const name = v.name.trim();
    if (!name) out[v.key] = "Give the variable a name.";
    else if (!ENV_NAME.test(name)) out[v.key] = "Use letters, digits, and underscores only, and do not start with a digit.";
    else if (name.length > 64) out[v.key] = "Names are limited to 64 characters.";
    else if (seen.has(name.toUpperCase())) out[v.key] = "Another variable already uses this name.";
    else if (v.type === "dropdown" && v.options.length === 0) out[v.key] = "Add at least one dropdown option.";
    else if (v.type === "dropdown" && v.default && !v.options.includes(v.default)) out[v.key] = "The default must be one of the options.";
    seen.add(name.toUpperCase());
  }
  return out;
}

/** How a script reads a variable, shown as a hint next to its name. */
function envReference(language: string, name: string): string {
  const n = name || "NAME";
  if (language === "powershell") return `$env:${n}`;
  if (language === "cmd") return `%${n}%`;
  if (language === "python") return `os.environ["${n}"]`;
  return `$${n}`;
}

type Version = { id: number; content: string; created_at: string; created_by_name: string | null };

function VersionHistory({ scriptId, open, onClose, language, current, onRestore, canRestore }: {
  scriptId: number; open: boolean; onClose: () => void; language: string; current: string; onRestore: (content: string) => void; canRestore: boolean;
}) {
  const { data, error, isLoading } = useQuery({
    queryKey: ["script-versions", scriptId],
    queryFn: () => api.get<List<Version>>(`/rmm/scripts/${scriptId}/versions`),
    enabled: open,
  });
  const [selected, setSelected] = useState<number | null>(null);
  useEffect(() => {
    if (open) setSelected(null);
  }, [open]);
  const versions = data?.items ?? [];
  const shown = versions.find((v) => v.id === selected) ?? versions[0];
  return (
    <Drawer
      open={open}
      onClose={onClose}
      width="max-w-3xl"
      title="Version history"
      footer={shown && canRestore ? (
        <>
          <span className="mr-auto text-[12.5px] text-ink-500">Restoring puts this code in the editor. Nothing is saved until you save the script.</span>
          <Button variant="primary" icon={RotateCcw} disabled={shown.content === current} onClick={() => { onRestore(shown.content); onClose(); }}>
            {shown.content === current ? "Same as the editor" : "Restore into editor"}
          </Button>
        </>
      ) : undefined}
    >
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : versions.length === 0 ? (
        <EmptyState icon={History} title="No earlier versions">A version is kept each time the script's code is changed and saved.</EmptyState>
      ) : (
        <div className="space-y-3">
          <ul className="max-h-52 divide-y divide-ink-100 overflow-y-auto rounded-lg border border-ink-200">
            {versions.map((v, i) => (
              <li key={v.id}>
                <button
                  type="button"
                  onClick={() => setSelected(v.id)}
                  aria-current={shown?.id === v.id}
                  className={cx("flex w-full items-center justify-between gap-3 px-3 py-2 text-left text-[13px] hover:bg-ink-50", shown?.id === v.id && "bg-brand-50 hover:bg-brand-50")}
                >
                  <span className="font-medium text-ink-900">Version {versions.length - i}</span>
                  <span className="min-w-0 flex-1 truncate text-ink-500">{v.created_by_name ? `by ${v.created_by_name}` : "Author unknown"} · {plural(v.content.split("\n").length, "line")}</span>
                  <span className="shrink-0 text-ink-500">replaced {fmtDateTime(v.created_at)}</span>
                </button>
              </li>
            ))}
          </ul>
          {shown && <CodeEditor value={shown.content} language={language} readOnly height="52vh" />}
        </div>
      )}
    </Drawer>
  );
}

function VariablesBuilder({ form, setForm, problems, disabled }: { form: Form; setForm: (f: Form) => void; problems: Record<string, string>; disabled: boolean }) {
  const vars = form.variables;
  const update = (key: string, patch: Partial<VarRow>) => setForm({ ...form, variables: vars.map((v) => (v.key === key ? { ...v, ...patch } : v)) });
  const move = (i: number, dir: -1 | 1) => {
    const next = [...vars];
    const [row] = next.splice(i, 1);
    next.splice(i + dir, 0, row!);
    setForm({ ...form, variables: next });
  };
  const add = () => setForm({ ...form, variables: [...vars, { key: randomId("v"), name: "", label: "", type: "string", default: "", required: false, options: [] }] });
  return (
    <Card
      title="Variables"
      help={vars.length > 0 ? <>Asked for when the script runs, and passed to it as environment variables, for example <code className="font-mono">{envReference(form.language, "DAYS")}</code>. A secret value, as a default or saved with a task or policy, is stored encrypted and never shown again.</> : undefined}
      actions={!disabled && <Button size="sm" icon={Plus} onClick={add}>Add variable</Button>}
    >
      {vars.length === 0 ? (
        <p className="text-[13px] text-ink-500">
          Variables are asked for when the script runs and reach it as environment variables, for example <code className="rounded bg-ink-100 px-1 py-0.5 font-mono text-[12px]">{envReference(form.language, "DAYS")}</code>. This script has none.
        </p>
      ) : (
        <ul className="space-y-3">
          {vars.map((v, i) => (
            <li key={v.key} className={cx("rounded-lg border p-3", problems[v.key] ? "border-red-300 bg-red-50/40" : "border-ink-200 bg-ink-50/40")}>
              <div className="grid gap-3 sm:grid-cols-[1fr_1fr_170px_auto]">
                <Field label="Name" hint={<code className="font-mono text-[11px]">{envReference(form.language, v.name.trim())}</code>}>
                  <Input className="font-mono" placeholder="DAYS" value={v.name} disabled={disabled} aria-invalid={!!problems[v.key]} onChange={(e) => update(v.key, { name: e.target.value })} />
                </Field>
                <Field label="Label" help="What the run dialog asks for. Empty uses the name.">
                  <Input placeholder={v.name || "Older than (days)"} value={v.label} disabled={disabled} onChange={(e) => update(v.key, { label: e.target.value })} />
                </Field>
                <Field label="Type">
                  <Select
                    value={v.type}
                    disabled={disabled}
                    onChange={(e) => {
                      const type = e.target.value;
                      // A library file's default is a file's ID, so it does not carry over to or from another type.
                      // A stored secret default is never shown, so it does not carry over to another type either.
                      const fresh = v.type === "checkbox" || v.type === "file" || type === "file" || v.default === SECRET_PLACEHOLDER;
                      update(v.key, { type, default: type === "checkbox" ? (v.default === "true" ? "true" : "false") : fresh ? "" : v.default });
                    }}
                  >
                    {VAR_TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
                  </Select>
                </Field>
                {!disabled && (
                  <div className="flex items-start gap-0.5 sm:pt-6">
                    <IconButton size="sm" label="Move up" icon={ArrowUp} disabled={i === 0} onClick={() => move(i, -1)} />
                    <IconButton size="sm" label="Move down" icon={ArrowDown} disabled={i === vars.length - 1} onClick={() => move(i, 1)} />
                    <IconButton size="sm" label="Remove variable" icon={Trash2} onClick={() => setForm({ ...form, variables: vars.filter((x) => x.key !== v.key) })} />
                  </div>
                )}
              </div>
              {v.type === "dropdown" && (
                <Field label="Options" className="mt-3" hint="Press Enter after each option.">
                  {disabled ? <p className="text-[13px] text-ink-700">{v.options.join(", ") || "None"}</p> : <TagsInput value={v.options} onChange={(options) => update(v.key, { options })} placeholder="Add an option and press Enter" />}
                </Field>
              )}
              <div className="mt-3 flex flex-wrap items-end gap-x-5 gap-y-3">
                <Field
                  label="Default value"
                  className={v.type === "file" ? "w-full max-w-md" : "w-64"}
                  hint={v.type === "file" ? "On the device this variable holds the file's full path (an unpacked zip's folder)." : undefined}
                >
                  {v.type === "file" ? (
                    <LibraryFileSelect value={v.default} disabled={disabled} emptyLabel="No default" onChange={(id) => update(v.key, { default: id })} />
                  ) : v.type === "checkbox" ? (
                    <Select value={v.default === "true" ? "true" : "false"} disabled={disabled} onChange={(e) => update(v.key, { default: e.target.value })}>
                      <option value="false">Unchecked</option>
                      <option value="true">Checked</option>
                    </Select>
                  ) : v.type === "dropdown" ? (
                    <Select value={v.default} disabled={disabled} onChange={(e) => update(v.key, { default: e.target.value })}>
                      <option value="">No default</option>
                      {v.options.map((o) => <option key={o} value={o}>{o}</option>)}
                    </Select>
                  ) : v.type === "secret" ? (
                    // Stored encrypted and never shown again: the server returns a placeholder for a default that is set.
                    <span className="flex items-center gap-2">
                      <Input
                        type="password"
                        autoComplete="new-password"
                        placeholder={v.default === SECRET_PLACEHOLDER ? "Set (stored encrypted). Type to replace." : "Leave blank; ask at run time"}
                        value={v.default === SECRET_PLACEHOLDER ? "" : v.default}
                        disabled={disabled}
                        onChange={(e) => update(v.key, { default: e.target.value })}
                      />
                      {v.default === SECRET_PLACEHOLDER && !disabled && (
                        <button type="button" className="shrink-0 text-[12.5px] font-medium text-brand-700 hover:underline" onClick={() => update(v.key, { default: "" })}>Clear</button>
                      )}
                    </span>
                  ) : (
                    <Input
                      type={v.type === "integer" || v.type === "decimal" ? "number" : v.type === "date" ? "date" : "text"}
                      step={v.type === "decimal" ? "any" : undefined}
                      autoComplete="off"
                      value={v.default}
                      disabled={disabled}
                      onChange={(e) => update(v.key, { default: e.target.value })}
                    />
                  )}
                </Field>
                {v.type !== "checkbox" && (
                  <div className="pb-2"><Checkbox checked={v.required} disabled={disabled} onChange={(required) => update(v.key, { required })} label="Required" /></div>
                )}
              </div>
              {problems[v.key] && <p className="mt-2 text-xs font-medium text-red-700">{problems[v.key]}</p>}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function TestRunDialog({ open, onClose, device, onChangeDevice, form, onStarted }: {
  open: boolean; onClose: () => void; device: PickedDevice | null; onChangeDevice: () => void; form: Form; onStarted: (jobId: number) => void;
}) {
  const [values, setValues] = useState<Record<string, string>>({});
  const [runAs, setRunAs] = useState(form.default_run_as);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (open) {
      setError(null);
      setRunAs(form.default_run_as);
    }
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  // A test run sends the code as ad hoc code, which cannot use a stored secret default: that value has to be typed.
  const variables = toPayload(form).variables.filter((v) => ENV_NAME.test(v.name))
    .map((v) => (v.type === "secret" && v.default === SECRET_PLACEHOLDER ? { ...v, default: "" } : v));
  const run = async () => {
    if (!device) return;
    const resolved: Record<string, string> = {};
    // Library file variables go apart: the server checks each file against the device and sends it with the job, and
    // the variable holds its path on the device.
    const files: Record<string, string> = {};
    for (const v of variables) {
      const val = values[v.name] ?? v.default ?? "";
      if (v.required && val === "" && v.type !== "checkbox") {
        setError(new Error(`${v.type === "file" ? "Choose a library file" : "Enter a value"} for ${v.label || v.name}.`));
        return;
      }
      if (v.type === "file") {
        if (val !== "") files[v.name] = val;
        continue;
      }
      resolved[v.name] = v.type === "checkbox" ? (val === "true" ? "true" : "false") : val;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ job_id: number }>(`/rmm/devices/${device.id}/run`, {
        language: form.language,
        content: form.content,
        variables: resolved,
        ...(Object.keys(files).length ? { files } : {}),
        name: `Test run: ${form.name.trim() || "untitled script"}`,
        run_as: runAs,
        timeout_seconds: form.timeout_seconds,
      });
      onStarted(res.job_id);
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Test run"
      description="Runs the code as it is in the editor now, including unsaved changes."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={FlaskConical} loading={busy} disabled={!device} onClick={run}>Run test</Button>
        </>
      }
    >
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-3 rounded-lg border border-ink-200 bg-ink-50/60 px-3 py-2.5">
          <div className="min-w-0">
            <div className="text-[12px] text-ink-500">Device</div>
            <div className="truncate text-sm font-medium text-ink-900">{device ? deviceLabel(device) : "None chosen"}</div>
            {device && <div className="truncate text-[12px] text-ink-500">{device.client_name}{device.online ? "" : " · offline, the job waits until it reconnects"}</div>}
          </div>
          <Button size="sm" onClick={onChangeDevice}>Change</Button>
        </div>
        {variables.length > 0 && <ScriptVariables variables={variables} values={values} onChange={setValues} />}
        <Field label="Run as" hint={runAs === "user" ? "Fails on a device where nobody is signed in." : undefined}>
          <Select value={runAs} onChange={(e) => setRunAs(e.target.value)}>
            <option value="system">System</option>
            <option value="user">Signed-in user</option>
          </Select>
        </Field>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

function Editor({ id }: { id: number | null }) {
  const scope = useScope();
  const navigate = useNavigate();
  const writable = useCanWrite();
  const canWrite = useCan("automation.edit") && writable;
  const canRun = useCan("devices.run") && writable;
  const invalidate = useInvalidate();
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const library = useScriptLibrary();
  const { data, error, isLoading } = useQuery({ queryKey: ["script", id], queryFn: () => api.get<ScriptDetail>(`/rmm/scripts/${id}`), enabled: id !== null });

  const [form, setForm] = useState<Form>(blank);
  const [baseline, setBaseline] = useState<Form>(blank);
  const [loadedId, setLoadedId] = useState<number | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [showErrors, setShowErrors] = useState(false);
  const [history, setHistory] = useState(false);
  const [picking, setPicking] = useState(false);
  const [testDevice, setTestDevice] = useState<PickedDevice | null>(null);
  const [testOpen, setTestOpen] = useState(false);
  const [jobId, setJobId] = useState<number | null>(null);

  useEffect(() => {
    if (data && loadedId !== data.id) {
      const f = fromScript(data);
      setForm(f);
      setBaseline(f);
      setLoadedId(data.id);
    }
  }, [data, loadedId]);

  const dirty = !isJsonEqual(toPayload(form), toPayload(baseline));
  const guard = useUnsavedGuard(dirty && canWrite);
  const archived = !!data?.archived_at;
  const readOnly = !canWrite || archived;
  const problems = useMemo(() => variableProblems(form.variables), [form.variables]);
  const categories = useMemo(() => [...new Set((library.data?.items ?? []).map((s) => s.category))].sort(), [library.data]);

  const nameError = !form.name.trim() ? "Give the script a name." : null;
  const timeoutError = form.timeout_seconds === undefined || !Number.isInteger(form.timeout_seconds) || form.timeout_seconds < 5 || form.timeout_seconds > 86400
    ? "Enter a whole number of seconds between 5 and 86,400 (24 hours)." : null;
  const invalid = !!nameError || !!timeoutError || Object.keys(problems).length > 0;

  const save = async () => {
    setShowErrors(true);
    if (invalid) {
      setSaveError("Fix the highlighted fields before saving.");
      return;
    }
    setSaving(true);
    setSaveError(null);
    try {
      const payload = toPayload(form);
      const row = id === null
        ? await api.post<ScriptDetail>("/rmm/scripts", payload)
        : await api.patch<ScriptDetail>(`/rmm/scripts/${id}`, payload);
      toast(id === null ? "Script created" : "Script saved");
      invalidate("list", "scripts-picker", "script-versions");
      if (id === null) {
        guard.bypass(() => navigate(scope.to(`/scripts/${row.id}`), { replace: true }));
      } else {
        const f = fromScript({ ...data!, ...row });
        setForm(f);
        setBaseline(f);
        setShowErrors(false);
        void qc.invalidateQueries({ queryKey: ["script", id] });
      }
    } catch (e) {
      setSaveError(errorMessage(e));
    } finally {
      setSaving(false);
    }
  };

  const restore = async () => {
    try {
      await api.post(`/rmm/scripts/${id}/restore`);
      toast("Script restored");
      invalidate("list", "scripts-picker");
      void qc.invalidateQueries({ queryKey: ["script", id] });
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const startTest = () => {
    if (!form.content.trim()) {
      toast("Write some code before running a test.", "error");
      return;
    }
    if (testDevice) setTestOpen(true);
    else setPicking(true);
  };

  if (id !== null && noPage(error, data)) {
    return (
      <>
        <BackLink to={scope.to("/scripts")} />
        <ErrorNote error={error} />
      </>
    );
  }
  if (id !== null && (isLoading || loadedId !== id)) return <Loading />;

  const set = <K extends keyof Form>(k: K, v: Form[K]) => setForm((f) => ({ ...f, [k]: v }));

  return (
    <>
      <BackLink to={scope.to("/scripts")} />
      <PageHeader
        icon={SquareTerminal}
        title={id === null ? "New script" : baseline.name || "Script"}
        subtitle={
          id === null ? undefined : (
            <>
              {data?.builtin && (
                <span className="inline-flex items-center gap-1">
                  <Badge tone="blue">Built-in</Badge>
                  <HelpTip>Ships with IT-Kajigger. Your changes to it are kept: later releases do not overwrite a built-in script.</HelpTip>
                </span>
              )}
              {archived && <Badge>Archived</Badge>}
              {data && <span>Updated {timeAgo(data.updated_at)}{data.updated_by_name ? ` by ${data.updated_by_name}` : ""}</span>}
            </>
          )
        }
        actions={
          <>
            {id !== null && <Button icon={History} onClick={() => setHistory(true)}>Version history</Button>}
            {canRun && !archived && <Button icon={FlaskConical} onClick={startTest}>Test run</Button>}
            {canWrite && archived && <Button icon={RotateCcw} onClick={restore}>Restore</Button>}
            {!readOnly && <Button variant="primary" icon={Save} loading={saving} disabled={id !== null && !dirty} onClick={save}>{id === null ? "Create script" : "Save"}</Button>}
          </>
        }
      />
      {archived && <div className="mb-4 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">This script is archived and cannot be edited or run. Restore it to use it again.</div>}
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_330px]">
        <div className="order-2 min-w-0 space-y-4 xl:order-1">
          <Card title="Code" actions={<span className="text-[12px] text-ink-400">{form.content ? plural(form.content.split("\n").length, "line") : "Empty"}</span>} pad={false}>
            <div className="p-3">
              <CodeEditor value={form.content} onChange={(v) => set("content", v)} language={form.language} readOnly={readOnly} height="460px" />
            </div>
          </Card>
          <VariablesBuilder form={form} setForm={setForm} problems={showErrors ? problems : {}} disabled={readOnly} />
        </div>
        <div className="order-1 xl:order-2">
          <Card title="Details">
            <fieldset disabled={readOnly} className="space-y-3.5">
              <Field label="Name" required error={showErrors ? nameError : undefined}>
                <Input value={form.name} maxLength={200} placeholder="Clear print queue" onChange={(e) => set("name", e.target.value)} autoFocus={id === null} />
              </Field>
              <Field label="Description">
                <Textarea rows={3} value={form.description} onChange={(e) => set("description", e.target.value)} />
              </Field>
              <Field label="Category" hint="Pick an existing category or type a new one.">
                <Input list="script-categories" value={form.category} placeholder="General" onChange={(e) => set("category", e.target.value)} />
                <datalist id="script-categories">{categories.map((c) => <option key={c} value={c} />)}</datalist>
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="Language">
                  <Select value={form.language} disabled={readOnly} onChange={(e) => set("language", e.target.value)}>
                    {LANGUAGES.map((l) => <option key={l.value} value={l.value}>{l.label}</option>)}
                  </Select>
                </Field>
                <Field label="Operating system" help="The system the script is written for, shown in the library. Running it on another system is not blocked.">
                  <Select value={form.os} disabled={readOnly} onChange={(e) => set("os", e.target.value)}>
                    <option value="windows">Windows</option>
                    <option value="linux">Linux</option>
                    <option value="macos">macOS</option>
                    <option value="any">Any</option>
                  </Select>
                </Field>
              </div>
              <Field
                label="Runs as by default"
                help="System runs with full rights, without access to the user's desktop. Signed-in user runs in the session of whoever is signed in. Tasks, policies and test runs can choose differently."
                hint={form.default_run_as === "user" ? "Fails on a device where nobody is signed in." : undefined}
              >
                <Select value={form.default_run_as} disabled={readOnly} onChange={(e) => set("default_run_as", e.target.value)}>
                  <option value="system">System</option>
                  <option value="user">Signed-in user</option>
                </Select>
              </Field>
              <Field
                label="Timeout (seconds)"
                error={showErrors ? timeoutError : undefined}
                hint={form.timeout_seconds ? `The job is stopped after ${fmtDuration(form.timeout_seconds)}.` : undefined}
              >
                <Input type="number" min={5} max={86400} value={form.timeout_seconds ?? ""} onChange={(e) => set("timeout_seconds", e.target.value === "" ? undefined : Number(e.target.value))} />
              </Field>
            </fieldset>
          </Card>
        </div>
      </div>
      {!readOnly && (
        <SaveBar
          dirty={dirty}
          saving={saving}
          error={saveError}
          onSave={save}
          onDiscard={id === null ? undefined : () => { setForm(baseline); setSaveError(null); setShowErrors(false); }}
          saveLabel={id === null ? "Create script" : "Save changes"}
          note={id === null ? "This script has not been saved yet." : undefined}
        />
      )}

      {id !== null && (
        <VersionHistory
          scriptId={id}
          open={history}
          onClose={() => setHistory(false)}
          language={form.language}
          current={form.content}
          canRestore={!readOnly}
          onRestore={(content) => { set("content", content); toast("Earlier version loaded into the editor. Save to keep it.", "info"); }}
        />
      )}
      <DevicePickerDialog
        open={picking}
        title="Test run: choose a device"
        onClose={() => setPicking(false)}
        onPick={(d) => { setTestDevice(d[0] ?? null); setPicking(false); setTestOpen(true); }}
      />
      <TestRunDialog
        open={testOpen}
        onClose={() => setTestOpen(false)}
        device={testDevice}
        onChangeDevice={() => { setTestOpen(false); setPicking(true); }}
        form={form}
        onStarted={(job) => { setJobId(job); invalidate("list"); }}
      />
      <JobDrawer jobId={jobId} onClose={() => setJobId(null)} />
    </>
  );
}

function BackLink({ to }: { to: string }) {
  return (
    <Link to={to} className="mb-3 inline-flex items-center gap-1.5 text-[13px] font-medium text-ink-500 hover:text-ink-900">
      <ArrowLeft className="size-3.5" /> Scripts
    </Link>
  );
}

export default function ScriptEditor() {
  const { id } = useParams();
  const numeric = id === undefined ? null : Number(id);
  if (numeric !== null && (!Number.isInteger(numeric) || numeric <= 0)) {
    return <EmptyState icon={SquareTerminal} title="Script not found">The address does not point to a script.</EmptyState>;
  }
  return <Editor key={id ?? "new"} id={numeric} />;
}
