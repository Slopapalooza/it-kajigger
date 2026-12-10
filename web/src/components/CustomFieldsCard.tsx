// Custom fields of one record (device, client, ticket, contact): shown in a card, edited in a dialog, secrets
// revealed on request. Also the inputs for custom fields in a record's create form.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, Eye, EyeOff, Pencil } from "lucide-react";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Button, Card, Checkbox, DL, ErrorNote, Field, Input, Modal, Select, Textarea, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDate, fmtDateTime, httpUrl } from "@/lib/format";

export type CustomFieldType = "text" | "multiline" | "number" | "checkbox" | "date" | "select" | "url" | "secret";

/** What an input needs to know about a field (a definition or a field with its value). */
export type CustomFieldShape = {
  key: string; label: string; type: CustomFieldType; options: string[]; description: string; required: boolean;
  technicians: "edit" | "read" | "hidden";
};

export type CustomFieldValue = CustomFieldShape & {
  id: number; scripts: "none" | "read" | "read_write";
  value: string | number | boolean | null; has_value: boolean; source: string | null; updated_at: string | null; updated_by_name: string | null;
};

const dash = <span className="text-ink-400">—</span>;

function Shown({ f, revealed }: { f: CustomFieldValue; revealed?: string }) {
  if (f.type === "secret") {
    if (!f.has_value) return dash;
    return <span className="font-mono text-[12.5px]">{revealed ?? "••••••••"}</span>;
  }
  const v = f.value;
  if (v === null || v === "") return dash;
  switch (f.type) {
    case "checkbox": return <>{v ? "Yes" : "No"}</>;
    case "date": return <>{fmtDate(v)}</>;
    case "url": {
      const href = httpUrl(v);
      return href ? <a className="break-all text-brand-700 hover:underline" href={href} target="_blank" rel="noreferrer">{String(v)}</a> : <span className="break-all">{String(v)}</span>;
    }
    case "multiline": return <span className="whitespace-pre-wrap">{String(v)}</span>;
    default: return <span className="break-words">{String(v)}</span>;
  }
}

type Frame = { title: ReactNode; actions: ReactNode; children: ReactNode };

/** Card with the custom fields of a record; nothing is shown while no fields are defined. */
export function CustomFieldsCard({ path, canEdit, canReveal, title = "Custom fields", manageLink, frame, onSaved }: {
  /** The record's custom-fields endpoint, for example /rmm/devices/7/custom-fields. */
  path: string; canEdit: boolean; canReveal: boolean; title?: string; manageLink?: string;
  /** Renders the frame instead of a Card (a drawer section, for example). */
  frame?: (p: Frame) => ReactNode;
  /** Runs after values are saved (to refresh copies of the record elsewhere). */
  onSaved?: () => void;
}) {
  const { toast } = useFeedback();
  const qc = useQueryClient();
  const key = ["custom-fields", path];
  const { data, error, isLoading } = useQuery({ queryKey: key, queryFn: () => api.get<List<CustomFieldValue>>(path) });
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const [editing, setEditing] = useState(false);
  // Revealed secrets belong to one record. A drawer that switches records keeps this component mounted, so forget
  // them when the record changes; otherwise one contact's secret would show under the next contact's field.
  const [revealedFor, setRevealedFor] = useState(path);
  if (revealedFor !== path) {
    setRevealedFor(path);
    setRevealed({});
    setEditing(false);
  }
  const currentPath = useRef(path);
  currentPath.current = path;
  // A revealed secret hides itself after a minute, as credentials and license keys do.
  const hideTimers = useRef<Record<string, number>>({});
  const clearTimers = () => {
    Object.values(hideTimers.current).forEach((t) => window.clearTimeout(t));
    hideTimers.current = {};
  };
  useEffect(() => clearTimers, [path]);
  const framed = (p: Frame) => (frame ? frame(p) : <Card title={p.title} actions={p.actions}>{p.children}</Card>);
  if (isLoading) return null;
  if (error) return framed({ title, actions: null, children: <ErrorNote error={error} /> });
  const items = data?.items ?? [];
  if (items.length === 0) return null;
  const editable = items.filter((f) => f.technicians === "edit");

  const toggle = async (f: CustomFieldValue) => {
    const forget = () => setRevealed((r) => {
      const { [f.key]: _, ...rest } = r;
      return rest;
    });
    window.clearTimeout(hideTimers.current[f.key]);
    if (revealed[f.key] !== undefined) {
      forget();
      return;
    }
    try {
      const asked = path;
      const res = await api.post<{ value: string }>(`${asked}/${f.key}/reveal`);
      if (currentPath.current !== asked) return; // the drawer moved to another record meanwhile
      setRevealed((r) => ({ ...r, [f.key]: res.value }));
      hideTimers.current[f.key] = window.setTimeout(forget, 60_000);
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const note = (f: CustomFieldValue): ReactNode => {
    if (!f.updated_at) return null;
    const who = f.source === "script" ? "Set by a script" : f.updated_by_name ? `Set by ${f.updated_by_name}` : "Set";
    return `${who} on ${fmtDateTime(f.updated_at)}`;
  };

  return framed({
    title,
    actions: (
      <span className="flex items-center gap-2">
        {manageLink && <Link to={manageLink} className="text-[12.5px] text-ink-500 hover:text-brand-700 hover:underline">Manage fields</Link>}
        {canEdit && editable.length > 0 && <Button size="sm" icon={Pencil} onClick={() => setEditing(true)}>Edit</Button>}
      </span>
    ),
    children: <>
      <DL items={items.map((f) => [
        <Tooltip content={f.description || f.key}><span>{f.label}{f.required && <span className="ml-0.5 text-brand-600">*</span>}</span></Tooltip>,
        <span className="flex min-w-0 items-start gap-1.5">
          <span className="min-w-0"><Shown f={f} revealed={revealed[f.key]} /></span>
          {f.type === "secret" && f.has_value && canReveal && (
            <button type="button" className="shrink-0 text-ink-400 hover:text-brand-700" aria-label={revealed[f.key] !== undefined ? "Hide" : "Reveal"} onClick={() => void toggle(f)}>
              {revealed[f.key] !== undefined ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
            </button>
          )}
          {f.source === "script" && f.updated_at && <Tooltip content={note(f)}><Bot className="mt-0.5 size-3.5 shrink-0 text-ink-400" /></Tooltip>}
        </span>,
      ])} />
      <EditDialog open={editing} onClose={() => setEditing(false)} path={path} fields={editable}
        onSaved={(list) => { qc.setQueryData(key, list); setRevealed({}); onSaved?.(); }} />
    </>,
  });
}

/** One field's input. Secrets are a password box; checkboxes and numbers give booleans and numbers. */
export function CustomFieldInput({ f, value, onChange, secretPlaceholder, disabled }: {
  f: CustomFieldShape; value: unknown; onChange: (v: unknown) => void; secretPlaceholder?: string; disabled?: boolean;
}) {
  const required = f.required && f.type !== "checkbox";
  switch (f.type) {
    case "checkbox":
      return <Checkbox checked={value === true} onChange={onChange} label="Yes" disabled={disabled} />;
    case "select":
      return (
        <Select value={String(value ?? "")} required={required} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
          <option value="">{f.required ? "Choose…" : "Not set"}</option>
          {f.options.map((o) => <option key={o} value={o}>{o}</option>)}
        </Select>
      );
    case "multiline":
      return <Textarea rows={3} value={String(value ?? "")} required={required} disabled={disabled} onChange={(e) => onChange(e.target.value)} />;
    case "secret":
      return <Input type="password" autoComplete="new-password" disabled={disabled} required={required && !secretPlaceholder} value={String(value ?? "")}
        placeholder={secretPlaceholder ?? "Not set"} onChange={(e) => onChange(e.target.value)} />;
    default:
      return <Input type={f.type === "number" ? "number" : f.type === "date" ? "date" : f.type === "url" ? "url" : "text"} step={f.type === "number" ? "any" : undefined}
        value={String(value ?? "")} required={required} disabled={disabled}
        onChange={(e) => onChange(f.type === "number" && e.target.value !== "" ? Number(e.target.value) : e.target.value)} />;
  }
}

/** The starting form value of a field: a required yes-or-no field starts as No, so it counts as answered. */
export function blankValue(f: CustomFieldShape): unknown {
  return f.type === "checkbox" ? (f.required ? false : undefined) : "";
}

/** Inputs for a record's editable custom fields in its own form, in a two-column grid. Renders nothing without fields. */
export function CustomFieldInputs({ fields, values, onChange, editing }: {
  fields: CustomFieldShape[]; values: Record<string, unknown>; onChange: (key: string, v: unknown) => void;
  /** Editing an existing record: secrets are left unchanged unless something is typed. */
  editing?: boolean;
}) {
  if (fields.length === 0) return null;
  return (
    <>
      {fields.map((f) => (
        <Field key={f.key} label={f.label} required={f.required && f.type !== "checkbox"} hint={f.description || undefined}
          className={f.type === "multiline" || f.type === "url" ? "sm:col-span-2" : undefined}>
          <CustomFieldInput f={f} value={values[f.key]} onChange={(v) => onChange(f.key, v)} secretPlaceholder={editing ? "Unchanged" : undefined} />
        </Field>
      ))}
    </>
  );
}

/** The custom_fields object to send: editable fields only; "" becomes null; on create, empty fields are left out. */
export function customFieldPayload(fields: CustomFieldShape[], values: Record<string, unknown> | undefined, creating: boolean): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of fields) {
    if (f.technicians !== "edit" || !values || !(f.key in values)) continue;
    let v = values[f.key];
    if (v === undefined) continue;
    if (typeof v === "string" && v.trim() === "") v = null;
    if (f.type === "secret" && v === null) continue; // secrets are cleared in the record's custom fields card
    if (creating && v === null) continue;
    out[f.key] = v;
  }
  return out;
}

function initialValue(f: CustomFieldValue): unknown {
  if (f.type === "secret") return "";
  if (f.type === "checkbox") return f.value === true;
  return f.value ?? "";
}

function EditDialog({ open, onClose, path, fields, onSaved }: {
  open: boolean; onClose: () => void; path: string; fields: CustomFieldValue[]; onSaved: (list: List<CustomFieldValue>) => void;
}) {
  const { toast } = useFeedback();
  const [values, setValues] = useState<Record<string, unknown>>({});
  const [clearSecret, setClearSecret] = useState<Record<string, boolean>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [lastOpen, setLastOpen] = useState(false);
  const formId = useId();
  if (open !== lastOpen) {
    setLastOpen(open);
    if (open) {
      setValues(Object.fromEntries(fields.map((f) => [f.key, initialValue(f)])));
      setClearSecret({});
      setError(null);
    }
  }
  const set = (k: string, v: unknown) => setValues({ ...values, [k]: v });
  const save = async () => {
    const changed: Record<string, unknown> = {};
    for (const f of fields) {
      const v = values[f.key];
      if (f.type === "secret") {
        if (clearSecret[f.key]) changed[f.key] = null;
        else if (v !== "") changed[f.key] = v;
      } else if (v !== initialValue(f)) {
        changed[f.key] = v === "" ? null : v;
      }
    }
    if (Object.keys(changed).length === 0) {
      onClose();
      return;
    }
    setBusy(true);
    setError(null);
    try {
      onSaved(await api.put<List<CustomFieldValue>>(path, { values: changed }));
      toast("Custom fields saved");
      onClose();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title="Edit custom fields"
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" type="submit" form={formId} loading={busy}>Save</Button></>}>
      <form id={formId} className="grid gap-3.5 sm:grid-cols-2" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        {fields.map((f) => {
          const v = values[f.key];
          const wide = f.type === "multiline" || f.type === "url";
          const input = f.type === "secret" ? (
            <div className="space-y-1.5">
              <CustomFieldInput f={f} value={v} onChange={(x) => set(f.key, x)} disabled={!!clearSecret[f.key]} secretPlaceholder={f.has_value ? "Unchanged" : "Not set"} />
              {f.has_value && !f.required && <Checkbox checked={!!clearSecret[f.key]} onChange={(c) => setClearSecret({ ...clearSecret, [f.key]: c })} label="Remove the stored value" />}
            </div>
          ) : <CustomFieldInput f={f} value={v} onChange={(x) => set(f.key, x)} />;
          return <Field key={f.key} label={f.label} required={f.required && f.type !== "checkbox"} hint={f.description || undefined} className={wide ? "sm:col-span-2" : undefined}>{input}</Field>;
        })}
      </form>
      {error ? <div className="mt-3"><ErrorNote error={error} /></div> : null}
    </Modal>
  );
}
