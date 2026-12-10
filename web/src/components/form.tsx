// Schema-driven create/edit form in a modal. Most record types only need a field list.
import { useQuery } from "@tanstack/react-query";
import { Fragment, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, errorMessage, type List, type Query } from "@/lib/api";
import { dateInput } from "@/lib/format";
import { Button, Checkbox, cx, ErrorNote, Field, Input, Modal, Select, Textarea, useFeedback } from "./ui";

export type FieldDef = {
  name: string;
  label: string;
  type?: "text" | "email" | "url" | "tel" | "number" | "password" | "textarea" | "select" | "checkbox" | "date" | "datetime" | "tags" | "lookup" | "custom";
  required?: boolean;
  /** For a lookup: the text of the empty choice (default "None"). */
  placeholder?: string;
  /** A line under the input that is always visible: a format, unit or limit the user needs while typing. */
  hint?: ReactNode;
  /** A "?" after the label that explains what the field means or changes (see HelpTip). */
  help?: ReactNode;
  /** select options */
  options?: (string | { value: string | number; label: string })[];
  /** lookup: list endpoint that returns {items}; the option value is `id` and the label is `labelKey` (default "name"). */
  lookup?: { path: string; query?: Query | ((values: Record<string, any>) => Query); labelKey?: string };
  /** Span both columns. */
  wide?: boolean;
  rows?: number;
  mono?: boolean;
  /** Only show when this returns true. */
  when?: (values: Record<string, any>) => boolean;
  render?: (value: any, set: (v: any) => void, values: Record<string, any>) => ReactNode;
  /** Group heading rendered above this field. */
  section?: string;
};

export function LookupSelect({ lookup, value, onChange, values, required, placeholder = "None" }: {
  lookup: NonNullable<FieldDef["lookup"]>; value: any; onChange: (v: number | null) => void; values?: Record<string, any>; required?: boolean; placeholder?: string;
}) {
  const query = typeof lookup.query === "function" ? lookup.query(values ?? {}) : lookup.query;
  const { data } = useQuery({
    queryKey: ["lookup", lookup.path, query],
    queryFn: () => api.get<List<Record<string, any>>>(lookup.path, { limit: 500, ...query }),
    staleTime: 30_000,
  });
  return (
    <Select value={value ?? ""} required={required} onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}>
      <option value="">{placeholder}</option>
      {data?.items.map((o) => <option key={o.id} value={o.id}>{o[lookup.labelKey ?? "name"]}</option>)}
    </Select>
  );
}

/**
 * Tags typed one by one. Disabled (the prop, or a disabled <fieldset> around it) it looks read-only: gray, with no
 * remove buttons.
 */
export function TagsInput({ value, onChange, placeholder = "Add a tag and press Enter", disabled }: {
  value: string[]; onChange: (v: string[]) => void; placeholder?: string; disabled?: boolean;
}) {
  const [draft, setDraft] = useState("");
  const add = () => {
    const t = draft.trim();
    if (t && !value.includes(t)) onChange([...value, t]);
    setDraft("");
  };
  return (
    <div className="flex min-h-9 flex-wrap items-center gap-1.5 rounded-md border border-ink-200 bg-white px-2 py-1 shadow-sm focus-within:border-brand-500 focus-within:ring-2 focus-within:ring-brand-500/20 has-[input:disabled]:bg-ink-50 has-[input:disabled]:shadow-none">
      {value.map((t) => (
        // A long unbroken value (a SHA-256 digest) wraps inside its chip instead of running out of the field.
        <span key={t} className="inline-flex max-w-full items-center gap-1 rounded bg-ink-100 px-1.5 py-0.5 text-[12.5px] text-ink-800">
          <span className="min-w-0 [overflow-wrap:anywhere]">{t}</span>
          <button type="button" aria-label={`Remove ${t}`} disabled={disabled} className="text-ink-400 hover:text-ink-800 disabled:hidden" onClick={() => onChange(value.filter((x) => x !== t))}>×</button>
        </span>
      ))}
      <input
        value={draft}
        onChange={(e) => setDraft(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === ",") { e.preventDefault(); add(); }
          if (e.key === "Backspace" && !draft && value.length) onChange(value.slice(0, -1));
        }}
        onBlur={add}
        disabled={disabled}
        placeholder={value.length ? "" : placeholder}
        className="min-w-24 flex-1 bg-transparent py-0.5 text-sm placeholder:text-ink-400 focus:outline-none disabled:cursor-not-allowed disabled:placeholder:text-transparent"
      />
    </div>
  );
}

export function FormFields({ fields, values, set }: { fields: FieldDef[]; values: Record<string, any>; set: (name: string, v: any) => void }) {
  return (
    <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
      {fields.filter((f) => !f.when || f.when(values)).map((f) => {
        const v = values[f.name];
        const common = { required: f.required, placeholder: f.placeholder };
        let control: ReactNode;
        switch (f.type) {
          case "textarea":
            control = <Textarea {...common} rows={f.rows ?? 4} className={f.mono ? "font-mono text-[13px]" : undefined} value={v ?? ""} onChange={(e) => set(f.name, e.target.value)} />;
            break;
          case "select":
            control = (
              <Select required={f.required} value={v ?? ""} onChange={(e) => set(f.name, e.target.value)}>
                {!f.required && <option value="">—</option>}
                {f.options?.map((o) => (typeof o === "string" ? <option key={o} value={o}>{o}</option> : <option key={o.value} value={o.value}>{o.label}</option>))}
              </Select>
            );
            break;
          case "checkbox":
            control = <div className="flex h-9 items-center"><Checkbox checked={!!v} onChange={(c) => set(f.name, c)} label={f.placeholder ?? f.label} help={f.help} /></div>;
            break;
          case "date":
            control = <Input type="date" required={f.required} value={dateInput(v)} onChange={(e) => set(f.name, e.target.value || null)} />;
            break;
          case "datetime":
            control = <Input type="datetime-local" required={f.required} value={v ? toLocalInput(v) : ""} onChange={(e) => set(f.name, e.target.value ? new Date(e.target.value).toISOString() : null)} />;
            break;
          case "number":
            control = <Input type="number" {...common} value={v ?? ""} onChange={(e) => set(f.name, e.target.value === "" ? null : Number(e.target.value))} />;
            break;
          case "tags":
            control = <TagsInput value={Array.isArray(v) ? v : []} onChange={(t) => set(f.name, t)} placeholder={f.placeholder} />;
            break;
          case "lookup":
            control = <LookupSelect lookup={f.lookup!} value={v} values={values} required={f.required} placeholder={f.placeholder} onChange={(id) => set(f.name, id)} />;
            break;
          case "custom":
            control = f.render?.(v, (nv) => set(f.name, nv), values);
            break;
          default:
            control = <Input type={f.type ?? "text"} {...common} autoComplete={f.type === "password" ? "new-password" : "off"} className={f.mono ? "font-mono" : undefined} value={v ?? ""} onChange={(e) => set(f.name, e.target.value)} />;
        }
        // A section heading takes a whole row, so the field beside the first one in the section stays level with it.
        return (
          <Fragment key={f.name}>
            {f.section && <div className="mt-1 -mb-1 border-b border-ink-100 pb-1 text-[11px] font-semibold tracking-wider text-ink-400 uppercase sm:col-span-2">{f.section}</div>}
            <div className={cx((f.wide || f.type === "textarea" || f.type === "tags") && "sm:col-span-2")}>
              <Field label={f.type === "checkbox" ? undefined : f.label} hint={f.hint} help={f.type === "checkbox" ? undefined : f.help} required={f.required}>{control}</Field>
            </div>
          </Fragment>
        );
      })}
    </div>
  );
}

function toLocalInput(iso: string): string {
  const d = new Date(iso);
  if (isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

type RecordFormProps = {
  open: boolean;
  onClose: () => void;
  /** Singular noun, e.g. "contact". */
  noun: string;
  fields: FieldDef[];
  /** Collection endpoint, e.g. "/contacts". POST there to create, PATCH `${path}/${id}` to update. */
  path: string;
  /** Existing record to edit; omit to create. */
  record?: Record<string, any> | null;
  /** Values merged into a new record (e.g. client_id). */
  defaults?: Record<string, any>;
  /** Extra values always sent (not editable). */
  extra?: Record<string, any>;
  onSaved?: (row: Record<string, any>) => void;
  size?: "sm" | "md" | "lg" | "xl";
  /** Adjust the payload before sending. */
  transform?: (values: Record<string, any>) => Record<string, any>;
  footerLeft?: ReactNode;
};

/** Modal that creates or edits one record against a standard REST collection. */
export function RecordForm({ open, onClose, noun, fields, path, record, defaults, extra, onSaved, size = "md", transform, footerLeft }: RecordFormProps) {
  const { toast } = useFeedback();
  const [values, setValues] = useState<Record<string, any>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const editing = !!record?.id;

  useEffect(() => {
    if (open) {
      setValues(record ? { ...record } : { ...defaults });
      setError(null);
    }
  }, [open, record]); // eslint-disable-line react-hooks/exhaustive-deps

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      let payload: Record<string, any> = {};
      for (const f of fields) {
        if (f.when && !f.when(values)) continue;
        if (values[f.name] !== undefined) payload[f.name] = values[f.name];
        else if (!editing && f.type === "checkbox") payload[f.name] = false;
      }
      if (!editing && defaults) payload = { ...defaults, ...payload };
      payload = { ...payload, ...extra };
      if (transform) payload = transform(payload);
      const row = editing
        ? await api.patch<Record<string, any>>(`${path}/${record!.id}`, payload)
        : await api.post<Record<string, any>>(path.endsWith("/") ? path : path + "/", payload);
      toast(`${noun[0]!.toUpperCase()}${noun.slice(1)} ${editing ? "saved" : "created"}`);
      onSaved?.(row);
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size={size}
      title={`${editing ? "Edit" : "New"} ${noun}`}
      footer={
        <>
          {footerLeft && <div className="mr-auto">{footerLeft}</div>}
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="record-form" loading={busy}>{editing ? "Save changes" : `Create ${noun}`}</Button>
        </>
      }
    >
      <form id="record-form" onSubmit={submit} className="space-y-3">
        <FormFields fields={fields} values={values} set={(name, v) => setValues((cur) => ({ ...cur, [name]: v }))} />
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}
