// Create/edit form for any NetBox object type, generated from the type's field metadata.
import { useQuery } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Button, cx, ErrorNote, Field, Loading, Modal, useFeedback } from "@/components/ui";
import { api, ApiError, type List } from "@/lib/api";
import { useNetBoxScope } from "@/lib/scope";
import {
  buildSpecs, checkField, customFieldInitial, customFieldKind, customFieldLabel, customFieldWire, CustomFieldControl, Disclosure, FieldControl,
  FieldError, initialValue, isBlank, slugify, toWire, type CustomFieldDef, type Spec, type Values,
} from "./fields";
import { lowerLabel, objectsPath, useMeta, useNbRefresh, useRecord, useRegistry, type NbRecord } from "./registry";

type Props = {
  open: boolean;
  onClose: () => void;
  /** "dcim/devices" */
  endpoint: string;
  /** Record to edit; omit to create. */
  id?: number;
  /** Form values for a new record, keyed by field name (relations as `{id, display}`). */
  defaults?: Values;
  onSaved?: (record: NbRecord) => void;
};

/** Messages NetBox returned for one field, as readable text. */
function messages(v: unknown): string {
  if (Array.isArray(v)) return v.map(messages).filter(Boolean).join(" ");
  if (v && typeof v === "object") return Object.entries(v).map(([k, m]) => `${k}: ${messages(m)}`).join(" ");
  const s = v === null || v === undefined ? "" : String(v);
  // NetBox starts some messages with the model name in lowercase ("site with this slug already exists.").
  return s ? s[0]!.toUpperCase() + s.slice(1) : s;
}

export function ObjectForm({ open, onClose, endpoint, id, defaults, onSaved }: Props) {
  const { clientId, client } = useNetBoxScope();
  const { registry } = useRegistry();
  const { meta, isLoading: metaLoading, error: metaError } = useMeta(endpoint, open);
  const editing = id !== undefined;
  const record = useRecord(clientId, endpoint, id, open && editing);
  const refresh = useNbRefresh();
  const { toast } = useFeedback();
  const entry = registry?.byEndpoint[endpoint];

  const specs = useMemo(() => (meta && registry ? buildSpecs(meta, registry, clientId) : []), [meta, registry, clientId]);
  const hasCustomFields = !!meta?.fields.some((f) => f.name === "custom_fields" && !f.read_only);
  const cfDefs = useQuery({
    queryKey: ["netbox-meta", "custom-field-definitions"],
    queryFn: () => api.get<List<CustomFieldDef>>("/netbox/o/extras/custom-fields", { limit: 500 }),
    enabled: open && hasCustomFields,
    staleTime: 10 * 60_000,
    retry: false,
  });
  const customFields = useMemo(() => {
    if (!hasCustomFields || !entry) return [];
    const defs = (cfDefs.data?.items ?? []).filter((d) => d.object_types?.includes(entry.content_type));
    const current = (record.data?.custom_fields ?? {}) as Record<string, unknown>;
    const names = [...new Set([...defs.map((d) => d.name), ...Object.keys(current)])];
    return names.map((name) => {
      const def = defs.find((d) => d.name === name);
      return { name, def, kind: customFieldKind(def, current[name]), label: customFieldLabel(def, name) };
    });
  }, [hasCustomFields, entry, cfDefs.data, record.data]);

  const [values, setValues] = useState<Values>({});
  const [cfValues, setCfValues] = useState<Values>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [general, setGeneral] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [showMore, setShowMore] = useState(false);
  const [slugTouched, setSlugTouched] = useState(false);
  const initial = useRef<{ values: Values; cf: Values }>({ values: {}, cf: {} });
  const loaded = open && specs.length > 0 && (!editing || !!record.data) && (!hasCustomFields || !cfDefs.isLoading);

  // Fill the form once per opening, when the metadata (and the record, when editing) have arrived.
  // Fields render only after that, so every control starts with a value of the right shape.
  const [filledKey, setFilledKey] = useState<string | null>(null);
  const fillKey = open ? `${endpoint}:${id ?? "new"}` : null;
  const ready = loaded && filledKey === fillKey;
  useEffect(() => {
    if (!open) {
      setFilledKey(null);
      return;
    }
    if (!loaded || filledKey === fillKey) return;
    setFilledKey(fillKey);
    const v: Values = {};
    for (const s of specs) v[s.name] = editing ? initialValue(s, record.data) : (defaults?.[s.name] ?? initialValue(s, undefined));
    const cf: Values = {};
    for (const c of customFields) cf[c.name] = customFieldInitial(c.kind, editing ? record.data?.custom_fields?.[c.name] : undefined);
    initial.current = { values: v, cf };
    setValues(v);
    setCfValues(cf);
    setErrors({});
    setGeneral([]);
    setShowMore(false);
    setSlugTouched(editing);
  }, [open, loaded, fillKey]); // eslint-disable-line react-hooks/exhaustive-deps

  const slugSource = specs.find((s) => s.name === "name") ?? specs.find((s) => s.name === "model");
  const hasSlug = specs.some((s) => s.kind === "slug" && s.name === "slug");
  const set = (name: string, v: any) => {
    setValues((cur) => {
      const next = { ...cur, [name]: v };
      if (!editing && hasSlug && !slugTouched && slugSource?.name === name) next.slug = slugify(String(v ?? ""));
      return next;
    });
    if (name === "slug") setSlugTouched(true);
    if (errors[name]) setErrors((e) => ({ ...e, [name]: "" }));
  };

  const common = specs.filter((s) => s.common);
  const more = specs.filter((s) => !s.common);

  /** Sends the payload; when NetBox says a cleared text field cannot be null, retries with an empty string instead. */
  const send = async (payload: Record<string, unknown>): Promise<NbRecord> => {
    const path = objectsPath(clientId, endpoint);
    const call = (body: Record<string, unknown>) => (editing ? api.patch<NbRecord>(`${path}/${id}`, body) : api.post<NbRecord>(path, body));
    try {
      return await call(payload);
    } catch (e) {
      if (!(e instanceof ApiError) || !e.fields) throw e;
      const retry = { ...payload };
      let changed = false;
      for (const [name, msg] of Object.entries(e.fields)) {
        if (retry[name] === null && /may not be null/i.test(messages(msg))) {
          retry[name] = "";
          changed = true;
        }
      }
      if (!changed) throw e;
      return call(retry);
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    e.stopPropagation();
    const fieldErrors: Record<string, string> = {};
    const payload: Record<string, unknown> = {};

    for (const s of specs) {
      const value = values[s.name];
      let wire: Record<string, unknown>;
      try {
        wire = toWire(s, value);
      } catch (err) {
        fieldErrors[s.name] = err instanceof FieldError ? err.message : "Invalid value.";
        continue;
      }
      const empty = Object.values(wire).every(isBlank);
      if (s.required && (empty || (s.kind === "generic" && Object.values(wire).some(isBlank)))) {
        fieldErrors[s.name] = "This field is required.";
        continue;
      }
      if (!editing) {
        // New record: leave out what was not filled in so NetBox applies its defaults.
        if (!empty) Object.assign(payload, wire);
      } else {
        // Existing record: send only what changed.
        const before = toWire(s, initial.current.values[s.name]);
        if (JSON.stringify(before) !== JSON.stringify(wire)) Object.assign(payload, wire);
      }
    }

    const cfPayload: Record<string, unknown> = {};
    for (const c of customFields) {
      try {
        const wire = customFieldWire(c.kind, cfValues[c.name]);
        const before = customFieldWire(c.kind, initial.current.cf[c.name]);
        if (JSON.stringify(wire) !== JSON.stringify(before)) cfPayload[c.name] = wire;
      } catch (err) {
        fieldErrors[`cf:${c.name}`] = err instanceof FieldError ? err.message : "Invalid value.";
      }
    }
    if (Object.keys(cfPayload).length) payload.custom_fields = cfPayload;

    if (Object.keys(fieldErrors).length) {
      setErrors(fieldErrors);
      setGeneral([]);
      if (more.some((s) => fieldErrors[s.name])) setShowMore(true);
      return;
    }
    if (editing && Object.keys(payload).length === 0) {
      onClose();
      return;
    }

    setBusy(true);
    setErrors({});
    setGeneral([]);
    try {
      const saved = await send(payload);
      toast(`${entry?.label_singular ?? "Record"} ${editing ? "saved" : "created"}`);
      refresh();
      onSaved?.(saved);
      onClose();
    } catch (err) {
      const fe: Record<string, string> = {};
      const other: string[] = [];
      if (err instanceof ApiError && err.fields && Object.keys(err.fields).length) {
        for (const [name, msg] of Object.entries(err.fields)) {
          const text = messages(msg);
          const spec = specs.find((s) => s.name === name || s.idField === name);
          if (spec) fe[spec.name] = fe[spec.name] ? `${fe[spec.name]} ${text}` : text;
          else if (name === "custom_fields" && msg && typeof msg === "object" && !Array.isArray(msg)) {
            for (const [cf, m] of Object.entries(msg)) fe[`cf:${cf}`] = messages(m);
          } else other.push(name === "__all__" || name === "non_field_errors" || name === "detail" ? text : `${name}: ${text}`);
        }
        if (!other.length && !Object.keys(fe).length) other.push(err.message);
      } else {
        other.push(err instanceof Error ? err.message : "Something went wrong");
      }
      setErrors(fe);
      setGeneral(other);
      if (more.some((s) => fe[s.name]) || Object.keys(fe).some((k) => k.startsWith("cf:"))) setShowMore(true);
    } finally {
      setBusy(false);
    }
  };

  const noun = entry ? lowerLabel(entry.label_singular) : "record";
  const loadError = metaError ?? record.error;
  const renderField = (s: Spec) => (
    <div key={s.name} className={cx((s.wide || s.kind === "textarea") && "sm:col-span-2")}>
      <Field label={s.label} required={s.required} error={errors[s.name] || undefined} hint={s.hint} help={s.help}>
        <FieldControl
          spec={s}
          value={values[s.name]}
          set={(v) => set(s.name, v)}
          values={values}
          registry={registry!}
          clientId={clientId}
          invalid={!!errors[s.name]}
          creating={!editing}
          onBlur={() => {
            const msg = checkField(s, values[s.name]);
            setErrors((cur) => ({ ...cur, [s.name]: msg ?? "" }));
          }}
        />
      </Field>
    </div>
  );

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={editing ? `Edit ${record.data?.display ?? noun}` : `New ${noun}`}
      description={
        clientId && entry && entry.scope !== "global"
          ? `Saved to NetBox${client?.netbox_tenant_name ? ` under tenant ${client.netbox_tenant_name}` : ""}.`
          : "Saved to NetBox."
      }
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="netbox-object-form" loading={busy} disabled={!ready}>
            {editing ? "Save changes" : `Create ${noun}`}
          </Button>
        </>
      }
    >
      {loadError ? (
        <ErrorNote error={loadError} />
      ) : !ready ? (
        loaded || metaLoading || record.isLoading || cfDefs.isLoading || !meta ? <Loading /> : (
          <p className="py-6 text-center text-sm text-ink-600">
            NetBox does not allow the API token to create or change {entry ? lowerLabel(entry.label) : "these records"}.
          </p>
        )
      ) : (
        <form id="netbox-object-form" onSubmit={submit} noValidate>
          {general.length > 0 && <ErrorNote className="mb-3" error={new Error(general.join(" "))} />}
          <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">{common.map(renderField)}</div>
          {(more.length > 0 || customFields.length > 0) && (
            <Disclosure
              open={showMore}
              onToggle={() => setShowMore(!showMore)}
              label={<>More fields <span className="font-normal text-ink-500">({more.length + customFields.length})</span></>}
            >
              <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">{more.map(renderField)}</div>
              {customFields.length > 0 && (
                <>
                  <div className="mt-4 mb-2.5 border-b border-ink-100 pb-1 text-[11px] font-semibold tracking-wider text-ink-400 uppercase">Custom fields</div>
                  <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
                    {customFields.map((c) => (
                      <div key={c.name} className={cx((c.kind === "json" || c.kind === "longtext") && "sm:col-span-2")}>
                        <Field label={c.label} required={c.def?.required} error={errors[`cf:${c.name}`] || undefined} help={c.def?.description || undefined}>
                          <CustomFieldControl
                            kind={c.kind}
                            value={cfValues[c.name]}
                            set={(v) => setCfValues((cur) => ({ ...cur, [c.name]: v }))}
                            invalid={!!errors[`cf:${c.name}`]}
                            onBlur={() => {
                              let msg = "";
                              try { customFieldWire(c.kind, cfValues[c.name]); } catch (err) { msg = err instanceof FieldError ? err.message : "Invalid value."; }
                              setErrors((cur) => ({ ...cur, [`cf:${c.name}`]: msg }));
                            }}
                          />
                        </Field>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </Disclosure>
          )}
        </form>
      )}
    </Modal>
  );
}
