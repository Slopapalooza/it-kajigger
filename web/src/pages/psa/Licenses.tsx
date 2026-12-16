// Software and licenses: seats, expiry, audited key reveal, and assignments to contacts and devices.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Contact as ContactIcon, Disc3, Eye, KeyRound, Monitor, Pencil, Plus, Trash2, X } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { RecordForm, type FieldDef } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, DL, Drawer, EmptyState, ErrorNote, Field, Input, Loading, Meter, Modal, PageHeader, Spinner, Tooltip, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import {
  Ago, ArchivedNote, ArchivedToggle, clientColumn, dash, ExpiryDay, fmtDay, hideBelow1400, hideBelow1536, type Row, RowMenu, Section,
  useArchiveActions, useNewParam, useParamState, useRecord, withClient, hideBelowXl, phoneHidden } from "./common";
import { ContactSelect, DeviceSelect, vendorField } from "./pickers";
import { AuditNote, RevealTimer, SecretField, useReveal } from "./SecretField";

const licenseFields: FieldDef[] = [
  { name: "name", label: "Name", required: true, placeholder: "Microsoft 365 Business Premium" },
  { name: "version", label: "Version", placeholder: "2024, 16.x…" },
  { name: "type", label: "Category", placeholder: "Productivity, Security, Operating system…" },
  { name: "license_type", label: "License type", placeholder: "Subscription, Perpetual, Per device…" },
  { name: "seats", label: "Seats", type: "number", placeholder: "Leave empty when not counted", section: "License" },
  vendorField("vendor_id", "Vendor"),
  { name: "purchase_date", label: "Purchased", type: "date" },
  { name: "expires_at", label: "Expires", type: "date" },
  {
    name: "key", label: "License key", wide: true, type: "custom", when: (v) => !v.id,
    render: (value, set) => <Input value={value ?? ""} onChange={(e) => set(e.target.value)} autoComplete="off" className="font-mono" placeholder="XXXXX-XXXXX-XXXXX-XXXXX" />,
    hint: "Encrypted on the server. It is only shown again through Reveal, which is audited.",
  },
  { name: "description", label: "Description", wide: true, section: "Other" },
  { name: "notes", label: "Notes", type: "textarea" },
];

const dateOnly = (v: unknown) => (v ? String(v).slice(0, 10) : null);

export function Seats({ used, seats }: { used: number; seats: number | null }) {
  if (seats === null || seats === undefined) return used ? <span className="text-ink-700 tabular-nums">{used} assigned</span> : dash;
  const over = used > seats;
  const pct = seats > 0 ? (used / seats) * 100 : used > 0 ? 100 : 0;
  return (
    <div className="w-28">
      <div className="mb-1 flex items-baseline justify-between text-[13px] tabular-nums">
        <span><span className={over ? "font-semibold text-red-600" : "text-ink-900"}>{used}</span><span className="text-ink-400"> / {seats}</span></span>
        {over && <span className="text-[11px] font-medium text-red-600">Over</span>}
      </div>
      <Meter value={pct} tone={over ? "red" : pct >= 100 ? "yellow" : "green"} />
    </div>
  );
}

function KeyDialog({ software, open, onClose, onSaved }: { software: Row; open: boolean; onClose: () => void; onSaved: () => void }) {
  const { toast } = useFeedback();
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (open) { setKey(""); setError(null); }
  }, [open]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!key.trim()) return setError(new Error("Enter the license key."));
    setBusy(true);
    setError(null);
    try {
      // The key goes in its own PATCH, as the API reference asks.
      await api.patch(`/software/${software.id}`, { key: key.trim() });
      toast("License key saved");
      onSaved();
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
      size="sm"
      title={software.has_key ? "Replace license key" : "Add license key"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="license-key-form" loading={busy}>Save key</Button>
        </>
      }
    >
      <form id="license-key-form" onSubmit={submit} className="space-y-3">
        <Field label="License key" required hint={software.has_key ? "This replaces the stored key." : "Encrypted on the server."}>
          <Input value={key} onChange={(e) => setKey(e.target.value)} autoFocus autoComplete="off" className="font-mono" />
        </Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function LicenseKey({ software, onChanged }: { software: Row; onChanged: () => void }) {
  const canWrite = useCanEdit("docs.edit");
  // Revealing is its own permission on the server (credentials.reveal), separate from editing the record.
  const canReveal = useCanEdit("credentials.reveal");
  const { toast, confirm } = useFeedback();
  const { secret, left, busy, error, reveal, hide } = useReveal<{ id: number; name: string; key: string }>(`/software/${software.id}/reveal`);
  const [editing, setEditing] = useState(false);
  const usable = canWrite && !software.archived_at;

  const removeKey = async () => {
    if (!(await confirm({ title: "Remove the stored license key?", message: "The key is erased from this record. This cannot be undone.", confirmLabel: "Remove key", danger: true }))) return;
    try {
      await api.patch(`/software/${software.id}`, { key: "" });
      hide();
      toast("License key removed");
      onChanged();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  return (
    <div className="space-y-2.5">
      {!software.has_key ? (
        <div className="flex items-center gap-3 rounded-lg border border-dashed border-ink-200 px-3.5 py-3 text-[13px] text-ink-500">
          <KeyRound className="size-5 shrink-0 text-ink-300" />
          <span className="flex-1">No license key is stored.</span>
          {usable && <Button size="sm" icon={Plus} onClick={() => setEditing(true)}>Add key</Button>}
        </div>
      ) : secret ? (
        <>
          <RevealTimer left={left} onHide={hide} />
          <SecretField label="License key" value={secret.key} />
          <AuditNote />
        </>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-ink-200 bg-ink-50 px-3.5 py-3">
            <KeyRound className="size-5 shrink-0 text-ink-400" />
            <div className="min-w-0 flex-1 text-[13px]">
              <p className="font-medium text-ink-800">The license key is hidden</p>
              <p className="text-ink-500">It is stored encrypted and fetched only when you reveal it.</p>
            </div>
            {canReveal && !software.archived_at && <Button variant="primary" icon={Eye} loading={busy} onClick={() => void reveal()}>Reveal</Button>}
          </div>
          <ErrorNote error={error} />
          {software.archived_at ? <AuditNote>Restore this record to reveal its key.</AuditNote>
            : canReveal ? <AuditNote>Revealing is recorded in the audit log. The key hides again after 60 seconds or when this panel closes.</AuditNote>
              : <AuditNote>Your role cannot reveal license keys.</AuditNote>}
        </>
      )}
      {usable && software.has_key && (
        <div className="flex gap-2">
          <Button size="sm" variant="ghost" icon={Pencil} onClick={() => setEditing(true)}>Replace key</Button>
          <Button size="sm" variant="ghost" icon={Trash2} onClick={() => void removeKey()}>Remove key</Button>
        </div>
      )}
      <KeyDialog software={software} open={editing} onClose={() => setEditing(false)} onSaved={() => { hide(); onChanged(); }} />
    </div>
  );
}

type Assignment = { id: number; software_id: number; contact_id: number | null; device_id: number | null; created_at: string; contact_name: string | null; contact_email: string | null; device_name: string | null };

function Assignments({ software, onChanged }: { software: Row; onChanged: () => void }) {
  const scope = useScope();
  const canWrite = useCanEdit("docs.edit");
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const key = ["software-assignments", software.id];
  const { data, error, isLoading } = useQuery({ queryKey: key, queryFn: () => api.get<List<Assignment>>(`/software/${software.id}/assignments`) });
  const [busy, setBusy] = useState(false);
  const usable = canWrite && !software.archived_at;
  const to = (path: string) => scope.forClient(software.client_id, path);

  const changed = () => {
    void qc.invalidateQueries({ queryKey: key });
    onChanged();
  };
  const assign = async (body: { contact_id: number } | { device_id: number }) => {
    setBusy(true);
    try {
      await api.post(`/software/${software.id}/assignments`, body);
      toast("License assigned");
      changed();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  const remove = async (a: Assignment) => {
    try {
      await api.del(`/software/${software.id}/assignments/${a.id}`);
      toast("Assignment removed");
      changed();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const items = data?.items ?? [];
  const taken = { contacts: new Set(items.map((a) => a.contact_id)), devices: new Set(items.map((a) => a.device_id)) };
  return (
    <div className="space-y-3">
      {isLoading ? <Spinner /> : error ? <ErrorNote error={error} /> : items.length === 0 ? (
        <p className="text-[13px] text-ink-400">Not assigned to anyone yet.</p>
      ) : (
        <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
          {items.map((a) => (
            <li key={a.id} className="flex items-center gap-2.5 px-3 py-2 text-[13px]">
              {a.contact_id ? <ContactIcon className="size-4 shrink-0 text-ink-400" /> : <Monitor className="size-4 shrink-0 text-ink-400" />}
              <span className="min-w-0 flex-1">
                {a.contact_id ? (
                  <>
                    <Link to={to(`/contacts?open=${a.contact_id}`)} className="font-medium text-ink-900 hover:text-brand-700">{a.contact_name}</Link>
                    {a.contact_email && <span className="ml-2 text-ink-500">{a.contact_email}</span>}
                  </>
                ) : (
                  <Link to={to(`/devices/${a.device_id}`)} className="font-medium text-ink-900 hover:text-brand-700">{a.device_name}</Link>
                )}
              </span>
              <Badge>{a.contact_id ? "Contact" : "Device"}</Badge>
              <Ago ts={a.created_at} className="hidden text-[12px] text-ink-400 sm:inline" />
              {usable && (
                <button type="button" aria-label={`Remove assignment for ${a.contact_name ?? a.device_name}`} onClick={() => void remove(a)} className="flex size-6 items-center justify-center rounded text-ink-400 hover:bg-red-50 hover:text-red-600">
                  <X className="size-4" />
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {usable && (
        <div className="grid gap-2 sm:grid-cols-2">
          <ContactSelect clientId={software.client_id} value={null} disabled={busy} placeholder="Assign to a contact…" onChange={(id) => { if (id && taken.contacts.has(id)) toast("That contact already has this license.", "info"); else if (id) void assign({ contact_id: id }); }} />
          <DeviceSelect clientId={software.client_id} value={null} disabled={busy} placeholder="Assign to a device…" onChange={(id) => { if (id && taken.devices.has(id)) toast("That device already has this license.", "info"); else if (id) void assign({ device_id: id }); }} />
        </div>
      )}
      {software.seats !== null && software.seats_used > software.seats && (
        <p className="rounded-md bg-red-50 px-3 py-2 text-[13px] text-red-800">{software.seats_used} assignments for {plural(software.seats, "seat")}: this license is over-allocated.</p>
      )}
    </div>
  );
}

function LicenseDrawer({ id, onClose, onEdit }: { id: string | null; onClose: () => void; onEdit: (s: Row) => void }) {
  const scope = useScope();
  const canWrite = useCanEdit("docs.edit");
  const invalidate = useInvalidate();
  const { data: s, error, isLoading } = useRecord<Row>("/software", id);
  const actions = useArchiveActions("/software", "license");
  const changed = () => invalidate("list", "record");
  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      title={s ? `${s.name}${s.version ? ` ${s.version}` : ""}` : "License"}
      subtitle={s && [s.type, s.license_type, scope.clientId ? null : s.client_name].filter(Boolean).join(" · ")}
      footer={s && canWrite && !s.archived_at ? <Button icon={Pencil} onClick={() => onEdit(s)}>Edit</Button> : undefined}
    >
      {isLoading ? <Loading /> : error || !s ? <ErrorNote error={error ?? new Error("License not found.")} /> : (
        <>
          <ArchivedNote row={s} noun="license" onRestore={canWrite ? () => void actions.restore(s) : undefined} />
          <Section title="License">
            <DL cols={2} items={[
              ["Seats", <Seats used={s.seats_used} seats={s.seats} />],
              ["Expires", <ExpiryDay date={s.expires_at} />],
              ["License type", s.license_type],
              ["Purchased", fmtDay(s.purchase_date)],
              ["Category", s.type],
              ["Vendor", s.vendor_id && <Link to={scope.forClient(s.client_id, `/vendors?open=${s.vendor_id}`)} className="text-brand-700 hover:underline">{s.vendor_name}</Link>],
              ["Client", s.client_id && <Link to={`/c/${s.client_id}`} className="text-brand-700 hover:underline">{s.client_name}</Link>],
              ["Updated", <Ago ts={s.updated_at} />],
            ]} />
            {s.description && <p className="mt-3 text-[13px] text-ink-700">{s.description}</p>}
          </Section>
          <Section title="License key"><LicenseKey key={`${s.id}-${s.has_key}-${s.archived_at}`} software={s} onChanged={changed} /></Section>
          <Section title={`Assignments (${s.seats_used})`}><Assignments software={s} onChanged={changed} /></Section>
          {s.notes && <Section title="Notes"><p className="text-[13px] whitespace-pre-wrap text-ink-700">{s.notes}</p></Section>}
        </>
      )}
    </Drawer>
  );
}

export default function Licenses() {
  const scope = useScope();
  const canWrite = useCanEdit("docs.edit");
  const invalidate = useInvalidate();
  const [archived, setArchived] = useState(false);
  const [editing, setEditing] = useState<Row | null | undefined>(undefined);
  const [openId, setOpenId] = useParamState("open");
  const list = useList<Row>("/software", { ...scope.query, archived: archived ? "1" : undefined }, { sort: "name" });
  const actions = useArchiveActions("/software", "license");
  useNewParam(() => canWrite && setEditing(null));

  const reload = () => invalidate("list", "record", "nav-counts", "client-overview");

  const columns: Column<Row>[] = [
    {
      key: "name", header: "Name", sort: true, className: "w-full max-w-0 min-w-[200px] max-sm:min-w-0",
      cell: (s) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5"><span className="truncate font-medium text-ink-900">{s.name}</span>{s.has_key && <Tooltip content="A license key is stored"><KeyRound className="size-3.5 shrink-0 text-ink-400" /></Tooltip>}</div>
          {s.description && <div className="truncate text-[12px] text-ink-500">{s.description}</div>}
        </div>
      ),
    },
    ...clientColumn<Row>(scope),
    { key: "version", header: "Version", sort: true, className: scope.clientId ? phoneHidden : hideBelow1400 },
    { key: "type", header: "Category", sort: true, className: `whitespace-nowrap ${hideBelow1536}` },
    { key: "license_type", header: "License type", sort: true, className: `whitespace-nowrap ${hideBelowXl}` },
    { key: "seats", header: "Seats used", sort: true, className: phoneHidden, cell: (s) => <Seats used={s.seats_used} seats={s.seats} /> },
    { key: "expires_at", header: "Expires", sort: true, cell: (s) => <ExpiryDay date={s.expires_at} /> },
    { key: "vendor_name", header: "Vendor", className: hideBelow1400, cell: (s) => (s.vendor_name ? <span className="block max-w-44 truncate" title={s.vendor_name}>{s.vendor_name}</span> : dash) },
    {
      key: "actions", header: "", className: "w-10 text-right",
      cell: (s) => canWrite && <RowMenu label={s.name} items={actions.menu(s, () => setEditing(s))} />,
    },
  ];

  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New license</Button>;

  return (
    <>
      <PageHeader icon={Disc3} title="Software and licenses" subtitle={<><ScopeNote /><span>{plural(list.total, archived ? "archived license" : "license")}</span></>} actions={newButton} />
      <DataTable
        columns={columns}
        list={list}
        onRowClick={(s) => setOpenId(s.id)}
        searchPlaceholder="Search licenses…"
        toolbar={<ArchivedToggle value={archived} onChange={setArchived} />}
        empty={
          <EmptyState icon={Disc3} title={list.q ? "No licenses match" : archived ? "No archived licenses" : "No licenses yet"} action={!list.q && !archived ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : archived ? undefined : "Track what the client owns: seats, renewal dates, keys, and who each license is assigned to."}
          </EmptyState>
        }
      />
      <LicenseDrawer id={openId} onClose={() => setOpenId(null)} onEdit={(s) => setEditing(s)} />
      <RecordForm
        open={editing !== undefined}
        onClose={() => setEditing(undefined)}
        noun="license"
        path="/software"
        fields={withClient(licenseFields, scope, !!editing)}
        record={editing}
        defaults={scope.clientId ? { client_id: scope.clientId } : undefined}
        size="lg"
        transform={(p) => {
          // Dates go as YYYY-MM-DD. An empty key is not sent, so a new record simply has none.
          const body: Record<string, any> = { ...p, purchase_date: dateOnly(p.purchase_date), expires_at: dateOnly(p.expires_at) };
          if (!body.key) delete body.key;
          return body;
        }}
        onSaved={reload}
      />
    </>
  );
}
