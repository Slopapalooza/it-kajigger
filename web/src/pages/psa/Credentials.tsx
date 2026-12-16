// Credentials vault. Secrets are never in the list: they are fetched on demand, shown briefly, and forgotten.
import { Check, Contact as ContactIcon, Eye, FileUp, KeyRound, Monitor, Pencil, Plus, Star, Truck, Wand2 } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Checkbox, DL, Drawer, EmptyState, ErrorNote, Field, Input, Loading, Modal, PageHeader, Tooltip, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage } from "@/lib/api";
import { fmtDate, plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope, useUser } from "@/lib/scope";
import {
  Ago, ArchivedBadge, ArchivedNote, ArchivedToggle, clientColumn, CopyButton, dash, ExternalUrl, hideBelow1400, type Row, RowMenu, Section,
  useArchiveActions, useNewParam, useParamState, useRecord, hideBelowXl, hideBelow1536, phoneHidden } from "./common";
import { CredentialImport } from "./CredentialImport";
import { ClientSelect, ContactSelect, DeviceSelect, VendorSelect } from "./pickers";
import { AuditNote, emptySecret, OtpCode, PasswordGenerator, putSecret, RevealTimer, SecretField, SecretInput, useReveal, type SecretDraft } from "./SecretField";

type Revealed = { id: number; name: string; username: string; password: string; otp_secret: string; notes: string };

/** Password age with a warning after 90 days and a stronger one after a year. */
export function PasswordAge({ changedAt, hasPassword }: { changedAt: string | null; hasPassword: boolean }) {
  if (!hasPassword) return <span className="text-ink-400">No password</span>;
  if (!changedAt) return dash;
  const days = Math.max(0, Math.floor((Date.now() - new Date(changedAt).getTime()) / 86400000));
  const text = days === 0 ? "Today" : days < 60 ? `${days}d` : days < 365 ? `${Math.floor(days / 30)} mo` : `${(days / 365).toFixed(1).replace(/\.0$/, "")} y`;
  const tip = `Password last changed ${fmtDate(changedAt)}`;
  if (days > 365) return <Tooltip content={`${tip}. Over a year old: rotate it.`}><span><Badge tone="red">{text}</Badge></span></Tooltip>;
  if (days > 90) return <Tooltip content={`${tip}. Over 90 days old.`}><span><Badge tone="yellow">{text}</Badge></span></Tooltip>;
  return <Tooltip content={tip}><span className="whitespace-nowrap text-ink-700">{text}</span></Tooltip>;
}

function Links({ c, to }: { c: Row; to: (path: string) => string }) {
  if (!c.contact_id && !c.device_id && !c.vendor_id) return dash;
  const chip = "inline-flex max-w-36 items-center gap-1 rounded bg-ink-100 px-1.5 py-0.5 text-[12px] text-ink-700 hover:bg-ink-200";
  return (
    <div className="flex flex-wrap gap-1">
      {c.contact_id && <Link to={to(`/contacts?open=${c.contact_id}`)} className={chip}><ContactIcon className="size-3 shrink-0" /><span className="truncate">{c.contact_name}</span></Link>}
      {c.device_id && <Link to={to(`/devices/${c.device_id}`)} className={chip}><Monitor className="size-3 shrink-0" /><span className="truncate">{c.device_name}</span></Link>}
      {c.vendor_id && <Link to={to(`/vendors?open=${c.vendor_id}`)} className={chip}><Truck className="size-3 shrink-0" /><span className="truncate">{c.vendor_name}</span></Link>}
    </div>
  );
}

// ---------------------------------------------------------------- reveal

function Secrets({ cred, autoReveal }: { cred: Row; autoReveal: boolean }) {
  const canWrite = useCanEdit("credentials.reveal");
  const readOnly = useUser().role === "readonly";
  const { secret, left, busy, error, reveal, hide } = useReveal<Revealed>(`/credentials/${cred.id}/reveal`);
  const hasAny = cred.has_username || cred.has_password || cred.has_otp_secret || cred.has_notes;
  const started = useRef(false); // survives the development double-effect, so one click is one audited reveal
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    if (autoReveal && canWrite && hasAny && !cred.archived_at) void reveal();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  if (!hasAny) return <p className="text-[13px] text-ink-400">No secrets are stored for this credential yet.</p>;
  if (secret) {
    return (
      <div className="space-y-3">
        <RevealTimer left={left} onHide={hide} />
        <SecretField label="Username" value={secret.username} />
        <SecretField label="Password" value={secret.password} />
        {secret.otp_secret && (
          <div>
            <div className="mb-1 text-[12px] font-medium text-ink-500">One-time code (TOTP)</div>
            <OtpCode path={`/credentials/${cred.id}/otp`} />
          </div>
        )}
        {secret.notes && <SecretField label="Notes" value={secret.notes} multiline />}
        <AuditNote />
      </div>
    );
  }
  const stored = [cred.has_username && "username", cred.has_password && "password", cred.has_otp_secret && "one-time code", cred.has_notes && "notes"].filter(Boolean).join(", ");
  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center gap-3 rounded-lg border border-ink-200 bg-ink-50 px-3.5 py-3">
        <KeyRound className="size-5 shrink-0 text-ink-400" />
        <div className="min-w-0 flex-1 text-[13px]">
          <p className="font-medium text-ink-800">Secrets are hidden</p>
          <p className="text-ink-500">Stored: {stored}.</p>
        </div>
        {canWrite && !cred.archived_at && <Button variant="primary" icon={Eye} loading={busy} onClick={() => void reveal()}>Reveal</Button>}
      </div>
      <ErrorNote error={error} />
      {cred.archived_at ? <AuditNote>Restore this credential to reveal its secrets.</AuditNote>
        : canWrite ? <AuditNote>Revealing is recorded in the audit log. Secrets hide again after 60 seconds or when this panel closes.</AuditNote>
          : <AuditNote>{readOnly ? "Read-only accounts cannot reveal secrets." : "Your role cannot reveal secrets."}</AuditNote>}
    </div>
  );
}

function CredentialDrawer({ id, autoReveal, onClose, onEdit }: { id: string | null; autoReveal: boolean; onClose: () => void; onEdit: (c: Row) => void }) {
  const scope = useScope();
  const canWrite = useCanEdit("credentials.edit");
  const { data: c, error, isLoading } = useRecord<Row>("/credentials", id);
  const actions = useArchiveActions("/credentials", "credential");
  const to = (path: string) => scope.forClient(c?.client_id, path);
  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      width="max-w-xl"
      title={<span className="inline-flex items-center gap-2">{c?.important && <Star className="size-4 fill-amber-400 text-amber-500" />}{c?.name ?? "Credential"}</span>}
      subtitle={c && [c.description, scope.clientId ? null : c.client_name].filter(Boolean).join(" · ")}
      footer={c && canWrite && !c.archived_at ? <Button icon={Pencil} onClick={() => onEdit(c)}>Edit</Button> : undefined}
    >
      {isLoading ? <Loading /> : error || !c ? <ErrorNote error={error ?? new Error("Credential not found.")} /> : (
        <>
          <ArchivedNote row={c} noun="credential" onRestore={canWrite ? () => void actions.restore(c) : undefined} />
          {/* Keyed by record and update time so revealed secrets are dropped when the record changes. */}
          <Section title="Secrets"><Secrets key={`${c.id}-${c.updated_at}-${c.archived_at}`} cred={c} autoReveal={autoReveal} /></Section>
          <Section title="Details">
            <DL items={[
              ["URL", c.uri && <span className="flex items-center gap-1"><ExternalUrl url={c.uri} /><CopyButton text={c.uri} label="Copy URL" iconOnly /></span>],
              ["Contact", c.contact_id && <Link to={to(`/contacts?open=${c.contact_id}`)} className="text-brand-700 hover:underline">{c.contact_name}</Link>],
              ["Device", c.device_id && <Link to={to(`/devices/${c.device_id}`)} className="text-brand-700 hover:underline">{c.device_name}</Link>],
              ["Vendor", c.vendor_id && <Link to={to(`/vendors?open=${c.vendor_id}`)} className="text-brand-700 hover:underline">{c.vendor_name}</Link>],
              ["Password age", <PasswordAge changedAt={c.password_changed_at} hasPassword={c.has_password} />],
              ["Important", c.important ? "Yes" : "No"],
              ["Client", c.client_id && <Link to={`/c/${c.client_id}`} className="text-brand-700 hover:underline">{c.client_name}</Link>],
              ["Created", <Ago ts={c.created_at} />],
              ["Updated", <Ago ts={c.updated_at} />],
            ]} />
          </Section>
        </>
      )}
    </Drawer>
  );
}

// ---------------------------------------------------------------- create / edit

type Draft = {
  client_id: number | null; name: string; description: string; uri: string; important: boolean;
  contact_id: number | null; device_id: number | null; vendor_id: number | null;
  username: SecretDraft; password: SecretDraft; otp_secret: SecretDraft; notes: SecretDraft;
};

function CredentialForm({ open, record, onClose, onSaved }: { open: boolean; record: Row | null; onClose: () => void; onSaved: () => void }) {
  const scope = useScope();
  const { toast } = useFeedback();
  const editing = !!record;
  const blank = (): Draft => ({
    client_id: record?.client_id ?? scope.clientId ?? null, name: record?.name ?? "", description: record?.description ?? "", uri: record?.uri ?? "",
    important: !!record?.important, contact_id: record?.contact_id ?? null, device_id: record?.device_id ?? null, vendor_id: record?.vendor_id ?? null,
    username: emptySecret, password: emptySecret, otp_secret: emptySecret, notes: emptySecret,
  });
  const [d, setD] = useState<Draft>(blank);
  const [showPassword, setShowPassword] = useState(false);
  const [generator, setGenerator] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setD((cur) => ({ ...cur, [k]: v }));

  useEffect(() => {
    if (!open) return;
    setD(blank());
    setShowPassword(false);
    setGenerator(false);
    setError(null);
  }, [open, record]); // eslint-disable-line react-hooks/exhaustive-deps

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!d.client_id) return setError(new Error("Choose the client this credential belongs to."));
    if (!d.name.trim()) return setError(new Error("Enter a name."));
    const body: Record<string, unknown> = {
      name: d.name.trim(), description: d.description.trim() || null, uri: d.uri.trim() || null, important: d.important,
      contact_id: d.contact_id, device_id: d.device_id, vendor_id: d.vendor_id,
    };
    if (!editing) body.client_id = d.client_id;
    putSecret(body, "username", d.username, editing);
    putSecret(body, "password", d.password, editing);
    putSecret(body, "otp_secret", d.otp_secret, editing);
    putSecret(body, "notes", d.notes, editing);
    setBusy(true);
    setError(null);
    try {
      if (editing) await api.patch(`/credentials/${record.id}`, body);
      else await api.post("/credentials", body);
      toast(editing ? "Credential saved" : "Credential created");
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
      size="lg"
      title={editing ? "Edit credential" : "New credential"}
      description="Username, password, one-time code secret, and notes are encrypted on the server."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="credential-form" loading={busy}>{editing ? "Save changes" : "Create credential"}</Button>
        </>
      }
    >
      <form id="credential-form" onSubmit={submit} className="space-y-3.5" autoComplete="off">
        <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
          {!editing && !scope.clientId && (
            <Field label="Client" required className="sm:col-span-2">
              <ClientSelect value={d.client_id} required onChange={(id) => setD((cur) => ({ ...cur, client_id: id, contact_id: null, device_id: null, vendor_id: null }))} />
            </Field>
          )}
          <Field label="Name" required><Input value={d.name} required maxLength={200} onChange={(e) => set("name", e.target.value)} placeholder="Firewall admin" /></Field>
          <Field label="Description"><Input value={d.description} onChange={(e) => set("description", e.target.value)} placeholder="What this login is for" /></Field>
          <Field label="URL" className="sm:col-span-2"><Input value={d.uri} onChange={(e) => set("uri", e.target.value)} placeholder="https://portal.example.com or ssh://host" /></Field>
        </div>

        <div className="border-b border-ink-100 pb-1 text-[11px] font-semibold tracking-wider text-ink-400 uppercase">Secrets</div>
        <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
          <SecretInput label="Username" stored={!!record?.has_username} draft={d.username} onChange={(v) => set("username", v)} />
          <SecretInput
            label="Password" stored={!!record?.has_password} draft={d.password} onChange={(v) => set("password", v)}
            visible={showPassword} onToggleVisible={() => setShowPassword(!showPassword)}
            action={!d.password.clear && <Button icon={Wand2} aria-expanded={generator} onClick={() => setGenerator(!generator)}>Generate</Button>}
          />
          {generator && !d.password.clear && (
            <div className="sm:col-span-2">
              <PasswordGenerator onGenerate={(p) => { set("password", { value: p, clear: false }); setShowPassword(true); }} />
            </div>
          )}
          <div className="sm:col-span-2">
            <SecretInput
              label="One-time code secret (TOTP)" stored={!!record?.has_otp_secret} draft={d.otp_secret} onChange={(v) => set("otp_secret", v)}
              placeholder="Base32 secret or otpauth:// URI" hint="The setup key shown under the QR code."
            />
          </div>
          <div className="sm:col-span-2">
            <SecretInput label="Secret notes" stored={!!record?.has_notes} draft={d.notes} onChange={(v) => set("notes", v)} multiline placeholder="Recovery codes, security questions, anything that must stay encrypted" />
          </div>
        </div>

        <div className="border-b border-ink-100 pb-1 text-[11px] font-semibold tracking-wider text-ink-400 uppercase">Linked to</div>
        <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-3">
          <Field label="Contact"><ContactSelect clientId={d.client_id} value={d.contact_id} onChange={(id) => set("contact_id", id)} placeholder="None" /></Field>
          <Field label="Device"><DeviceSelect clientId={d.client_id} value={d.device_id} onChange={(id) => set("device_id", id)} placeholder="None" /></Field>
          <Field label="Vendor"><VendorSelect clientId={d.client_id} value={d.vendor_id} onChange={(id) => set("vendor_id", id)} disabled={!d.client_id} /></Field>
        </div>
        <Checkbox checked={d.important} onChange={(v) => set("important", v)} label="Important: flag this credential in lists" />
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

// ---------------------------------------------------------------- page

export default function Credentials() {
  const scope = useScope();
  const canWrite = useCanEdit("credentials.edit");
  const canReveal = useCanEdit("credentials.reveal");
  const invalidate = useInvalidate();
  const [archived, setArchived] = useState(false);
  const [importantOnly, setImportantOnly] = useState(false);
  const [editing, setEditing] = useState<Row | null | undefined>(undefined); // undefined = closed, null = new
  const [openId, setOpenId] = useParamState("open");
  const [autoReveal, setAutoReveal] = useState(false);
  const [importing, setImporting] = useState(false);
  const list = useList<Row>("/credentials", { ...scope.query, archived: archived ? "1" : undefined, important: importantOnly ? 1 : undefined }, { sort: "name" });
  const actions = useArchiveActions("/credentials", "credential");
  useNewParam(() => canWrite && setEditing(null));

  const refresh = () => invalidate("list", "record", "nav-counts", "client-overview");
  const open = (c: Row, reveal: boolean) => {
    setAutoReveal(reveal);
    setOpenId(c.id);
  };

  const columns: Column<Row>[] = [
    {
      key: "name", header: "Name", sort: true, className: "w-full max-w-0 min-w-[220px] max-sm:min-w-0",
      cell: (c) => (
        <div className="flex min-w-0 items-start gap-2">
          {c.important ? <Tooltip content="Important"><Star className="mt-0.5 size-4 shrink-0 fill-amber-400 text-amber-500" /></Tooltip> : <KeyRound className="mt-0.5 size-4 shrink-0 text-ink-300" />}
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="truncate font-medium text-ink-900">{c.name}</span>
              {c.has_otp_secret && <Tooltip content="A one-time code (TOTP) secret is stored"><span><Badge tone="blue">TOTP</Badge></span></Tooltip>}
              <ArchivedBadge row={c} />
            </div>
            {c.description && <div className="truncate text-[12px] text-ink-500">{c.description}</div>}
          </div>
        </div>
      ),
    },
    ...clientColumn<Row>(scope, true),
    {
      key: "has_username", header: "Username", className: scope.clientId ? hideBelowXl : hideBelow1536,
      cell: (c) => (c.has_username
        ? <span className="inline-flex items-center gap-1 whitespace-nowrap text-ink-700"><Check className="size-3.5 text-emerald-600" />Stored</span>
        : <span className="text-ink-400">None</span>),
    },
    { key: "uri", header: "URL", className: scope.clientId ? hideBelowXl : hideBelow1536, cell: (c) => <ExternalUrl url={c.uri} className="max-w-40" /> },
    { key: "links", header: "Linked to", className: scope.clientId ? hideBelowXl : hideBelow1400, cell: (c) => <Links c={c} to={(p) => scope.forClient(c.client_id, p)} /> },
    { key: "password_changed_at", header: "Password age", sort: true, className: phoneHidden, help: "Time since the password last changed. Yellow after 90 days, red after a year.", cell: (c) => <PasswordAge changedAt={c.password_changed_at} hasPassword={c.has_password} /> },
    {
      key: "actions", header: "", className: "w-32 text-right",
      cell: (c) => (
        <div className="flex items-center justify-end gap-1">
          {canReveal && !c.archived_at && (c.has_username || c.has_password || c.has_otp_secret || c.has_notes) && <Button size="sm" icon={Eye} onClick={() => open(c, true)}>Reveal</Button>}
          {canWrite && <RowMenu label={c.name} items={actions.menu(c, () => setEditing(c))} />}
        </div>
      ),
    },
  ];

  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New credential</Button>;
  const headerActions = canWrite && (
    <>
      <Button icon={FileUp} onClick={() => setImporting(true)}>Import</Button>
      {newButton}
    </>
  );

  return (
    <>
      <PageHeader icon={KeyRound} title="Credentials" subtitle={<><ScopeNote /><span>{plural(list.total, archived ? "archived credential" : "credential")}</span></>} actions={headerActions} />
      <DataTable
        columns={columns}
        list={list}
        onRowClick={(c) => open(c, false)}
        searchPlaceholder="Search credentials…"
        toolbar={
          <>
            <Checkbox checked={importantOnly} onChange={setImportantOnly} label="Important only" />
            <ArchivedToggle value={archived} onChange={setArchived} />
          </>
        }
        empty={
          <EmptyState icon={KeyRound} title={list.q || importantOnly ? "No credentials match" : archived ? "No archived credentials" : "No credentials yet"} action={!list.q && !archived && !importantOnly ? newButton || undefined : undefined}>
            {list.q || importantOnly ? "Try a different search or filter." : archived ? undefined : "Store logins, shared passwords, and one-time code secrets. They are encrypted, and every view is audited."}
          </EmptyState>
        }
      />
      <div className="mt-2 px-1"><AuditNote>Revealing a secret is recorded in the audit log.</AuditNote></div>
      <CredentialDrawer id={openId} autoReveal={autoReveal} onClose={() => { setOpenId(null); setAutoReveal(false); }} onEdit={(c) => { setAutoReveal(false); setEditing(c); }} />
      <CredentialForm open={editing !== undefined} record={editing ?? null} onClose={() => setEditing(undefined)} onSaved={refresh} />
      <CredentialImport open={importing} onClose={() => setImporting(false)} onImported={refresh} />
    </>
  );
}
