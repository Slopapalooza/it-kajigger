import { AlertTriangle, CloudDownload, Pencil, Plus, RefreshCw, Search, ShieldCheck } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { Expiry } from "@/components/bits";
import { LookupSelect, RecordForm, type FieldDef } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, cx, DL, Drawer, EmptyState, ErrorNote, Field, Input, Loading, Modal, PageHeader, Tooltip, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage } from "@/lib/api";
import { fmtDateTime, plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import {
  Ago, ArchivedNote, ArchivedToggle, clientColumn, Collapsible, CopyButton, dash, Pre, type Row, RowMenu, Section, useArchiveActions, useNewParam,
  useParamState, useRecord, withClient, hideBelow1536, hideBelowXl, phoneHidden } from "./common";
import { ClientSelect } from "./pickers";

const domainLookup: FieldDef = {
  name: "domain_id", label: "Linked domain", type: "lookup", when: (v) => !!v.client_id,
  lookup: { path: "/domains", query: (v) => ({ client_id: v.client_id, sort: "name" }) },
  hint: "Shows this certificate on the domain's page.",
};

const certificateFields: FieldDef[] = [
  { name: "name", label: "Name", required: true, placeholder: "Company website" },
  domainLookup,
  { name: "domain", label: "Host to check", placeholder: "www.example.com", hint: "Leave empty for a certificate that cannot be reached from the server." },
  { name: "port", label: "Port", type: "number", placeholder: "443" },
  { name: "description", label: "Description", wide: true },
  { name: "subject", label: "Subject", section: "Certificate details", wide: true, placeholder: "CN=www.example.com" },
  { name: "issued_by", label: "Issued by", placeholder: "CN=R11,O=Let's Encrypt,C=US" },
  { name: "expires_at", label: "Expires", type: "datetime" },
  { name: "public_key", label: "Certificate (PEM)", type: "textarea", mono: true, rows: 5, placeholder: "-----BEGIN CERTIFICATE-----" },
  { name: "notes", label: "Notes", type: "textarea", rows: 3 },
];

/** Common name from a distinguished name ("CN=R11,O=Let's Encrypt,C=US" becomes "R11"); the input when there is none. */
function commonName(dn: string | null | undefined): string {
  if (!dn) return "";
  const m = /(?:^|,)\s*CN=([^,]+)/i.exec(dn);
  return m ? m[1]!.trim() : dn;
}
function organization(dn: string | null | undefined): string {
  const m = /(?:^|,)\s*O=([^,]+)/i.exec(dn ?? "");
  return m ? m[1]!.trim() : "";
}
const hostPort = (c: Row) => (c.domain ? `${c.domain}${c.port && c.port !== 443 ? `:${c.port}` : ""}` : "");

type Preview = { domain: string; port: number; subject: string; issued_by: string; issued_at: string | null; expires_at: string | null; dns_names: string[] | null; public_key: string };

function AddFromHost({ open, onClose, onSaved }: { open: boolean; onClose: () => void; onSaved: (c: Row) => void }) {
  const scope = useScope();
  const { toast } = useFeedback();
  const [host, setHost] = useState("");
  const [port, setPort] = useState("443");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [name, setName] = useState("");
  const [clientId, setClientId] = useState<number | null>(null);
  const [domainId, setDomainId] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open) return;
    setHost(""); setPort("443"); setPreview(null); setName(""); setError(null); setClientId(scope.clientId ?? null); setDomainId(null);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const fetchCert = async (e: FormEvent) => {
    e.preventDefault();
    const p = Number(port || 443);
    if (!host.trim()) return setError(new Error("Enter a host name or IP address."));
    if (!Number.isInteger(p) || p < 1 || p > 65535) return setError(new Error("The port must be between 1 and 65535."));
    setBusy(true);
    setError(null);
    setPreview(null);
    try {
      const res = await api.post<Preview>("/certificates/fetch", { domain: host.trim(), port: p });
      setPreview(res);
      setName((n) => n || res.domain);
    } catch (err) {
      // 502 = the server could not reach the host; its message already says which host and why.
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const save = async () => {
    if (!preview) return;
    if (!clientId) return setError(new Error("Choose the client this certificate belongs to."));
    if (!name.trim()) return setError(new Error("Enter a name."));
    setBusy(true);
    setError(null);
    try {
      const c = await api.post<Row>("/certificates", {
        client_id: clientId, name: name.trim(), domain: preview.domain, port: preview.port,
        subject: preview.subject, issued_by: preview.issued_by, expires_at: preview.expires_at, public_key: preview.public_key, domain_id: domainId,
      });
      toast("Certificate added");
      onSaved(c);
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
      size="md"
      title="Add certificate from host"
      description="The server connects to the host, reads its certificate, and shows it here before anything is saved."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!preview} loading={busy && !!preview} onClick={() => void save()}>Save certificate</Button>
        </>
      }
    >
      <div className="space-y-4">
        <form onSubmit={fetchCert} className="flex items-end gap-2">
          <Field label="Host" required className="flex-1"><Input value={host} onChange={(e) => { setHost(e.target.value); setPreview(null); }} placeholder="www.example.com" autoFocus /></Field>
          <Field label="Port" className="w-24"><Input type="number" min={1} max={65535} value={port} onChange={(e) => { setPort(e.target.value); setPreview(null); }} /></Field>
          <Button type="submit" icon={Search} loading={busy && !preview}>Fetch</Button>
        </form>
        {preview && (
          <>
            <div className="rounded-lg border border-emerald-200 bg-emerald-50/60 p-3">
              <p className="mb-2 flex items-center gap-1.5 text-[13px] font-medium text-emerald-800"><ShieldCheck className="size-4" />Certificate read from {preview.domain}:{preview.port}</p>
              <DL items={[
                ["Subject", <span className="font-mono text-[12.5px]">{preview.subject}</span>],
                ["Issued by", <span className="font-mono text-[12.5px]">{preview.issued_by}</span>],
                ["Issued", preview.issued_at && fmtDateTime(preview.issued_at)],
                ["Expires", <Expiry date={preview.expires_at} />],
                ["Covers", preview.dns_names?.length ? <span className="font-mono text-[12.5px]">{preview.dns_names.slice(0, 8).join(", ")}{preview.dns_names.length > 8 ? ` and ${preview.dns_names.length - 8} more` : ""}</span> : null],
              ]} />
            </div>
            <div className="grid gap-3.5 sm:grid-cols-2">
              {!scope.clientId && <Field label="Client" required className="sm:col-span-2"><ClientSelect value={clientId} onChange={(id) => { setClientId(id); setDomainId(null); }} required /></Field>}
              <Field label="Name" required><Input value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} /></Field>
              <Field label="Linked domain">
                {clientId ? <LookupSelect lookup={{ path: "/domains", query: { client_id: clientId, sort: "name" } }} value={domainId} onChange={setDomainId} /> : <Input disabled placeholder="Choose a client first" />}
              </Field>
            </div>
          </>
        )}
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

function CertificateDrawer({ id, onClose, onEdit, onRefresh, refreshing }: { id: string | null; onClose: () => void; onEdit: (c: Row) => void; onRefresh: (c: Row) => void; refreshing: boolean }) {
  const scope = useScope();
  const canWrite = useCanEdit("docs.edit");
  const { data: c, error, isLoading } = useRecord<Row>("/certificates", id);
  const actions = useArchiveActions("/certificates", "certificate");
  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      title={c?.name ?? "Certificate"}
      subtitle={c && [hostPort(c), c.description, scope.clientId ? null : c.client_name].filter(Boolean).join(" · ")}
      footer={c && canWrite && !c.archived_at ? (
        <>
          {c.domain && <Button icon={RefreshCw} loading={refreshing} onClick={() => onRefresh(c)} className="mr-auto">Refresh now</Button>}
          <Button icon={Pencil} onClick={() => onEdit(c)}>Edit</Button>
        </>
      ) : undefined}
    >
      {isLoading ? <Loading /> : error || !c ? <ErrorNote error={error ?? new Error("Certificate not found.")} /> : (
        <>
          <ArchivedNote row={c} noun="certificate" onRestore={canWrite ? () => void actions.restore(c) : undefined} />
          {c.last_error && (
            <div className="mb-4 flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span><span className="font-medium">The last check failed.</span> {c.last_error} The details below are from the last successful read.</span>
            </div>
          )}
          <Section title="Certificate">
            <DL items={[
              ["Expires", c.expires_at && <span className="inline-flex flex-wrap items-center gap-x-2"><Expiry date={c.expires_at} /><span className="text-ink-500">{new Date(c.expires_at).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })}</span></span>],
              ["Subject", c.subject && <span className="font-mono text-[12.5px]">{c.subject}</span>],
              ["Issued by", c.issued_by && <span className="font-mono text-[12.5px]">{c.issued_by}</span>],
              ["Host", c.domain ? <span className="font-mono text-[12.5px]">{c.domain}:{c.port ?? 443}</span> : <span className="text-ink-400">Not checked automatically</span>],
              ["Last checked", c.last_checked_at ? <Ago ts={c.last_checked_at} /> : <span className="text-ink-400">Never</span>],
              ["Linked domain", c.domain_id && <Link to={scope.forClient(c.client_id, `/domains?open=${c.domain_id}`)} className="text-brand-700 hover:underline">{c.domain_name}</Link>],
              ["Client", c.client_id && <Link to={`/c/${c.client_id}`} className="text-brand-700 hover:underline">{c.client_name}</Link>],
            ]} />
          </Section>
          {c.notes && <Section title="Notes"><p className="text-[13px] whitespace-pre-wrap text-ink-700">{c.notes}</p></Section>}
          <Section title="PEM">
            {c.public_key ? (
              <Collapsible title="Leaf certificate (PEM)" actions={<CopyButton text={c.public_key} label="Copy PEM" />}>
                <Pre>{c.public_key}</Pre>
              </Collapsible>
            ) : (
              <p className="text-[13px] text-ink-400">No certificate text is stored. Refresh from the host, or paste the PEM in Edit.</p>
            )}
          </Section>
        </>
      )}
    </Drawer>
  );
}

export default function Certificates() {
  const scope = useScope();
  const canWrite = useCanEdit("docs.edit");
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [archived, setArchived] = useState(false);
  const [editing, setEditing] = useState<Row | null | undefined>(undefined);
  const [adding, setAdding] = useState(false);
  const [openId, setOpenId] = useParamState("open");
  const [refreshing, setRefreshing] = useState<number | null>(null);
  const list = useList<Row>("/certificates", { ...scope.query, archived: archived ? "1" : undefined }, { sort: "expires_at" });
  const actions = useArchiveActions("/certificates", "certificate");
  useNewParam(() => canWrite && setAdding(true));

  const reload = () => invalidate("list", "record", "nav-counts", "client-overview");
  const refresh = async (c: Row) => {
    setRefreshing(c.id);
    try {
      const after = await api.post<Row>(`/certificates/${c.id}/refresh`);
      if (after.last_error) toast(`Could not read the certificate from ${hostPort(after)}: ${after.last_error}`, "error");
      else if (after.expires_at !== c.expires_at) toast(`Certificate updated: now expires ${fmtDateTime(after.expires_at)}`);
      else toast("Certificate checked: no change");
      reload();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setRefreshing(null);
    }
  };

  const columns: Column<Row>[] = [
    {
      key: "name", header: "Name", sort: true, className: "w-full max-w-0 min-w-[160px] max-sm:min-w-0",
      cell: (c) => (
        <div className="min-w-0">
          <div className="truncate font-medium text-ink-900">{c.name}</div>
          {/* The subject's name, unless it only repeats the Host column (hidden on phones). */}
          {c.subject && <div className={cx("truncate text-[12px] text-ink-500", commonName(c.subject).toLowerCase() === String(c.domain ?? "").toLowerCase() && "sm:hidden")}>{commonName(c.subject)}</div>}
        </div>
      ),
    },
    ...clientColumn<Row>(scope),
    { key: "domain", header: "Host", sort: true, className: phoneHidden, cell: (c) => (c.domain ? <span className="block truncate font-mono text-[12.5px] whitespace-nowrap text-ink-800 max-xl:max-w-48" title={`${c.domain}:${c.port ?? 443}`}>{c.domain}:{c.port ?? 443}</span> : dash) },
    {
      key: "issued_by", header: "Issuer", sort: true, className: scope.clientId ? hideBelowXl : hideBelow1536,
      cell: (c) => (c.issued_by ? (
        <Tooltip content={c.issued_by}>
          <span className="block max-w-48 truncate">{organization(c.issued_by) || commonName(c.issued_by)}</span>
        </Tooltip>
      ) : dash),
    },
    { key: "expires_at", header: "Expires", sort: true, cell: (c) => <div className="[&>span]:flex-wrap [&>span]:gap-y-0.5"><Expiry date={c.expires_at} /></div> },
    {
      key: "last_checked_at", header: "Last check", className: hideBelowXl,
      cell: (c) => (c.last_error ? (
        <Tooltip content={c.last_error}>
          <span className="inline-flex items-center gap-1 text-[12.5px] font-medium whitespace-nowrap text-amber-700"><AlertTriangle className="size-3.5" />Failed {c.last_checked_at ? <Ago ts={c.last_checked_at} /> : ""}</span>
        </Tooltip>
      ) : c.last_checked_at ? <Ago ts={c.last_checked_at} className="text-[12.5px] text-ink-700" /> : <span className="text-[12.5px] text-ink-400">Never</span>),
    },
    {
      key: "actions", header: "", className: "w-20 text-right",
      cell: (c) => canWrite && (
        <div className="flex items-center justify-end gap-0.5">
          {!c.archived_at && c.domain && (
            <Tooltip content="Read the certificate from the host again">
              <Button size="sm" variant="ghost" icon={RefreshCw} aria-label={`Refresh ${c.name}`} loading={refreshing === c.id} disabled={refreshing !== null} onClick={() => void refresh(c)} />
            </Tooltip>
          )}
          <RowMenu label={c.name} items={actions.menu(c, () => setEditing(c))} />
        </div>
      ),
    },
  ];

  const addButtons = canWrite && (
    <>
      <Button icon={Plus} onClick={() => setEditing(null)}>Enter manually</Button>
      <Button variant="primary" icon={CloudDownload} onClick={() => setAdding(true)}>Add from host</Button>
    </>
  );

  return (
    <>
      <PageHeader icon={ShieldCheck} title="Certificates" subtitle={<><ScopeNote /><span>{plural(list.total, archived ? "archived certificate" : "certificate")}</span></>} actions={addButtons} />
      <DataTable
        columns={columns}
        list={list}
        onRowClick={(c) => setOpenId(c.id)}
        searchPlaceholder="Search certificates…"
        toolbar={<ArchivedToggle value={archived} onChange={setArchived} />}
        empty={
          <EmptyState icon={ShieldCheck} title={list.q ? "No certificates match" : archived ? "No archived certificates" : "No certificates yet"} action={!list.q && !archived && canWrite ? <Button variant="primary" icon={CloudDownload} onClick={() => setAdding(true)}>Add from host</Button> : undefined}>
            {list.q ? "Try a different search." : archived ? undefined : "Enter a host and the server reads its TLS certificate. Certificates are rechecked daily so expiry dates stay current."}
          </EmptyState>
        }
      />
      <CertificateDrawer id={openId} onClose={() => setOpenId(null)} onEdit={(c) => setEditing(c)} onRefresh={(c) => void refresh(c)} refreshing={refreshing !== null && String(refreshing) === openId} />
      <AddFromHost open={adding} onClose={() => setAdding(false)} onSaved={(c) => { reload(); setOpenId(c.id); }} />
      <RecordForm
        open={editing !== undefined}
        onClose={() => setEditing(undefined)}
        noun="certificate"
        path="/certificates"
        fields={withClient(certificateFields, scope, !!editing)}
        record={editing}
        defaults={scope.clientId ? { client_id: scope.clientId } : undefined}
        size="lg"
        onSaved={reload}
      />
    </>
  );
}
