import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Globe, Pencil, Plus, RefreshCw, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Expiry } from "@/components/bits";
import { RecordForm, type FieldDef } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, DL, Drawer, EmptyState, ErrorNote, HelpTip, Loading, Modal, PageHeader, Spinner, Tooltip, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import {
  Ago, ArchivedNote, ArchivedToggle, clientColumn, Collapsible, CopyButton, dash, ExpiryDay, fmtDay, Lines, Pre, type Row, RowMenu, Section,
  useArchiveActions, useNewParam, useParamState, useRecord, withClient, hideBelowXl, phoneHidden } from "./common";
import { vendorField } from "./pickers";

const domainFields: FieldDef[] = [
  { name: "name", label: "Domain name", required: true, placeholder: "example.com", hint: "A pasted URL is reduced to the bare domain." },
  { name: "expires_at", label: "Registration expires", type: "date", hint: "Filled in by Refresh when the registry publishes it." },
  { name: "description", label: "Description", wide: true, placeholder: "Primary email and website domain" },
  vendorField("registrar_id", "Registrar", { section: "Providers" }),
  vendorField("dns_host_id", "DNS host"),
  vendorField("web_host_id", "Web host"),
  vendorField("mail_host_id", "Mail host"),
  { name: "notes", label: "Notes", type: "textarea", section: "Other" },
];

type RefreshResult = { before: Row; after: Row & { lookup_errors: string[] } };

const WATCHED: [string, string, "day" | "lines" | "text"][] = [
  ["expires_at", "Registration expiry", "day"], ["ip", "IP address", "text"], ["name_servers", "Name servers", "lines"],
  ["mail_servers", "Mail servers", "lines"], ["txt_records", "TXT records", "lines"],
];

function norm(v: unknown, kind: "day" | "lines" | "text"): string {
  if (v === null || v === undefined || v === "") return "";
  if (kind === "day") return fmtDay(String(v));
  if (kind === "lines") return String(v).split("\n").map((l) => l.trim()).filter(Boolean).sort().join("\n");
  return String(v);
}

function RefreshDialog({ result, onClose }: { result: RefreshResult | null; onClose: () => void }) {
  const changes = result ? WATCHED.map(([key, label, kind]) => ({ label, kind, from: norm(result.before[key], kind), to: norm(result.after[key], kind) })).filter((c) => c.from !== c.to) : [];
  const errors = result?.after.lookup_errors ?? [];
  return (
    <Modal open={!!result} onClose={onClose} title={`Refresh results for ${result?.after.name ?? ""}`} size="md" footer={<Button variant="primary" onClick={onClose}>Done</Button>}>
      {result && (
        <div className="space-y-3">
          {changes.length === 0 ? (
            <p className="flex items-center gap-2 text-sm text-ink-700"><CheckCircle2 className="size-4 text-emerald-500" />{errors.length ? "Nothing changed in the records that could be looked up." : "Everything was looked up and nothing has changed."}</p>
          ) : (
            <div>
              <p className="mb-2 text-sm font-medium text-ink-800">{plural(changes.length, "change")} found</p>
              <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
                {changes.map((c) => (
                  <li key={c.label} className="px-3 py-2 text-[13px]">
                    <div className="mb-1 font-medium text-ink-800">{c.label}</div>
                    <div className="grid gap-2 sm:grid-cols-2">
                      <div>
                        <div className="text-[11px] font-semibold tracking-wide text-ink-400 uppercase">Before</div>
                        <div className="font-mono text-[12px] break-all whitespace-pre-wrap text-ink-500">{c.from || "(empty)"}</div>
                      </div>
                      <div>
                        <div className="text-[11px] font-semibold tracking-wide text-emerald-600 uppercase">Now</div>
                        <div className="font-mono text-[12px] break-all whitespace-pre-wrap text-ink-900">{c.to || "(empty)"}</div>
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {errors.length > 0 && (
            <div className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
              <p className="mb-1 flex items-center gap-1.5 font-medium"><AlertTriangle className="size-4" />{plural(errors.length, "lookup")} failed; the stored values were kept</p>
              <ul className="list-disc space-y-0.5 pl-5">{errors.map((e, i) => <li key={i} className="break-words">{e}</li>)}</ul>
            </div>
          )}
        </div>
      )}
    </Modal>
  );
}

function prettyJson(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function DomainDrawer({ id, onClose, onEdit, onRefresh, refreshing }: { id: string | null; onClose: () => void; onEdit: (d: Row) => void; onRefresh: (d: Row) => void; refreshing: boolean }) {
  const scope = useScope();
  const canWrite = useCanEdit("docs.edit");
  const { data: d, error, isLoading } = useRecord<Row>("/domains", id);
  const actions = useArchiveActions("/domains", "domain");
  const certs = useQuery({
    queryKey: ["list", "/certificates", "domain", id],
    queryFn: () => api.get<List<Row>>("/certificates", { domain_id: id!, limit: 50 }),
    enabled: !!id,
  });
  const to = (path: string) => scope.forClient(d?.client_id, path);
  const vendor = (vid: number | null, name: string | null) => vid && <Link to={to(`/vendors?open=${vid}`)} className="text-brand-700 hover:underline">{name}</Link>;
  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      title={d?.name ?? "Domain"}
      subtitle={d && [d.description, scope.clientId ? null : d.client_name].filter(Boolean).join(" · ")}
      footer={d && canWrite && !d.archived_at ? (
        <>
          <Button icon={RefreshCw} loading={refreshing} onClick={() => onRefresh(d)} className="mr-auto">Refresh now</Button>
          <Button icon={Pencil} onClick={() => onEdit(d)}>Edit</Button>
        </>
      ) : undefined}
    >
      {isLoading ? <Loading /> : error || !d ? <ErrorNote error={error ?? new Error("Domain not found.")} /> : (
        <>
          <ArchivedNote row={d} noun="domain" onRestore={canWrite ? () => void actions.restore(d) : undefined} />
          <Section title="Registration">
            <DL cols={2} items={[
              ["Expires", <ExpiryDay date={d.expires_at} />],
              ["Registrar", vendor(d.registrar_id, d.registrar_name)],
              ["IP address", d.ip && <span className="font-mono text-[12.5px]">{d.ip}</span>],
              ["DNS host", vendor(d.dns_host_id, d.dns_host_name)],
              [<span className="inline-flex items-center gap-1">Last checked<HelpTip>The server looks up DNS and registration data for every domain once a week. Refresh now looks them up at once.</HelpTip></span>, d.last_checked_at ? <Ago ts={d.last_checked_at} /> : <span className="text-ink-400">Never</span>],
              ["Web host", vendor(d.web_host_id, d.web_host_name)],
              ["Client", d.client_id && <Link to={`/c/${d.client_id}`} className="text-brand-700 hover:underline">{d.client_name}</Link>],
              ["Mail host", vendor(d.mail_host_id, d.mail_host_name)],
            ]} />
          </Section>
          <Section title="Name servers"><Lines value={d.name_servers} empty={d.last_checked_at ? "No NS records found." : "Not looked up yet. Use Refresh."} /></Section>
          <Section title="Mail servers (MX)"><Lines value={d.mail_servers} empty={d.last_checked_at ? "No MX records found." : "Not looked up yet."} /></Section>
          <Section title="TXT records"><Lines value={d.txt_records} empty={d.last_checked_at ? "No TXT records found." : "Not looked up yet."} /></Section>
          {d.notes && <Section title="Notes"><p className="text-[13px] whitespace-pre-wrap text-ink-700">{d.notes}</p></Section>}
          <Section title={`Certificates${certs.data ? ` (${certs.data.total})` : ""}`}>
            {certs.isLoading || (!certs.data && !certs.error) ? <Spinner /> : certs.error ? <ErrorNote error={certs.error} /> : !certs.data?.items.length ? (
              <p className="text-[13px] text-ink-400">No certificates are linked to this domain. Link one from Certificates.</p>
            ) : (
              <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
                {certs.data.items.map((c) => (
                  <li key={c.id}>
                    <Link to={to(`/certificates?open=${c.id}`)} className="flex items-center gap-2.5 px-3 py-2 hover:bg-ink-50">
                      <ShieldCheck className="size-4 shrink-0 text-ink-400" />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-sm text-ink-900">{c.name}</span>
                        <span className="block truncate text-[12px] text-ink-500">{c.domain}{c.port && c.port !== 443 ? `:${c.port}` : ""}</span>
                      </span>
                      <span className="text-[13px]"><Expiry date={c.expires_at} /></span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Section>
          <Section title="Registration data">
            {d.whois_raw ? (
              <Collapsible title="Raw registration record (RDAP)" actions={<CopyButton text={prettyJson(d.whois_raw)} />}>
                <Pre>{prettyJson(d.whois_raw)}</Pre>
              </Collapsible>
            ) : (
              <p className="text-[13px] text-ink-400">No registration record has been fetched yet.</p>
            )}
          </Section>
        </>
      )}
    </Drawer>
  );
}

export default function Domains() {
  const scope = useScope();
  const canWrite = useCanEdit("docs.edit");
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [archived, setArchived] = useState(false);
  const [editing, setEditing] = useState<Row | null | undefined>(undefined);
  const [openId, setOpenId] = useParamState("open");
  const [refreshing, setRefreshing] = useState<number | null>(null);
  const [result, setResult] = useState<RefreshResult | null>(null);
  const list = useList<Row>("/domains", { ...scope.query, archived: archived ? "1" : undefined }, { sort: "name" });
  const actions = useArchiveActions("/domains", "domain");
  useNewParam(() => canWrite && setEditing(null));

  const reload = () => invalidate("list", "record", "nav-counts", "client-overview");
  const refresh = async (d: Row) => {
    setRefreshing(d.id);
    try {
      const after = await api.post<RefreshResult["after"]>(`/domains/${d.id}/refresh`);
      setResult({ before: d, after: { ...after, lookup_errors: after.lookup_errors ?? [] } });
      reload();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setRefreshing(null);
    }
  };

  const columns: Column<Row>[] = [
    {
      key: "name", header: "Domain", sort: true, className: "w-full max-w-0 min-w-[200px] max-sm:min-w-0",
      cell: (d) => (
        <div className="min-w-0">
          <div className="truncate font-medium text-ink-900">{d.name}</div>
          {d.description && <div className="truncate text-[12px] text-ink-500">{d.description}</div>}
        </div>
      ),
    },
    ...clientColumn<Row>(scope, true),
    { key: "registrar_name", header: "Registrar", sort: true, className: phoneHidden, cell: (d) => (d.registrar_name ? <span className="block max-w-44 truncate" title={d.registrar_name}>{d.registrar_name}</span> : dash) },
    { key: "expires_at", header: "Expires", sort: true, cell: (d) => <ExpiryDay date={d.expires_at} /> },
    { key: "dns_host_name", header: "DNS host", className: hideBelowXl, cell: (d) => (d.dns_host_name ? <span className="block max-w-44 truncate" title={d.dns_host_name}>{d.dns_host_name}</span> : dash) },
    { key: "last_checked_at", header: "Last checked", sort: true, className: hideBelowXl, help: "The server looks up DNS and registration data for every domain once a week.", cell: (d) => (d.last_checked_at ? <Ago ts={d.last_checked_at} className="text-[12.5px] text-ink-700" /> : <span className="text-[12.5px] text-ink-400">Never</span>) },
    {
      key: "actions", header: "", className: "w-20 text-right",
      cell: (d) => canWrite && (
        <div className="flex items-center justify-end gap-0.5">
          {!d.archived_at && (
            <Tooltip content="Refresh DNS and registration">
              <Button size="sm" variant="ghost" icon={RefreshCw} aria-label={`Refresh ${d.name}`} loading={refreshing === d.id} disabled={refreshing !== null} onClick={() => void refresh(d)} />
            </Tooltip>
          )}
          <RowMenu label={d.name} items={actions.menu(d, () => setEditing(d))} />
        </div>
      ),
    },
  ];

  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New domain</Button>;

  return (
    <>
      <PageHeader icon={Globe} title="Domains" subtitle={<><ScopeNote /><span>{plural(list.total, archived ? "archived domain" : "domain")}</span></>} actions={newButton} />
      <DataTable
        columns={columns}
        list={list}
        onRowClick={(d) => setOpenId(d.id)}
        searchPlaceholder="Search domains…"
        toolbar={<ArchivedToggle value={archived} onChange={setArchived} />}
        empty={
          <EmptyState icon={Globe} title={list.q ? "No domains match" : archived ? "No archived domains" : "No domains yet"} action={!list.q && !archived ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : archived ? undefined : "Track registration expiry, DNS, and mail records. Domains are rechecked weekly, or on demand with Refresh."}
          </EmptyState>
        }
      />
      <DomainDrawer id={openId} onClose={() => setOpenId(null)} onEdit={(d) => setEditing(d)} onRefresh={(d) => void refresh(d)} refreshing={refreshing !== null && String(refreshing) === openId} />
      <RefreshDialog result={result} onClose={() => setResult(null)} />
      <RecordForm
        open={editing !== undefined}
        onClose={() => setEditing(undefined)}
        noun="domain"
        path="/domains"
        fields={withClient(domainFields, scope, !!editing)}
        record={editing}
        defaults={scope.clientId ? { client_id: scope.clientId } : undefined}
        size="lg"
        transform={(p) => ({ ...p, expires_at: p.expires_at ? String(p.expires_at).slice(0, 10) : null })}
        onSaved={reload}
      />
    </>
  );
}
