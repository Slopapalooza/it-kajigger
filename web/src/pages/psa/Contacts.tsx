import { useQuery } from "@tanstack/react-query";
import { Contact as ContactIcon, KeyRound, Mail, Pencil, Phone, Plus, Send, Smartphone, Ticket as TicketIcon } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { priorityTone, StatusBadge, ticketStatusTone } from "@/components/bits";
import { blankValue, CustomFieldInput, customFieldPayload, CustomFieldsCard, type CustomFieldShape } from "@/components/CustomFieldsCard";
import { RecordForm, type FieldDef } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, DL, Drawer, EmptyState, ErrorNote, Loading, PageHeader, Spinner, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCan, useCanEdit, useInvalidate, useIsAdmin, useMode, useScope } from "@/lib/scope";
import { useCustomFieldDefs } from "@/pages/automation/CustomFields";
import {
  Ago, ArchivedNote, ArchivedToggle, clientColumn, dash, hideBelow1400, type Row, RowMenu, Section, useArchiveActions, useNewParam, useParamState,
  useRecord, withClient, hideBelowXl, phoneHidden } from "./common";
import type { Ticket } from "./ticket/types";

/**
 * Single company mode: the portal is the employees' self-service portal, and the company is the only client.
 * Giving portal access needs "Manage clients" (portal): without it the portal fields are left out of the form.
 */
const contactFields = (single: boolean, portal: boolean): FieldDef[] => [
  { name: "name", label: "Name", required: true },
  { name: "title", label: "Job title" },
  { name: "email", label: "Email", type: "email" },
  { name: "department", label: "Department" },
  { name: "phone", label: "Phone", type: "tel" },
  { name: "extension", label: "Extension" },
  { name: "mobile", label: "Mobile", type: "tel" },
  { name: "is_primary", label: "Primary contact", type: "checkbox", section: "Roles", hint: "Replaces the client's current primary contact." },
  ...(single ? [] : [{ name: "is_billing", label: "Billing contact", type: "checkbox", help: "Invoices are emailed to billing contacts when the client has no billing email address." } as FieldDef]),
  { name: "is_technical", label: "Technical contact", type: "checkbox" },
  { name: "is_important", label: "Important (VIP)", type: "checkbox" },
  ...(portal ? [
    { name: "portal_access", label: single ? "Can sign in to the self-service portal" : "Can sign in to the client portal", type: "checkbox", section: single ? "Self-service portal" : "Client portal",
      help: "Sign-in links go to the contact's email address. Changing the address signs the contact out of the portal." },
    { name: "portal_role", label: "Sees in the portal", type: "select", when: (v) => !!v.portal_access,
      options: [{ value: "user", label: "Their own requests" }, { value: "manager", label: single ? "Everyone's requests" : "All of the client's requests, invoices, and quotes" }] },
  ] as FieldDef[] : []),
  { name: "notes", label: "Notes", type: "textarea", section: "Other" },
];

// Custom fields are form fields named "cf.<key>"; the payload gathers them into custom_fields.
const cfName = (key: string) => `cf.${key}`;

function customFormFields(defs: CustomFieldShape[]): FieldDef[] {
  return defs.map((f, i) => ({
    name: cfName(f.key), label: f.label, type: "custom", required: f.required && f.type !== "checkbox", hint: f.description || undefined,
    wide: f.type === "multiline" || f.type === "url", section: i === 0 ? "Custom fields" : undefined,
    render: (v, set, values) => <CustomFieldInput f={f} value={v} onChange={set} secretPlaceholder={values.id ? "Unchanged" : undefined} />,
  }));
}

/** The form's starting values: the record's custom field values (or blanks for a new record) as "cf.<key>". */
function customFormValues(defs: CustomFieldShape[], record?: Row | null): Record<string, unknown> {
  const cf = (record?.custom_fields ?? {}) as Record<string, unknown>;
  return Object.fromEntries(defs.map((f) => [cfName(f.key), record ? cf[f.key] : blankValue(f)]).filter(([, v]) => v !== undefined));
}

function customPayload(defs: CustomFieldShape[], p: Record<string, any>, creating: boolean): Record<string, any> {
  const values: Record<string, unknown> = {};
  const out: Record<string, any> = {};
  for (const [k, v] of Object.entries(p)) {
    if (k.startsWith("cf.")) values[k.slice(3)] = v;
    else out[k] = v;
  }
  const cf = customFieldPayload(defs, values, creating);
  if (Object.keys(cf).length > 0 || creating) out.custom_fields = cf;
  return out;
}

export function ContactBadges({ c }: { c: Row }) {
  return (
    <>
      {c.is_primary && <Badge tone="brand">Primary</Badge>}
      {c.is_billing && <Badge tone="green">Billing</Badge>}
      {c.is_technical && <Badge tone="blue">Technical</Badge>}
      {c.is_important && <Badge tone="yellow">Important</Badge>}
      {c.portal_access && <Badge tone="purple">Portal{c.portal_role === "manager" ? " manager" : ""}</Badge>}
    </>
  );
}

function ContactDrawer({ id, onClose, onEdit }: { id: string | null; onClose: () => void; onEdit: (c: Row) => void }) {
  const scope = useScope();
  const canWrite = useCanEdit("docs.edit");
  const canReveal = useCan("credentials.reveal");
  const isAdmin = useIsAdmin();
  const invalidate = useInvalidate();
  const { data: c, error, isLoading } = useRecord<Row>("/contacts", id);
  const actions = useArchiveActions("/contacts", "contact");
  const tickets = useQuery({
    queryKey: ["list", "/tickets", "contact-open", id],
    queryFn: () => api.get<List<Ticket>>("/tickets", { contact_id: id!, open: 1, sort: "-updated_at", limit: 25 }),
    enabled: !!id,
  });
  const creds = useQuery({
    queryKey: ["list", "/credentials", "contact", id],
    queryFn: () => api.get<List<Row>>("/credentials", { contact_id: id!, limit: 50 }),
    enabled: !!id,
  });
  const to = (path: string) => scope.forClient(c?.client_id, path);

  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      title={c?.name ?? "Contact"}
      subtitle={c && (
        <span className="flex flex-wrap items-center gap-1.5">
          {[c.title, c.department, c.client_name].filter(Boolean).join(" · ")}
          <ContactBadges c={c} />
        </span>
      )}
      footer={c && canWrite && !c.archived_at ? (
        <>
          <Link to={to(`/tickets?new=1&contact_id=${c.id}`)} className="mr-auto"><Button icon={TicketIcon}>New ticket for this contact</Button></Link>
          <Button icon={Pencil} onClick={() => onEdit(c)}>Edit</Button>
        </>
      ) : undefined}
    >
      {isLoading ? <Loading /> : error || !c ? <ErrorNote error={error ?? new Error("Contact not found.")} /> : (
        <>
          <ArchivedNote row={c} noun="contact" onRestore={canWrite ? () => void actions.restore(c) : undefined} />
          <Section title="Details">
            <DL
              items={[
                [<span className="inline-flex items-center gap-1.5"><Mail className="size-3.5" />Email</span>, c.email && <a href={`mailto:${c.email}`} className="text-brand-700 hover:underline">{c.email}</a>],
                [<span className="inline-flex items-center gap-1.5"><Phone className="size-3.5" />Phone</span>, c.phone && <a href={`tel:${c.phone}`} className="hover:underline">{c.phone}{c.extension ? ` ext. ${c.extension}` : ""}</a>],
                [<span className="inline-flex items-center gap-1.5"><Smartphone className="size-3.5" />Mobile</span>, c.mobile && <a href={`tel:${c.mobile}`} className="hover:underline">{c.mobile}</a>],
                ["Client", c.client_id && <Link to={`/c/${c.client_id}`} className="text-brand-700 hover:underline">{c.client_name}</Link>],
                ["Added", <Ago ts={c.created_at} />],
                ["Updated", <Ago ts={c.updated_at} />],
              ]}
            />
            {c.notes && <p className="mt-3 rounded-md bg-ink-50 px-3 py-2 text-[13px] whitespace-pre-wrap text-ink-700">{c.notes}</p>}
          </Section>

          <CustomFieldsCard path={`/contacts/${c.id}/custom-fields`} canEdit={canWrite && !c.archived_at} canReveal={canReveal}
            manageLink={isAdmin ? "/custom-fields?entity=contact" : undefined} frame={(p) => <Section {...p} />}
            onSaved={() => invalidate("list", "record")} />

          <Section title={`Open tickets${tickets.data ? ` (${tickets.data.total})` : ""}`}>
            {tickets.isLoading || (!tickets.data && !tickets.error) ? <Spinner /> : tickets.error ? <ErrorNote error={tickets.error} /> : !tickets.data?.items.length ? (
              <p className="text-[13px] text-ink-400">No open tickets for this contact.</p>
            ) : (
              <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
                {tickets.data.items.map((t) => (
                  <li key={t.id}>
                    <Link to={to(`/tickets/${t.id}`)} className="flex items-center gap-2.5 px-3 py-2 hover:bg-ink-50">
                      <span className="w-12 shrink-0 text-[13px] text-ink-500 tabular-nums">#{t.number}</span>
                      <span className="min-w-0 flex-1 truncate text-sm text-ink-900">{t.subject}</span>
                      <StatusBadge value={t.priority} tones={priorityTone} dot={false} />
                      <StatusBadge value={t.status} tones={ticketStatusTone} />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Section>

          <Section title={`Credentials${creds.data ? ` (${creds.data.total})` : ""}`}>
            {creds.isLoading || (!creds.data && !creds.error) ? <Spinner /> : creds.error ? <ErrorNote error={creds.error} /> : !creds.data?.items.length ? (
              <p className="text-[13px] text-ink-400">No credentials are linked to this contact.</p>
            ) : (
              <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
                {creds.data.items.map((k) => (
                  <li key={k.id}>
                    <Link to={to(`/credentials?open=${k.id}`)} className="flex items-center gap-2.5 px-3 py-2 hover:bg-ink-50">
                      <KeyRound className="size-4 shrink-0 text-ink-400" />
                      <span className="min-w-0 flex-1 truncate text-sm text-ink-900">{k.name}</span>
                      {k.important && <Badge tone="yellow">Important</Badge>}
                      <span className="text-[12px] text-ink-500">Open to reveal</span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Section>
        </>
      )}
    </Drawer>
  );
}

export default function Contacts() {
  const scope = useScope();
  const { single } = useMode(); // the company's contacts are its people
  const canWrite = useCanEdit("docs.edit");
  const canGrantPortal = useCanEdit("clients.edit"); // the server asks for it too
  const invalidate = useInvalidate();
  const [archived, setArchived] = useState(false);
  const [editing, setEditing] = useState<Row | null | undefined>(undefined); // undefined = closed, null = new
  const [openId, setOpenId] = useParamState("open");
  const defs = useCustomFieldDefs("contact");
  const cfDefs = useMemo(() => (defs.data?.items ?? []).filter((f) => f.technicians === "edit"), [defs.data]);
  // A stable record for the form: RecordForm resets its values whenever the record object changes.
  const formRecord = useMemo(() => (editing ? { ...editing, ...customFormValues(cfDefs, editing) } : editing), [editing, cfDefs]);
  const list = useList<Row>("/contacts", { ...scope.query, archived: archived ? "1" : undefined }, { sort: "name" });
  const actions = useArchiveActions("/contacts", "contact");
  useNewParam(() => canWrite && setEditing(null));

  const refresh = () => invalidate("list", "record", "lookup", "nav-counts", "client-overview");

  const columns: Column<Row>[] = [
    {
      key: "name", header: "Name", sort: true, className: "min-w-56 max-sm:min-w-0",
      cell: (c) => (
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
            <span className="font-medium whitespace-nowrap text-ink-900">{c.name}</span>
            <ContactBadges c={c} />
          </div>
          {c.title && <div className="truncate text-[12px] text-ink-500">{c.title}</div>}
        </div>
      ),
    },
    ...clientColumn<Row>(scope),
    { key: "department", header: "Department", sort: true, className: `whitespace-nowrap ${scope.clientId ? hideBelowXl : hideBelow1400}` },
    { key: "email", header: "Email", sort: true, className: phoneHidden, cell: (c) => (c.email ? <a href={`mailto:${c.email}`} title={c.email} className="block truncate text-ink-700 hover:text-brand-700 hover:underline max-xl:max-w-36">{c.email}</a> : dash) },
    { key: "phone", header: "Phone", cell: (c) => (c.phone ? <span className="whitespace-nowrap">{c.phone}{c.extension ? <span className="text-ink-400 max-xl:block"> ext. {c.extension}</span> : null}</span> : dash) },
    { key: "mobile", header: "Mobile", className: hideBelow1400, cell: (c) => (c.mobile ? <span className="whitespace-nowrap">{c.mobile}</span> : dash) },
    {
      key: "actions", header: "", className: "w-10 text-right",
      cell: (c) => canWrite && <RowMenu label={c.name} items={[
        ...(canGrantPortal ? [{ label: c.portal_access ? "Send a portal sign-in link" : single ? "Invite to the self-service portal" : "Invite to the client portal", icon: Send, disabled: !c.email, onSelect: () => void invitePortal(c) }] : []),
        ...actions.menu(c, () => setEditing(c)),
      ]} />,
    },
  ];

  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New contact</Button>;
  const { toast } = useFeedback();
  async function invitePortal(c: Row) {
    try {
      const res = await api.post<{ to: string }>(`/contacts/${c.id}/portal-invite`);
      toast(`Portal sign-in link sent to ${res.to}`);
      invalidate("list");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  }

  return (
    <>
      <PageHeader icon={ContactIcon} title={single ? "People" : "Customer contacts"} subtitle={<><ScopeNote /><span>{plural(list.total, archived ? "archived contact" : "contact")}</span></>} actions={newButton} />
      <DataTable
        columns={columns}
        list={list}
        onRowClick={(c) => setOpenId(c.id)}
        searchPlaceholder="Search contacts…"
        toolbar={<ArchivedToggle value={archived} onChange={setArchived} />}
        empty={
          <EmptyState icon={ContactIcon} title={list.q ? "No contacts match" : archived ? "No archived contacts" : "No contacts yet"} action={!list.q && !archived ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : undefined}
          </EmptyState>
        }
      />
      <ContactDrawer id={openId} onClose={() => setOpenId(null)} onEdit={(c) => setEditing(c)} />
      <RecordForm
        open={editing !== undefined}
        onClose={() => setEditing(undefined)}
        noun="contact"
        path="/contacts"
        fields={[...withClient(contactFields(single, canGrantPortal), scope, !!editing), ...customFormFields(cfDefs)]}
        record={formRecord}
        defaults={{ ...(scope.clientId ? { client_id: scope.clientId } : {}), ...customFormValues(cfDefs) }}
        transform={(p) => customPayload(cfDefs, p, !editing)}
        size="lg"
        onSaved={refresh}
      />
    </>
  );
}
