import { ExternalLink, Pencil, Plus, Truck } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { RecordForm, type FieldDef } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, DL, Drawer, EmptyState, ErrorNote, HelpTip, Loading, PageHeader, Tooltip } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useMode, useScope } from "@/lib/scope";
import {
  Ago, ArchivedNote, ArchivedToggle, dash, ExternalUrl, hideBelow1400, type Row, RowMenu, Section, useArchiveActions, useNewParam, useParamState,
  useRecord, hideBelowXl, phoneHidden } from "./common";

const vendorFields: FieldDef[] = [
  { name: "name", label: "Name", required: true },
  { name: "code", label: "Vendor code", placeholder: "Short internal code" },
  { name: "description", label: "What they provide", wide: true, placeholder: "Internet service, Microsoft 365 licensing, copier lease…" },
  { name: "contact_name", label: "Contact name", section: "Contact" },
  { name: "phone", label: "Phone", type: "tel" },
  { name: "email", label: "Email", type: "email" },
  { name: "website", label: "Website", placeholder: "example.com" },
  { name: "account_number", label: "Account number", section: "Account" },
  { name: "tax_id", label: "Tax ID", placeholder: "EIN, VAT, or ABN", hint: "Matches the vendor to the same supplier in your accounting system." },
  { name: "hours", label: "Support hours", placeholder: "Mon-Fri 8-6 ET" },
  { name: "sla", label: "SLA", wide: true, placeholder: "4-hour response, next business day on site" },
  { name: "notes", label: "Notes", type: "textarea" },
];

const customerClientField: FieldDef = {
  name: "client_id", label: "Client", type: "lookup", required: true, wide: true, lookup: { path: "/clients/", query: { sort: "name" } },
  hint: "The client whose vendor this is. Your own vendors are under Administration › Vendors.",
};

export function SharedBadge() {
  return <Tooltip content="Your company's vendor (under Administration › Vendors), available for every client"><span><Badge tone="purple">Your vendor</Badge></span></Tooltip>;
}

function VendorDrawer({ id, onClose, onEdit, mayEdit }: { id: string | null; onClose: () => void; onEdit: (v: Row) => void; mayEdit: (v: Row) => boolean }) {
  const canWrite = useCanEdit("docs.edit");
  const { data: v, error, isLoading } = useRecord<Row>("/vendors", id);
  const actions = useArchiveActions("/vendors", "vendor");
  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      width="max-w-xl"
      title={v?.name ?? "Vendor"}
      subtitle={v && <span className="flex flex-wrap items-center gap-1.5">{v.description}{!v.client_id && <SharedBadge />}</span>}
      footer={v && canWrite && !v.archived_at ? (
        mayEdit(v) ? <Button icon={Pencil} onClick={() => onEdit(v)}>Edit</Button>
          : <Link to={`/admin/vendors?open=${v.id}`}><Button icon={ExternalLink}>Manage under Administration</Button></Link>
      ) : undefined}
    >
      {isLoading ? <Loading /> : error || !v ? <ErrorNote error={error ?? new Error("Vendor not found.")} /> : (
        <>
          <ArchivedNote row={v} noun="vendor" onRestore={canWrite && mayEdit(v) ? () => void actions.restore(v) : undefined} />
          <Section title="Contact">
            <DL items={[
              ["Contact name", v.contact_name],
              ["Phone", v.phone && <a href={`tel:${v.phone}`} className="hover:underline">{v.phone}</a>],
              ["Email", v.email && <a href={`mailto:${v.email}`} className="text-brand-700 hover:underline">{v.email}</a>],
              ["Website", v.website && <ExternalUrl url={v.website} />],
            ]} />
          </Section>
          <Section title="Account">
            <DL items={[
              ["Account number", v.account_number && <span className="font-mono text-[12.5px]">{v.account_number}</span>],
              ["Vendor code", v.code],
              ["Support hours", v.hours],
              ["SLA", v.sla],
              ["Belongs to", v.client_id ? <Link to={`/c/${v.client_id}`} className="text-brand-700 hover:underline">{v.client_name}</Link> : "Your company (available for every client)"],
              ["Updated", <Ago ts={v.updated_at} />],
            ]} />
          </Section>
          {v.notes && <Section title="Notes"><p className="text-[13px] whitespace-pre-wrap text-ink-700">{v.notes}</p></Section>}
        </>
      )}
    </Drawer>
  );
}

/** Vendors: "customer" lists the vendors that belong to clients (Documentation > Customer vendors); "msp" lists the
 * MSP's own vendors, which every client's records can refer to (Administration > Vendors). */
export default function Vendors({ mode = "customer" }: { mode?: "customer" | "msp" }) {
  const scope = useScope();
  const msp = mode === "msp";
  // Single company mode: the company's vendors are just "Vendors", and the shared ones are its purchasing suppliers.
  const { single } = useMode();
  const canWrite = useCanEdit("docs.edit");
  const invalidate = useInvalidate();
  const [archived, setArchived] = useState(false);
  const [editing, setEditing] = useState<Row | null | undefined>(undefined);
  const [openId, setOpenId] = useParamState("open");
  const list = useList<Row>(
    "/vendors",
    { ...(msp ? { global: 1 } : scope.clientId ? { client_id: scope.clientId } : { client_only: 1 }), archived: archived ? "1" : undefined },
    { sort: "name" },
  );
  const actions = useArchiveActions("/vendors", "vendor");
  useNewParam(() => canWrite && setEditing(null));

  // The MSP's own vendors are changed only under Administration.
  const mayEdit = (v: Row) => msp ? !v.client_id : !!v.client_id;
  const refresh = () => invalidate("list", "record", "lookup");

  const columns: Column<Row>[] = [
    {
      key: "name", header: "Vendor", sort: true, className: "w-full max-w-0 min-w-[220px] max-sm:min-w-0",
      cell: (v) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5"><span className="truncate font-medium text-ink-900">{v.name}</span>{!msp && !v.client_id && <SharedBadge />}</div>
          {v.description && <div className="truncate text-[12px] text-ink-500">{v.description}</div>}
        </div>
      ),
    },
    ...(scope.clientId || msp ? [] : [{
      key: "client_name", header: "Client", className: `whitespace-nowrap ${phoneHidden}`,
      cell: (v: Row) => (v.client_id ? <Link to={`/c/${v.client_id}`} className="text-ink-700 hover:text-brand-700 hover:underline">{v.client_name}</Link> : <span className="text-ink-400">All clients</span>),
    } satisfies Column<Row>]),
    {
      key: "contact_name", header: "Contact", sort: true, className: phoneHidden,
      cell: (v) => (v.contact_name || v.phone ? (
        <div className="whitespace-nowrap">
          {v.contact_name && <div className="text-ink-800">{v.contact_name}</div>}
          {v.phone && <div className={v.contact_name ? "text-[12px] text-ink-500" : "text-ink-800"}>{v.phone}</div>}
        </div>
      ) : dash),
    },
    { key: "email", header: "Email", className: scope.clientId ? hideBelowXl : hideBelow1400, cell: (v) => (v.email ? <a href={`mailto:${v.email}`} className="text-ink-700 hover:text-brand-700 hover:underline">{v.email}</a> : dash) },
    { key: "website", header: "Website", className: hideBelow1400, cell: (v) => <ExternalUrl url={v.website} className="max-w-44" /> },
    { key: "account_number", header: "Account", sort: true, className: phoneHidden, cell: (v) => (v.account_number ? <span className="font-mono text-[12.5px] whitespace-nowrap">{v.account_number}</span> : dash) },
    {
      key: "actions", header: "", className: "w-10 text-right",
      cell: (v) => canWrite && mayEdit(v) && <RowMenu label={v.name} items={actions.menu(v, () => setEditing(v))} />,
    },
  ];

  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>{msp ? (single ? "New supplier" : "New vendor") : single ? "New vendor" : "New customer vendor"}</Button>;

  return (
    <>
      <PageHeader
        icon={Truck}
        title={msp ? (single ? "Suppliers" : "Vendors") : single ? "Vendors" : "Customer vendors"}
        subtitle={msp
          ? <span className="inline-flex items-center gap-1">{plural(list.total, single ? "supplier" : "vendor")}<HelpTip>{single
            ? "Suppliers your company buys from: distributors, registrars, publishers. Domains, licenses, and credentials can link to them."
            : "Your company's own suppliers: distributors, registrars, publishers. Every client's domains, licenses, and credentials can link to them; a client's own suppliers are under Customer vendors."}</HelpTip></span>
          : single ? <span>{plural(list.total, "vendor")}</span>
          : <><ScopeNote /><span className="inline-flex items-center gap-1">{plural(list.total, "vendor")}<HelpTip>A client's own suppliers: ISP, software publishers, hardware support. Your company's vendors are under Administration › Vendors and show here with a badge.</HelpTip></span></>}
        actions={newButton}
      />
      <DataTable
        columns={columns}
        list={list}
        onRowClick={(v) => setOpenId(v.id)}
        searchPlaceholder="Search vendors…"
        toolbar={<ArchivedToggle value={archived} onChange={setArchived} />}
        empty={
          <EmptyState icon={Truck} title={list.q ? "No vendors match" : archived ? "No archived vendors" : "No vendors yet"} action={!list.q && !archived ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : archived ? undefined : msp
              ? "Add the vendors you buy from and the registrars and publishers you use for every client."
              : single ? "Your ISP, software publishers, and hardware support. Suppliers you buy from are under Administration › Suppliers."
              : "Customer vendors are a client's own suppliers: ISP, software publishers, hardware support. Your own vendors are under Administration › Vendors."}
          </EmptyState>
        }
      />
      <VendorDrawer id={openId} onClose={() => setOpenId(null)} onEdit={(v) => setEditing(v)} mayEdit={mayEdit} />
      <RecordForm
        open={editing !== undefined}
        onClose={() => setEditing(undefined)}
        noun="vendor"
        path="/vendors"
        fields={!editing && !msp && !scope.clientId ? [customerClientField, ...vendorFields] : vendorFields}
        record={editing}
        defaults={msp ? { client_id: null } : scope.clientId ? { client_id: scope.clientId } : undefined}
        size="lg"
        onSaved={refresh}
      />
    </>
  );
}
