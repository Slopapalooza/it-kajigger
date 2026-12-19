import { useQuery } from "@tanstack/react-query";
import { Archive, Building2, MoreHorizontal, Pencil, Plus, RotateCcw } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { HealthBar } from "@/components/bits";
import { RecordForm, type FieldDef } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Checkbox, EmptyState, Menu, PageHeader, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { initials } from "@/lib/format";
import { useCanEdit, useInvalidate, type Client } from "@/lib/scope";
import { useNbConfig } from "@/pages/netbox/registry";

export const clientFields: FieldDef[] = [
  { name: "name", label: "Name", required: true, wide: true },
  { name: "abbreviation", label: "Abbreviation", placeholder: "BLUE", help: "A short code for the client, used as a prefix for device names." },
  { name: "type", label: "Industry / type", placeholder: "Logistics" },
  { name: "phone", label: "Phone", type: "tel" },
  { name: "email", label: "Email", type: "email" },
  { name: "website", label: "Website", wide: true, placeholder: "example.com" },
  { name: "tags", label: "Tags", type: "tags" },
  { name: "address", label: "Street address", wide: true, section: "Address" },
  { name: "city", label: "City" },
  { name: "state", label: "State / province" },
  { name: "postal_code", label: "Postal code" },
  { name: "country", label: "Country" },
  { name: "sla_policy_id", label: "SLA policy", type: "lookup", lookup: { path: "/sla/policies" }, placeholder: "Default policy", help: "The default is set under Administration › SLAs.", section: "Service and billing" },
  { name: "device_approval", label: "New devices", type: "select", required: true, options: [{ value: "automatic", label: "Approve automatically" }, { value: "manual", label: "Require manual approval" }],
    help: "Manual approval keeps a newly enrolled agent dormant until a technician approves it." },
  { name: "hourly_rate", label: "Hourly rate", type: "number", placeholder: "Default rate",
    help: "Leave blank to use the default rate under Administration › Receivables settings. A work type with its own rate overrides it." },
  { name: "tax_id", label: "Tax ID", placeholder: "EIN, VAT, or ABN", help: "Helps match the client to its customer in the accounting system." },
  { name: "notes", label: "Notes", type: "textarea" },
];

export default function Clients() {
  const [params, setParams] = useSearchParams();
  const [archived, setArchived] = useState(false);
  const list = useList<Client>("/clients/", { archived: archived ? "1" : undefined }, { sort: "name" });
  const [editing, setEditing] = useState<Client | null | undefined>(undefined); // undefined = closed, null = new
  // What "New devices" starts at for a new client: the client_defaults setting (manual unless it says automatic).
  const defaults = useQuery({
    queryKey: ["settings", "client_defaults"],
    queryFn: () => api.get<{ device_approval?: string }>("/settings/client_defaults"),
    staleTime: 60_000,
  });
  const newClientApproval = defaults.data?.device_approval === "automatic" ? "automatic" : "manual";
  const canWrite = useCanEdit("clients.edit");
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  // The NetBox column only once a NetBox server is set up (otherwise every row says "Not linked").
  const netbox = useNbConfig().data?.configured ?? false;

  useEffect(() => {
    if (params.get("new")) {
      setEditing(null);
      setParams({}, { replace: true });
    }
  }, [params]); // eslint-disable-line react-hooks/exhaustive-deps

  const refresh = () => invalidate("list", "client", "dashboard", "nav-counts");
  const archive = async (c: Client) => {
    if (!(await confirm({ title: `Archive ${c.name}?`, message: "The client and its records are hidden but not deleted. You can restore it later.", confirmLabel: "Archive", danger: true }))) return;
    try {
      await api.del(`/clients/${c.id}`);
      toast("Client archived");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const restore = async (c: Client) => {
    try {
      await api.post(`/clients/${c.id}/restore`);
      toast("Client restored");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const columns: Column<Client>[] = [
    {
      key: "name", header: "Client", sort: true,
      cell: (c) => (
        <div className="flex items-center gap-3">
          <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-ink-100 text-[11px] font-semibold text-ink-600">{c.abbreviation ? c.abbreviation.slice(0, 4).toUpperCase() : initials(c.name)}</span>
          <div className="min-w-0">
            <Link to={`/c/${c.id}`} className="font-medium text-ink-900 hover:text-brand-700">{c.name}</Link>
            <div className="flex items-center gap-1.5 text-[12px] text-ink-500">
              {c.type && <span>{c.type}</span>}
              {c.tags.slice(0, 3).map((t) => <Badge key={t}>{t}</Badge>)}
            </div>
          </div>
        </div>
      ),
    },
    {
      // Phones keep the name, alerts, and tickets in view; the device bar needs more room than they have.
      key: "devices", header: "Devices", className: "max-md:hidden",
      cell: (c) => (
        <div className="w-32">
          <div className="mb-1 text-[13px] tabular-nums">{c.devices_online}<span className="text-ink-400"> / {c.device_count} online</span></div>
          <HealthBar healthy={c.devices_online} unknown={c.device_count - c.devices_online} />
        </div>
      ),
    },
    { key: "open_alerts", header: "Alerts", cell: (c) => (c.open_alerts ? <Badge tone="red">{c.open_alerts}</Badge> : <span className="text-ink-300">0</span>) },
    { key: "open_tickets", header: "Open tickets", cell: (c) => (c.open_tickets ? <Link to={`/c/${c.id}/tickets`}><Badge tone="blue">{c.open_tickets}</Badge></Link> : <span className="text-ink-300">0</span>) },
    { key: "contact_count", header: "Contacts", className: "hidden xl:table-cell", cell: (c) => <span className={c.contact_count ? "tabular-nums" : "text-ink-300 tabular-nums"}>{c.contact_count}</span> },
    ...(!netbox ? [] : [{
      // Both from 1280px: with the sidebar open, 1024px leaves too little room for them.
      key: "netbox", header: "NetBox tenant", className: "hidden xl:table-cell",
      cell: (c) => (c.netbox_tenant_id ? <Badge tone="blue" dot>{c.netbox_tenant_name ?? c.netbox_tenant_slug}</Badge> : <span className="text-[12.5px] text-ink-400">Not linked</span>),
    } satisfies Column<Client>]),
    {
      key: "actions", header: "", className: "w-10 text-right",
      cell: (c) => canWrite && (
        <Menu
          trigger={<Button variant="ghost" size="sm" icon={MoreHorizontal} aria-label={`Actions for ${c.name}`} />}
          items={c.archived_at
            ? [{ label: "Restore", icon: RotateCcw, onSelect: () => void restore(c) }]
            : [{ label: "Edit", icon: Pencil, onSelect: () => setEditing(c) }, "separator", { label: "Archive", icon: Archive, danger: true, onSelect: () => void archive(c) }]}
        />
      ),
    },
  ];

  return (
    <>
      <PageHeader
        icon={Building2}
        title="Clients"
        subtitle={<span>{list.total} {archived ? "archived" : "active"}</span>}
        actions={canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New client</Button>}
      />
      <DataTable
        columns={columns}
        list={list}
        rowHref={(c) => `/c/${c.id}`}
        searchPlaceholder="Search clients…"
        toolbar={<Checkbox checked={archived} onChange={setArchived} label="Show archived" />}
        empty={<EmptyState icon={Building2} title={list.q ? "No clients match" : archived ? "No archived clients" : "No clients yet"}
          action={canWrite && !list.q && !archived ? <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New client</Button> : undefined} />}
      />
      <RecordForm
        open={editing !== undefined}
        onClose={() => setEditing(undefined)}
        noun="client"
        path="/clients"
        fields={clientFields}
        record={editing}
        defaults={{ device_approval: newClientApproval, tags: [] }}
        size="lg"
        onSaved={refresh}
      />
    </>
  );
}
