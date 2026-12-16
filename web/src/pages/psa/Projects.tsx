// Projects: work made of tickets, with a manager, a due date, and a budget.
import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, FolderKanban, Pencil, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { priorityTone, StatusBadge, ticketStatusTone } from "@/components/bits";
import { RecordForm, type FieldDef } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Card, EmptyState, ErrorNote, Loading, Meter, PageHeader, Select, useFeedback, type Tone } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtMinutes } from "@/lib/format";
import { ScopeNote } from "@/layout/AppShell";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { fmtMoney } from "@/pages/billing/money";
import { clientColumn, dash, fmtDay, hideBelowXl, phoneHidden } from "./common";

type Project = {
  id: number; client_id: number; client_name: string; name: string; description: string; status: string; manager_id: number | null; manager_name: string | null;
  starts_on: string | null; due_on: string | null; budget_hours: number | null; budget_amount: number | null; tickets: number; tickets_done: number; minutes: number;
  quote_id: number | null; quote_number: string | null; overdue: boolean; completed_at: string | null;
};
type ProjectDetail = Project & { ticket_list: { id: number; number: number; subject: string; status: string; priority: string; assigned_name: string | null; minutes_total: number; due_at: string | null }[] };

const statusTone: Record<string, Tone> = { planned: "gray", active: "blue", on_hold: "yellow", completed: "green", canceled: "gray" };
const statusLabel: Record<string, string> = { planned: "Planned", active: "Active", on_hold: "On hold", completed: "Completed", canceled: "Canceled" };

const fields = (clientId?: number): FieldDef[] => [
  ...(clientId ? [] : [{ name: "client_id", label: "Client", type: "lookup", required: true, lookup: { path: "/clients", query: { sort: "name" } } } as FieldDef]),
  { name: "name", label: "Name", required: true, wide: true },
  { name: "status", label: "Status", type: "select", options: Object.entries(statusLabel).map(([value, label]) => ({ value, label })) },
  { name: "manager_id", label: "Manager", type: "lookup", lookup: { path: "/users" } },
  { name: "starts_on", label: "Starts", type: "date" },
  { name: "due_on", label: "Due", type: "date" },
  { name: "budget_hours", label: "Budget (hours)", type: "number" },
  { name: "budget_amount", label: "Budget (amount)", type: "number" },
  { name: "description", label: "Description", type: "textarea", wide: true, rows: 4 },
];

function Progress({ p }: { p: Project }) {
  const pct = p.tickets ? Math.round((p.tickets_done / p.tickets) * 100) : 0;
  return (
    <div className="min-w-32">
      <Meter value={pct} tone={pct === 100 ? "green" : "blue"} />
      <span className="text-[12px] text-ink-500">{p.tickets_done} of {p.tickets} tickets done</span>
    </div>
  );
}

function HoursUsed({ p }: { p: Project }) {
  const hours = p.minutes / 60;
  const over = p.budget_hours != null && hours > Number(p.budget_hours);
  return <span className={over ? "font-medium text-red-700" : "text-ink-700"}>{fmtMinutes(p.minutes)}{p.budget_hours != null ? ` of ${Number(p.budget_hours)} h` : ""}</span>;
}

export function ProjectsPage() {
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const canEdit = useCanEdit("tickets.edit");
  const [status, setStatus] = useState("open");
  const [creating, setCreating] = useState(false);
  const list = useList<Project>("/projects", { ...scope.query, status });
  const newButton = canEdit && <Button variant="primary" icon={Plus} onClick={() => setCreating(true)}>New project</Button>;
  const columns: Column<Project>[] = [
    {
      key: "name", header: "Project", sort: true, className: "w-full max-w-0 min-w-[200px] max-sm:min-w-0",
      cell: (p) => (
        <div className="min-w-0">
          <div className="truncate font-medium text-ink-900">{p.name}</div>
          {/* On phones the status rides along under the name. */}
          <div className="truncate text-[12px] text-ink-500 sm:hidden">{statusLabel[p.status]}{!scope.clientId ? ` · ${p.client_name}` : ""}</div>
        </div>
      ),
    },
    ...clientColumn<Project>(scope).map((c) => ({ ...c, sort: "client" })),
    { key: "status", header: "Status", sort: true, className: phoneHidden, cell: (p) => <Badge tone={statusTone[p.status] ?? "gray"}>{statusLabel[p.status]}</Badge> },
    { key: "progress", header: "Progress", cell: (p) => <Progress p={p} /> },
    { key: "minutes", header: "Time", className: hideBelowXl, cell: (p) => <span className="whitespace-nowrap"><HoursUsed p={p} /></span> },
    { key: "due_on", header: "Due", sort: true, className: phoneHidden, cell: (p) => <span className={p.overdue ? "font-medium whitespace-nowrap text-red-700" : "whitespace-nowrap text-ink-700"}>{p.due_on ? fmtDay(p.due_on) : "—"}</span> },
    { key: "manager_name", header: "Manager", className: hideBelowXl, cell: (p) => (p.manager_name ? <span className="whitespace-nowrap text-ink-700">{p.manager_name}</span> : dash) },
  ];
  return (
    <>
      <PageHeader icon={FolderKanban} title="Projects" subtitle={<ScopeNote />} actions={newButton} />
      <DataTable
        columns={columns}
        list={list}
        rowHref={(p) => scope.forClient(p.client_id, `/projects/${p.id}`)}
        searchPlaceholder="Search projects…"
        toolbar={
          <Select value={status} onChange={(e) => setStatus(e.target.value)} className="w-44" aria-label="Status">
            <option value="open">Open projects</option><option value="">All projects</option>
            {Object.entries(statusLabel).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </Select>
        }
        empty={
          <EmptyState icon={FolderKanban} title={list.q ? "No projects match" : status === "open" ? "No open projects" : "No projects"}
            action={!list.q && (status === "open" || status === "") ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : status === "open" || status === "" ? "A project groups the tickets of a larger job and tracks them against a due date and a budget." : undefined}
          </EmptyState>
        }
      />
      <RecordForm open={creating} onClose={() => setCreating(false)} noun="project" fields={fields(scope.clientId)} path="/projects" record={null}
        defaults={{ status: "planned", ...(scope.clientId ? { client_id: scope.clientId } : {}) }}
        onSaved={(row: any) => { invalidate("list"); if (row?.id) navigate(scope.forClient(row.client_id, `/projects/${row.id}`)); }} />
    </>
  );
}

export function ProjectPage() {
  const { id } = useParams();
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const canEdit = useCanEdit("tickets.edit");
  const { data: p, error, isLoading, refetch } = useQuery({ queryKey: ["project", id], queryFn: () => api.get<ProjectDetail>(`/projects/${id}`) });
  const [editing, setEditing] = useState(false);
  if (error) return <ErrorNote error={error} />;
  if (isLoading || !p) return <Loading />;
  const remove = async () => {
    if (!(await confirm({ title: `Delete ${p.name}?`, message: "Its tickets stay; they are no longer part of a project.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await api.del(`/projects/${p.id}`);
      invalidate("list");
      navigate(scope.to("/projects"));
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <>
      <Link to={scope.to("/projects")} className="mb-3 inline-flex items-center gap-1 text-[13px] font-medium text-ink-500 hover:text-ink-800"><ArrowLeft className="size-3.5" />Projects</Link>
      <PageHeader icon={FolderKanban} title={<span className="flex flex-wrap items-center gap-x-2">{p.name}<Badge tone={statusTone[p.status] ?? "gray"}>{statusLabel[p.status]}</Badge></span>}
        subtitle={<Link to={`/c/${p.client_id}`} className="hover:text-brand-700">{p.client_name}</Link>}
        actions={canEdit && <>
          <Link to={scope.forClient(p.client_id, `/tickets?new=1&project_id=${p.id}`)}><Button variant="primary" icon={Plus}>Add ticket</Button></Link>
          <Button icon={Pencil} onClick={() => setEditing(true)}>Edit</Button>
          <Button variant="ghost" icon={Trash2} aria-label="Delete project" onClick={() => void remove()} />
        </>} />
      <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1fr)_300px]">
        <Card title={`Tickets (${p.ticket_list.length})`} pad={false}>
          {p.ticket_list.length === 0 ? <p className="py-8 text-center text-[13px] text-ink-500">No tickets yet. Add the project's tasks as tickets.</p> : (
            <table className="w-full text-left text-[13.5px]">
              <tbody>
                {p.ticket_list.map((t) => (
                  <tr key={t.id} className="border-b border-ink-100 last:border-0">
                    <td className="w-16 px-4 py-2.5 align-top"><Link to={scope.forClient(p.client_id, `/tickets/${t.id}`)} className="font-medium text-ink-600 tabular-nums hover:text-brand-700">#{t.number}</Link></td>
                    <td className="px-3 py-2.5 align-top"><Link to={scope.forClient(p.client_id, `/tickets/${t.id}`)} className="text-ink-900 hover:text-brand-700">{t.subject}</Link></td>
                    <td className="px-3 py-2.5 align-top"><StatusBadge value={t.status} tones={ticketStatusTone} /></td>
                    <td className="px-3 py-2.5 align-top max-sm:hidden"><StatusBadge value={t.priority} tones={priorityTone} dot={false} /></td>
                    <td className="px-3 py-2.5 align-top whitespace-nowrap text-ink-600 max-md:hidden">{t.assigned_name ?? "Unassigned"}</td>
                    <td className="px-4 py-2.5 align-top text-right whitespace-nowrap tabular-nums max-sm:hidden">{t.minutes_total ? fmtMinutes(t.minutes_total) : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <div className="space-y-4">
          <Card title="Progress"><Progress p={p} /></Card>
          <Card title="Budget">
            <div className="space-y-1.5 text-[13px]">
              <div className="flex justify-between"><span className="text-ink-600">Time</span><HoursUsed p={p} /></div>
              {p.budget_amount != null && <div className="flex justify-between"><span className="text-ink-600">Amount</span><span>{fmtMoney(p.budget_amount)}</span></div>}
              {p.quote_id && <div className="flex justify-between"><span className="text-ink-600">From quote</span><Link to={scope.forClient(p.client_id, `/quotes/${p.quote_id}`)} className="font-medium text-brand-700 hover:underline">{p.quote_number}</Link></div>}
            </div>
          </Card>
          <Card title="Details">
            <div className="space-y-1.5 text-[13px]">
              <div className="flex justify-between"><span className="text-ink-600">Manager</span><span>{p.manager_name ?? "—"}</span></div>
              <div className="flex justify-between"><span className="text-ink-600">Starts</span><span>{p.starts_on ? fmtDay(p.starts_on) : "—"}</span></div>
              <div className="flex justify-between"><span className="text-ink-600">Due</span><span className={p.overdue ? "font-medium text-red-700" : ""}>{p.due_on ? fmtDay(p.due_on) : "—"}</span></div>
            </div>
            {p.description && <p className="mt-3 border-t border-ink-100 pt-3 text-[13px] whitespace-pre-line text-ink-700">{p.description}</p>}
          </Card>
        </div>
      </div>
      <RecordForm open={editing} onClose={() => setEditing(false)} noun="project" fields={fields(p.client_id)} path="/projects" record={p as any} onSaved={() => { void refetch(); invalidate("list"); }} />
    </>
  );
}
