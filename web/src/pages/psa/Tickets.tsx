// Ticket boards: saved views as tabs, filters, bulk actions.
import { useQuery } from "@tanstack/react-query";
import { CircleDot, Flag, MessageSquare, Monitor, Plus, Settings, Ticket as TicketIcon, UserRound } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { priorityTone, StatusBadge, ticketStatusTone } from "@/components/bits";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, EmptyState, Menu, PageHeader, Select, Tabs, useFeedback, type MenuItem } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage, type Query } from "@/lib/api";
import { fmtDate, fmtDateTime, fmtMinutes, plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useIsAdmin, useMode, useScope } from "@/lib/scope";
import { dash, hideBelow1400, hideBelowXl, ShortAgo, phoneHidden } from "./common";
import { NewTicketDialog, type NewTicketPrefill } from "./NewTicket";
import { useTechnicians } from "./pickers";
import { isOverdue, PRIORITIES, priorityLabel, statusLabel, type Ticket, type TicketSummary } from "./ticket/types";
import { SlaBadge } from "./ticket/sla";

type View = { id: string; label: string; query: Query; count: (s: TicketSummary) => number; fixedAssignee?: boolean; empty: string };

const VIEWS: View[] = [
  { id: "mine", label: "My open", query: { open: 1, assigned_to: "me" }, count: (s) => s.mine_open, fixedAssignee: true, empty: "No open tickets are assigned to you." },
  { id: "unassigned", label: "Unassigned", query: { open: 1, assigned_to: "none" }, count: (s) => s.unassigned_open, fixedAssignee: true, empty: "Every open ticket has an assignee." },
  { id: "open", label: "All open", query: { open: 1 }, count: (s) => s.open, empty: "No open tickets." },
  { id: "new", label: "New", query: { status: "new" }, count: (s) => s.by_status.new ?? 0, empty: "No new tickets." },
  { id: "on_hold", label: "On hold", query: { status: "on_hold" }, count: (s) => s.by_status.on_hold, empty: "No tickets are on hold." },
  { id: "overdue", label: "Overdue", query: { overdue: 1 }, count: (s) => s.overdue, empty: "No open ticket is past its due date." },
  { id: "sla", label: "SLA missed", query: { open: 1, sla: "breached" }, count: (s) => s.sla_breached ?? 0, empty: "No open ticket has missed an SLA target." },
  { id: "resolved", label: "Resolved", query: { status: "resolved" }, count: (s) => s.by_status.resolved, empty: "No resolved tickets are waiting to be closed." },
  { id: "all", label: "All", query: {}, count: (s) => Object.values(s.by_status).reduce((a, b) => a + b, 0), empty: "No tickets yet." },
];

export default function Tickets() {
  const scope = useScope();
  const canWrite = useCanEdit("tickets.edit");
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const technicians = useTechnicians();
  const [params, setParams] = useSearchParams();
  const isAdmin = useIsAdmin();
  const navigate = useNavigate();
  const { single } = useMode(); // nothing is billed in single company mode

  const view = VIEWS.find((v) => v.id === params.get("view")) ?? VIEWS[2]!;
  const [priority, setPriority] = useState("");
  const [assignee, setAssignee] = useState("");
  const [selected, setSelected] = useState<Set<string | number>>(new Set());
  const [creating, setCreating] = useState<NewTicketPrefill | null>(null);

  const query: Query = { ...scope.query, ...view.query, priority: priority || undefined };
  if (!view.fixedAssignee && assignee) query.assigned_to = assignee;
  const list = useList<Ticket>("/tickets", query, { sort: "-updated_at", refetchInterval: 30_000 });
  const summary = useQuery({
    queryKey: ["tickets-summary", scope.clientId ?? 0],
    queryFn: () => api.get<TicketSummary>("/tickets/summary", scope.query),
    refetchInterval: 30_000,
  });

  // ?new=1 (top bar), ?device_id= (from a device), ?contact_id= (from a contact) open the dialog.
  useEffect(() => {
    const deviceId = Number(params.get("device_id")) || undefined;
    const contactId = Number(params.get("contact_id")) || undefined;
    const projectId = Number(params.get("project_id")) || undefined;
    if (!params.get("new") && !deviceId && !contactId) return;
    if (canWrite) setCreating({ device_id: deviceId, contact_id: contactId, project_id: projectId });
    const next = new URLSearchParams(params);
    for (const k of ["new", "device_id", "contact_id", "project_id"]) next.delete(k);
    setParams(next, { replace: true });
  }, [params]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => setSelected(new Set()), [view.id, scope.clientId, priority, assignee]);

  const setView = (id: string) => {
    const next = new URLSearchParams(params);
    if (id === "open") next.delete("view");
    else next.set("view", id);
    setParams(next, { replace: true });
  };

  const bulk = async (body: Record<string, unknown>, what: string) => {
    const ids = [...selected];
    const results = await Promise.allSettled(ids.map((id) => api.patch(`/tickets/${id}`, body)));
    const failed = results.filter((r): r is PromiseRejectedResult => r.status === "rejected");
    if (failed.length) toast(`${what}: ${ids.length - failed.length} updated, ${failed.length} failed (${errorMessage(failed[0]!.reason)})`, "error");
    else toast(`${what} on ${plural(ids.length, "ticket")}`);
    setSelected(new Set());
    invalidate("list", "tickets-summary", "nav-counts", "ticket");
  };
  const bulkClose = async () => {
    if (!(await confirm({ title: `Close ${plural(selected.size, "ticket")}?`, message: "Closed tickets are read-only. Only an administrator can reopen them.", confirmLabel: "Close tickets", danger: true }))) return;
    await bulk({ status: "closed" }, "Status set to Closed");
  };

  const assignItems: MenuItem[] = [
    { label: "Unassigned", onSelect: () => void bulk({ assigned_to: null }, "Assignee cleared") },
    "separator",
    ...technicians.map((u): MenuItem => ({ label: u.name, onSelect: () => void bulk({ assigned_to: u.id }, `Assigned to ${u.name}`) })),
  ];
  const statusItems: MenuItem[] = [
    ...(["open", "on_hold", "resolved"] as const).map((s): MenuItem => ({ label: statusLabel[s], onSelect: () => void bulk({ status: s }, `Status set to ${statusLabel[s]}`) })),
    "separator",
    { label: "Closed", danger: true, onSelect: () => void bulkClose() },
  ];
  const priorityItems: MenuItem[] = PRIORITIES.map((p) => ({ label: priorityLabel[p], onSelect: () => void bulk({ priority: p }, `Priority set to ${priorityLabel[p]}`) }));

  const columns: Column<Ticket>[] = [
    {
      key: "number", header: "Number", sort: true, className: `w-16 ${phoneHidden}`,
      cell: (t) => <Link to={scope.to(`/tickets/${t.id}`)} className="font-medium text-ink-600 tabular-nums hover:text-brand-700">#{t.number}</Link>,
    },
    {
      key: "subject", header: "Subject", sort: true, className: "w-full max-w-0 min-w-[150px] max-sm:min-w-0",
      cell: (t) => {
        const who = t.contact_name ?? t.requester_name ?? t.requester_email;
        const sub = [who, scope.clientId ? null : t.client_name, t.category].filter(Boolean).join(" · ");
        return (
          <div className="min-w-0">
            <div className="flex items-center gap-2 max-sm:flex-wrap max-sm:gap-1">
              <Link to={scope.to(`/tickets/${t.id}`)} className="truncate font-medium text-ink-900 hover:text-brand-700 max-sm:line-clamp-2 max-sm:whitespace-normal">{t.subject}</Link>
              {isOverdue(t) && <Badge tone="red">Overdue</Badge>}
            </div>
            {sub && <div className="truncate text-[12px] text-ink-500">{sub}</div>}
          </div>
        );
      },
    },
    { key: "status", header: "Status", sort: true, cell: (t) => <StatusBadge value={t.status} tones={ticketStatusTone} /> },
    { key: "priority", header: "Priority", sort: true, cell: (t) => <StatusBadge value={t.priority} tones={priorityTone} dot={false} /> },
    {
      key: "resolve_due_at", header: "SLA", sort: true,
      help: "Time left to the next target of the ticket's SLA policy: first response, then resolution. Missed means a target passed; Paused means the ticket is on hold.",
      className: hideBelowXl /* below xl, Overdue shows by the subject and Due under Last update */, cell: (t) => <SlaBadge ticket={t} />,
    },
    {
      key: "assigned_name", header: "Assignee", sort: true, className: phoneHidden,
      cell: (t) => (t.assigned_name ? <span className="whitespace-nowrap text-ink-800">{t.assigned_name}</span> : <span className="text-ink-400">Unassigned</span>),
    },
    {
      key: "device_name", header: "Device", className: hideBelowXl,
      cell: (t) => (t.device_id && t.device_name ? (
        <Link to={scope.forClient(t.client_id, `/devices/${t.device_id}`)} className="inline-flex items-center gap-1 whitespace-nowrap text-ink-700 hover:text-brand-700">
          <Monitor className="size-3.5 text-ink-400" />{t.device_name}
        </Link>
      ) : dash),
    },
    {
      key: "reply_count", header: "Replies", className: `text-right ${hideBelow1400}`,
      cell: (t) => (t.reply_count ? <span className="inline-flex items-center gap-1 text-ink-600 tabular-nums"><MessageSquare className="size-3.5 text-ink-400" />{t.reply_count}</span> : dash),
    },
    { key: "minutes_total", header: "Time", className: `text-right ${hideBelow1400}`, cell: (t) => (t.minutes_total ? <span className="whitespace-nowrap tabular-nums">{fmtMinutes(t.minutes_total)}</span> : dash) },
    {
      key: "updated_at", header: "Last update", sort: true, className: phoneHidden,
      cell: (t) => (
        <div className="text-[12.5px] whitespace-nowrap">
          <ShortAgo ts={t.updated_at} className="text-ink-700" />
          {t.due_at && t.status !== "resolved" && t.status !== "closed" && (
            <div className={isOverdue(t) ? "font-medium text-red-600" : "text-ink-400"} title={`Due ${fmtDateTime(t.due_at)}`}>Due {fmtDate(t.due_at)}</div>
          )}
        </div>
      ),
    },
  ];
  const s = summary.data;
  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setCreating({})}>New ticket</Button>;
  // Where the ticket options live (Administration), for administrators.
  const settingsItems: MenuItem[] = [
    { label: "Categories and auto-close", onSelect: () => navigate("/admin/settings?tab=tickets") },
    { label: "SLA policies and business hours", onSelect: () => navigate("/admin/sla") },
    { label: "Ticket email", onSelect: () => navigate("/admin/ticket-email") },
    { label: single ? "Work types" : "Work types and rates", onSelect: () => navigate("/admin/work-types") },
    { label: "Canned replies", onSelect: () => navigate("/admin/canned-replies") },
    { label: "Ticket and contact fields", onSelect: () => navigate("/custom-fields?entity=ticket") },
  ];

  return (
    <>
      <PageHeader
        icon={TicketIcon}
        title="Tickets"
        subtitle={
          <>
            <ScopeNote />
            {s && <span>{plural(s.open, "open ticket")}</span>}
            {s && s.overdue > 0 && <button type="button" onClick={() => setView("overdue")}><Badge tone="red">{s.overdue} overdue</Badge></button>}
          </>
        }
        actions={
          <>
            {isAdmin && <Menu trigger={<Button icon={Settings} aria-label="Ticket settings" />} items={settingsItems} />}
            {newButton}
          </>
        }
      />
      {/* The shared tab list scrolls sideways; hiding its vertical overflow stops a stray scrollbar from showing. */}
      <div className="[&_[role=tablist]]:overflow-y-hidden">
        <Tabs value={view.id} onChange={setView} tabs={VIEWS.map((v) => ({ id: v.id, label: v.label, count: s ? v.count(s) : null }))} />
      </div>
      <DataTable
        columns={columns}
        list={list}
        rowHref={(t) => scope.to(`/tickets/${t.id}`)}
        searchPlaceholder="Search tickets…"
        selected={canWrite ? selected : undefined}
        onSelect={canWrite ? setSelected : undefined}
        toolbar={
          <>
            <Select className="w-40" value={priority} onChange={(e) => setPriority(e.target.value)} aria-label="Priority filter">
              <option value="">Any priority</option>
              {PRIORITIES.map((p) => <option key={p} value={p}>{priorityLabel[p]}</option>)}
            </Select>
            {!view.fixedAssignee && (
              <Select className="w-44" value={assignee} onChange={(e) => setAssignee(e.target.value)} aria-label="Assignee filter">
                <option value="">Any assignee</option>
                <option value="me">Assigned to me</option>
                <option value="none">Unassigned</option>
                {technicians.map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}
              </Select>
            )}
          </>
        }
        bulk={
          <>
            <Menu align="start" trigger={<Button size="sm" icon={UserRound}>Assign</Button>} items={assignItems} />
            <Menu align="start" trigger={<Button size="sm" icon={CircleDot}>Set status</Button>} items={statusItems} />
            <Menu align="start" trigger={<Button size="sm" icon={Flag}>Set priority</Button>} items={priorityItems} />
          </>
        }
        empty={
          <EmptyState icon={TicketIcon} title={list.q || priority || assignee ? "No tickets match" : view.empty} action={!list.q && view.id === "all" ? newButton || undefined : undefined}>
            {list.q || priority || assignee ? "Try a different search or clear the filters." : view.id === "all" ? "Tickets track requests, incidents, and the time spent on them." : undefined}
          </EmptyState>
        }
      />
      <NewTicketDialog open={!!creating} onClose={() => setCreating(null)} prefill={creating ?? undefined} />
    </>
  );
}
