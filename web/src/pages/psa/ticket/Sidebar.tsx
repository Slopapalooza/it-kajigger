// Ticket sidebar: status, priority and assignee, client and contact, device, details, time, watchers, attachments.
import { Building2, Clock, Mail, Monitor, Phone, Play, Plus, UserRound, X } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { priorityTone, StatusBadge, ticketStatusTone } from "@/components/bits";
import { CustomFieldsCard } from "@/components/CustomFieldsCard";
import { Badge, Button, Card, Checkbox, DL, ErrorNote, Field, HelpTip, Input, Select, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtDateTime, fmtMinutes, titleCase } from "@/lib/format";
import { UnbilledTime } from "@/pages/billing/TicketBilling";
import { useCan, useIsAdmin, useMode, useScope, useUser } from "@/lib/scope";
import { Ago, fromLocalInput, toLocalInput, useRecord, type Row } from "../common";
import { ContactSelect, DeviceSelect, UserSelect } from "../pickers";
import { AttachmentList } from "./Attachments";
import { EditLink } from "./EditLink";
import type { TicketCtx } from "./Thread";
import { CategoryInput } from "./categories";
import { isOverdue, PRIORITIES, priorityLabel, statusLabel, type FileRecord, type TicketDetail } from "./types";
import { ProjectCard, SlaCard } from "./sla";
import { LogTimeDialog, TicketTimeList, useStartTimer, useTimer } from "../time";


export const STATUS_HELP = "On hold pauses the SLA resolution clock when the policy allows it. Resolved tickets close by themselves after the auto-close time; a closed ticket is read-only.";
export const DUE_HELP = "Your own deadline for this ticket, separate from the SLA targets. Once it passes, the ticket shows as overdue.";
export const CATEGORY_HELP = "Suggestions come from the category list under Administration › Settings › Tickets. Any other category can be typed.";
export const BILLABLE_HELP = "Time on a ticket that is not billable never reaches an invoice, whatever each time entry says.";

function HelpLabel({ help, children }: { help: string; children: ReactNode }) {
  return <span className="inline-flex items-center gap-1">{children}<HelpTip>{help}</HelpTip></span>;
}

function Stamp({ ts }: { ts: string | null }) {
  return ts ? <span title={fmtDateTime(ts)}>{fmtDateTime(ts)}</span> : null;
}

/** Status, priority, and assignee: the fields changed most often, in one card. */
function StatusCard({ ctx }: { ctx: TicketCtx }) {
  const { ticket, canEdit } = ctx;
  const user = useUser();
  if (!canEdit) {
    return (
      <Card title="Status">
        <div className="[&_dt]:w-24">
          <DL items={[
            ["Status", <StatusBadge value={ticket.status} tones={ticketStatusTone} />],
            ["Priority", <StatusBadge value={ticket.priority} tones={priorityTone} dot={false} />],
            ["Assignee", ticket.assigned_name ?? <span className="text-ink-400">Unassigned</span>],
          ]} />
        </div>
      </Card>
    );
  }
  return (
    <Card title="Status">
      <div className="space-y-3">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Status" help={STATUS_HELP}>
            <Select value={ticket.status} onChange={(e) => void ctx.patch({ status: e.target.value }, `Status set to ${statusLabel[e.target.value]}`)}>
              {(["new", "open", "on_hold", "resolved"] as const).map((s) => <option key={s} value={s}>{statusLabel[s]}</option>)}
            </Select>
          </Field>
          <Field label="Priority">
            <Select value={ticket.priority} onChange={(e) => void ctx.patch({ priority: e.target.value }, `Priority set to ${priorityLabel[e.target.value]}`)}>
              {PRIORITIES.map((p) => <option key={p} value={p}>{priorityLabel[p]}</option>)}
            </Select>
          </Field>
        </div>
        <div>
          <div className="mb-1 flex items-center justify-between">
            <span className="text-[13px] font-medium text-ink-700">Assignee</span>
            {ticket.assigned_to !== user.id && (
              <button type="button" className="text-[12.5px] font-medium text-brand-700 hover:underline" onClick={() => void ctx.patch({ assigned_to: user.id }, "Assigned to you")}>Assign to me</button>
            )}
          </div>
          <UserSelect value={ticket.assigned_to} onChange={(id) => void ctx.patch({ assigned_to: id }, id ? "Assignee changed" : "Ticket unassigned")} />
        </div>
      </div>
    </Card>
  );
}

function PeopleCard({ ctx }: { ctx: TicketCtx }) {
  const { ticket, canEdit } = ctx;
  const scope = useScope();
  const { single } = useMode(); // one company: only the contact matters
  const [editing, setEditing] = useState(false);
  const contact = useRecord<Row>("/contacts", ticket.contact_id);
  const c = contact.data;
  return (
    <Card title={single ? "Contact" : "Client and contact"} actions={canEdit && !editing ? <EditLink label="Change contact" onClick={() => setEditing(true)} /> : undefined}>
      <div className="space-y-2.5 text-[13px]">
        {!single && <div className="flex items-center gap-2">
          <Building2 className="size-4 shrink-0 text-ink-400" />
          {ticket.client_id ? <Link to={`/c/${ticket.client_id}`} className="font-medium text-brand-700 hover:underline">{ticket.client_name}</Link> : <span className="text-ink-400">No client</span>}
        </div>}
        {editing ? (
          <div className="flex items-center gap-2">
            <ContactSelect className="flex-1" clientId={ticket.client_id ?? (single ? scope.clientId : null)} value={ticket.contact_id} onChange={(id) => { void ctx.patch({ contact_id: id }, id ? "Contact changed" : "Contact removed"); setEditing(false); }} />
            <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>Cancel</Button>
          </div>
        ) : ticket.contact_id ? (
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <UserRound className="size-4 shrink-0 text-ink-400" />
              <Link to={scope.forClient(ticket.client_id, `/contacts?open=${ticket.contact_id}`)} className="font-medium text-brand-700 hover:underline">{ticket.contact_name}</Link>
              {c?.title && <span className="truncate text-ink-500">{c.title}</span>}
            </div>
            {c?.email && <div className="flex items-center gap-2"><Mail className="size-4 shrink-0 text-ink-400" /><a href={`mailto:${c.email}`} className="truncate text-ink-800 hover:underline">{c.email}</a></div>}
            {(c?.phone || c?.mobile) && (
              <div className="flex items-center gap-2">
                <Phone className="size-4 shrink-0 text-ink-400" />
                <span className="text-ink-800">
                  {c.phone && <a href={`tel:${c.phone}`} className="hover:underline">{c.phone}{c.extension ? ` ext. ${c.extension}` : ""}</a>}
                  {c.phone && c.mobile && <span className="text-ink-300"> · </span>}
                  {c.mobile && <a href={`tel:${c.mobile}`} className="hover:underline">{c.mobile} <span className="text-ink-400">mobile</span></a>}
                </span>
              </div>
            )}
          </div>
        ) : ticket.requester_name || ticket.requester_email ? (
          <div className="space-y-1.5">
            <div className="flex items-center gap-2"><UserRound className="size-4 shrink-0 text-ink-400" /><span className="text-ink-800">{ticket.requester_name ?? "Requester"}</span><Badge>Not a contact</Badge></div>
            {ticket.requester_email && <div className="flex items-center gap-2"><Mail className="size-4 shrink-0 text-ink-400" /><a href={`mailto:${ticket.requester_email}`} className="truncate text-ink-800 hover:underline">{ticket.requester_email}</a></div>}
          </div>
        ) : (
          <div className="flex items-center gap-2 text-ink-400"><UserRound className="size-4 shrink-0" />No contact linked</div>
        )}
      </div>
    </Card>
  );
}

function DeviceCard({ ctx }: { ctx: TicketCtx }) {
  const { ticket, canEdit } = ctx;
  const scope = useScope();
  const [editing, setEditing] = useState(false);
  return (
    <Card title="Device" actions={canEdit && !editing ? <EditLink label="Change device" onClick={() => setEditing(true)} /> : undefined}>
      {editing ? (
        <div className="flex items-center gap-2">
          <DeviceSelect className="flex-1" clientId={ticket.client_id} value={ticket.device_id} onChange={(id) => { void ctx.patch({ device_id: id }, id ? "Device linked" : "Device removed"); setEditing(false); }} />
          <Button size="sm" variant="ghost" onClick={() => setEditing(false)}>Cancel</Button>
        </div>
      ) : ticket.device_id ? (
        <Link to={scope.forClient(ticket.client_id, "/devices/" + ticket.device_id)} className="inline-flex items-center gap-2 text-[13px] font-medium text-brand-700 hover:underline">
          <Monitor className="size-4 text-ink-400" />{ticket.device_name ?? `Device ${ticket.device_id}`}
        </Link>
      ) : (
        <p className="text-[13px] text-ink-400">No device linked</p>
      )}
    </Card>
  );
}

function DetailsCard({ ctx }: { ctx: TicketCtx }) {
  const { ticket, canEdit } = ctx;
  const { single } = useMode(); // nothing is billed in single company mode
  const [editing, setEditing] = useState(false);
  const [category, setCategory] = useState("");
  const [billable, setBillable] = useState(false);
  const [due, setDue] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const start = () => {
    setCategory(ticket.category ?? "");
    setBillable(ticket.billable);
    setDue(toLocalInput(ticket.due_at));
    setError(null);
    setEditing(true);
  };
  const save = async (e: FormEvent) => {
    e.preventDefault();
    const dueAt = due ? fromLocalInput(due) : null;
    if (due && !dueAt) return setError(new Error("The due date is not valid."));
    setBusy(true);
    const ok = await ctx.patch({ category: category.trim() || null, billable, due_at: dueAt }, "Details saved");
    setBusy(false);
    if (ok) setEditing(false);
  };

  if (editing) {
    return (
      <Card title="Details">
        <form onSubmit={save} className="space-y-3">
          <Field label="Category" help={CATEGORY_HELP}>
            <CategoryInput id="ticket-categories-edit" value={category} onChange={setCategory} />
          </Field>
          <Field label="Due" help={DUE_HELP}><Input type="datetime-local" value={due} onChange={(e) => setDue(e.target.value)} /></Field>
          {!single && <Checkbox checked={billable} onChange={setBillable} label="Billable" help={BILLABLE_HELP} />}
          <ErrorNote error={error} />
          <div className="flex justify-end gap-2">
            <Button size="sm" onClick={() => setEditing(false)}>Cancel</Button>
            <Button size="sm" variant="primary" type="submit" loading={busy}>Save</Button>
          </div>
        </form>
      </Card>
    );
  }
  const rows: [ReactNode, ReactNode][] = [
    ["Category", ticket.category],
    ["Source", titleCase(ticket.source)],
    ...(single ? [] : [[<HelpLabel help={BILLABLE_HELP}>Billable</HelpLabel>, ticket.billable ? "Yes" : "No"] as [ReactNode, ReactNode]]),
    [<HelpLabel help={DUE_HELP}>Due</HelpLabel>, ticket.due_at && <span className={isOverdue(ticket) ? "font-medium text-red-600" : undefined}>{fmtDateTime(ticket.due_at)}{isOverdue(ticket) && " (overdue)"}</span>],
    ["Created", <><Stamp ts={ticket.created_at} />{ticket.created_by_name && <span className="text-ink-500"> by {ticket.created_by_name}</span>}</>],
    ["First response", ticket.first_response_at ? <Stamp ts={ticket.first_response_at} /> : <span className="text-ink-400">Not yet</span>],
  ];
  if (ticket.resolved_at) rows.push(["Resolved", <Stamp ts={ticket.resolved_at} />]);
  if (ticket.closed_at) rows.push(["Closed", <Stamp ts={ticket.closed_at} />]);
  rows.push(["Last update", <Ago ts={ticket.updated_at} />]);
  return (
    <Card title="Details" actions={canEdit ? <EditLink label="Edit details" onClick={start} /> : undefined}>
      <div className="[&_dt]:w-28"><DL items={rows} /></div>
    </Card>
  );
}

function TimeCard({ ctx }: { ctx: TicketCtx }) {
  const ticket = ctx.ticket;
  const { single } = useMode(); // nothing is invoiced in single company mode
  const [logging, setLogging] = useState(false);
  const startTimer = useStartTimer();
  const timer = useTimer().data?.timer;
  const running = timer?.ticket_id === ticket.id;
  const open = ticket.status !== "closed";
  return (
    <Card title="Time" actions={ctx.canEdit && open ? (
      <span className="flex gap-1">
        {!running && <Button size="sm" variant="ghost" icon={Play} onClick={() => void startTimer({ ticket_id: ticket.id })}>Timer</Button>}
        <Button size="sm" variant="ghost" icon={Plus} onClick={() => setLogging(true)}>Log</Button>
      </span>
    ) : undefined}>
      <div className="flex items-baseline gap-2">
        <Clock className="size-4 self-center text-ink-400" />
        <span className="text-xl font-semibold text-ink-900 tabular-nums">{fmtMinutes(ticket.minutes_total)}</span>
        <span className="text-[12.5px] text-ink-500">worked{running ? " · timer running" : ""}</span>
      </div>
      <TicketTimeList ticketId={ticket.id} canEdit={ctx.canEdit} onChange={ctx.refetch} />
      {!single && <UnbilledTime ticket={ticket} />}
      <LogTimeDialog open={logging} onClose={() => setLogging(false)} ticketId={ticket.id} billable={ticket.billable} onSaved={ctx.refetch} />
    </Card>
  );
}

function WatchersCard({ ctx }: { ctx: TicketCtx }) {
  const { ticket, canEdit } = ctx;
  const { toast } = useFeedback();
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const add = async (e: FormEvent) => {
    e.preventDefault();
    const v = email.trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return setError(new Error("Enter a valid email address."));
    if (ticket.watchers.includes(v)) return setError(new Error("That address is already watching this ticket."));
    setBusy(true);
    setError(null);
    try {
      ctx.apply(await api.post<TicketDetail>(`/tickets/${ticket.id}/watchers`, { email: v }));
      setEmail("");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const remove = async (w: string) => {
    try {
      const res = await api.del<TicketDetail | { ok: boolean }>(`/tickets/${ticket.id}/watchers/${encodeURIComponent(w)}`);
      if ("watchers" in res) ctx.apply(res);
      else ctx.refetch();
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };

  return (
    <Card title={`Watchers${ticket.watchers.length ? ` (${ticket.watchers.length})` : ""}`} help="People emailed a copy of each public reply, along with the contact. They do not need a contact record.">
      {ticket.watchers.length === 0 ? (
        <p className="text-[13px] text-ink-400">Nobody is watching this ticket.</p>
      ) : (
        <ul className="space-y-1">
          {ticket.watchers.map((w) => (
            <li key={w} className="flex items-center gap-2 text-[13px]">
              <Mail className="size-3.5 shrink-0 text-ink-400" />
              <span className="min-w-0 flex-1 truncate text-ink-800">{w}</span>
              {canEdit && (
                <button type="button" aria-label={`Remove watcher ${w}`} onClick={() => void remove(w)} className="flex size-5 items-center justify-center rounded text-ink-400 hover:bg-ink-100 hover:text-red-600">
                  <X className="size-3.5" />
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {canEdit && (
        <form onSubmit={add} className="mt-3 space-y-2">
          <div className="flex gap-2">
            <Input type="email" value={email} onChange={(e) => { setEmail(e.target.value); setError(null); }} placeholder="name@example.com" aria-label="Watcher email" className="h-8!" />
            <Button size="sm" type="submit" loading={busy} disabled={!email.trim()} className="h-8!">Add</Button>
          </div>
          <ErrorNote error={error} />
        </form>
      )}
    </Card>
  );
}

function AttachmentsCard({ ctx }: { ctx: TicketCtx }) {
  const { ticket } = ctx;
  const { toast } = useFeedback();
  if (!ticket.attachments.length) return null;
  const internal = ticket.attachments.filter((f) => f.internal).length;
  const toggle = async (f: FileRecord) => {
    try {
      await api.patch(`/files/${f.id}`, { internal: !f.internal });
      toast(f.internal ? `${f.name} is shown in the client portal` : `${f.name} is internal`);
      ctx.refetch();
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };
  return (
    <Card title={`Attachments (${ticket.attachments.length})`}
      help={`Files with a lock are internal: only technicians see them. The others are shown in the client portal.${internal ? ` ${internal} of ${ticket.attachments.length} ${internal === 1 ? "is" : "are"} internal.` : ""}`}>
      <AttachmentList files={ticket.attachments} onToggleInternal={ctx.canEdit ? (f) => void toggle(f) : undefined} compact />
    </Card>
  );
}

export function TicketSidebar({ ctx }: { ctx: TicketCtx }) {
  const { ticket } = ctx;
  const canReveal = useCan("credentials.reveal");
  const isAdmin = useIsAdmin();
  return (
    <div className="min-w-0 space-y-4">
      <StatusCard ctx={ctx} />
      <SlaCard ctx={ctx} />
      <ProjectCard ctx={ctx} />
      <PeopleCard ctx={ctx} />
      <DeviceCard ctx={ctx} />
      <DetailsCard ctx={ctx} />
      <CustomFieldsCard path={`/tickets/${ticket.id}/custom-fields`} canEdit={ctx.canEdit} canReveal={canReveal}
        manageLink={isAdmin ? "/custom-fields?entity=ticket" : undefined} onSaved={ctx.refetch} />
      <TimeCard ctx={ctx} />
      <WatchersCard ctx={ctx} />
      <AttachmentsCard ctx={ctx} />
    </div>
  );
}
