// Ticket workspace: conversation on the left, everything about the ticket on the right.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Check, CheckCircle2, GitMerge, Headset, Lock, MoreHorizontal, Pencil, RotateCcw, Ticket as TicketIcon, Trash2, XCircle } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { priorityTone, StatusBadge, ticketStatusTone } from "@/components/bits";
import { Markdown, MarkdownEditor } from "@/components/markdown";
import { Badge, Button, Card, EmptyState, ErrorNote, Input, Loading, Menu, Modal, useFeedback, type MenuItem } from "@/components/ui";
import { api, ApiError, errorMessage, noPage } from "@/lib/api";
import { fmtDateTime, titleCase } from "@/lib/format";
import { useCanEdit, useInvalidate, useIsAdmin, useMode, useScope } from "@/lib/scope";
import { TicketMaterials } from "@/pages/billing/Materials";
import { SupportCodeDialog } from "@/pages/rmm/SupportCodeDialog";
import { Ago } from "./common";
import { TicketPicker, type TicketHit } from "./pickers";
import { Composer } from "./ticket/Composer";
import { TicketSidebar } from "./ticket/Sidebar";
import { Thread, type TicketCtx } from "./ticket/Thread";
import { isOverdue, type TicketDetail } from "./ticket/types";

function Subject({ ctx }: { ctx: TicketCtx }) {
  const { ticket, canEdit } = ctx;
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const save = async (e: FormEvent) => {
    e.preventDefault();
    const v = value.trim();
    if (!v || v === ticket.subject) return setEditing(false);
    setBusy(true);
    const ok = await ctx.patch({ subject: v }, "Subject saved");
    setBusy(false);
    if (ok) setEditing(false);
  };
  if (editing) {
    return (
      <form onSubmit={save} className="flex min-w-0 flex-1 items-center gap-2">
        <Input autoFocus required maxLength={300} value={value} onChange={(e) => setValue(e.target.value)} onKeyDown={(e) => e.key === "Escape" && setEditing(false)} aria-label="Subject" className="h-10! text-lg! font-semibold" />
        <Button variant="primary" type="submit" icon={Check} loading={busy}>Save</Button>
        <Button onClick={() => setEditing(false)}>Cancel</Button>
      </form>
    );
  }
  return (
    <h1 className="group flex min-w-0 items-start gap-1.5 text-[22px] leading-tight font-semibold text-ink-900">
      <span className="min-w-0 break-words">{ticket.subject}</span>
      {canEdit && (
        <button type="button" aria-label="Edit subject" onClick={() => { setValue(ticket.subject); setEditing(true); }} className="mt-0.5 rounded p-1 text-ink-300 hover:bg-ink-100 hover:text-ink-700">
          <Pencil className="size-4" />
        </button>
      )}
    </h1>
  );
}

function DetailsCard({ ctx }: { ctx: TicketCtx }) {
  const { ticket, canEdit } = ctx;
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const who = ticket.contact_name ?? ticket.requester_name ?? ticket.requester_email ?? ticket.created_by_name;
  const save = async () => {
    setBusy(true);
    const ok = await ctx.patch({ details: value }, "Details saved");
    setBusy(false);
    if (ok) setEditing(false);
  };
  return (
    <Card
      title="Request"
      actions={canEdit && !editing ? <Button size="sm" variant="ghost" icon={Pencil} onClick={() => { setValue(ticket.details ?? ""); setEditing(true); }}>Edit</Button> : undefined}
    >
      <p className="mb-2.5 text-[12.5px] text-ink-500">
        {who ? <>Reported by <span className="font-medium text-ink-700">{who}</span> · </> : "Opened "}<Ago ts={ticket.created_at} />
        {ticket.source !== "technician" && <> · via {titleCase(ticket.source)}</>}
        {who && ticket.created_by_name && ticket.created_by_name !== who && <> · logged by {ticket.created_by_name}</>}
      </p>
      {editing ? (
        <div className="space-y-2.5">
          <MarkdownEditor value={value} onChange={setValue} rows={10} autoFocus />
          <div className="flex justify-end gap-2">
            <Button size="sm" onClick={() => setEditing(false)}>Cancel</Button>
            <Button size="sm" variant="primary" loading={busy} onClick={() => void save()}>Save details</Button>
          </div>
        </div>
      ) : ticket.details?.trim() ? (
        <Markdown>{ticket.details}</Markdown>
      ) : (
        <p className="text-[13px] text-ink-400">No details were entered.</p>
      )}
    </Card>
  );
}

function MergeDialog({ ctx, open, onClose }: { ctx: TicketCtx; open: boolean; onClose: () => void }) {
  const { ticket } = ctx;
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const [target, setTarget] = useState<TicketHit | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const merge = async () => {
    if (!target) return;
    setBusy(true);
    setError(null);
    try {
      const into = await api.post<TicketDetail>(`/tickets/${ticket.id}/merge`, { into_ticket_id: target.id });
      qc.setQueryData(["ticket", String(into.id)], into);
      invalidate("list", "tickets-summary", "nav-counts", "ticket");
      toast(`Merged #${ticket.number} into #${into.number}`);
      onClose();
      navigate(scope.to(`/tickets/${into.id}`));
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={`Merge #${ticket.number} into another ticket`}
      description={`Tickets of ${ticket.client_name ?? "the same client"} that are not closed.`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={GitMerge} disabled={!target} loading={busy} onClick={() => void merge()}>{target ? `Merge into #${target.number}` : "Merge"}</Button>
        </>
      }
    >
      <div className="space-y-3">
        <TicketPicker clientId={ticket.client_id} excludeId={ticket.id} value={target?.id ?? null} onChange={setTarget} />
        <p className="rounded-md bg-ink-50 px-3 py-2 text-[13px] text-ink-600">
          All replies, attachments, and watchers move to the ticket you pick, and a note with this ticket's details is added there. This ticket is then closed.
        </p>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

export default function TicketPage() {
  const { single } = useMode(); // parts billed to the client: MSP mode only
  const { id } = useParams();
  const scope = useScope();
  const navigate = useNavigate();
  const canWrite = useCanEdit("tickets.edit");
  const isAdmin = useIsAdmin();
  const canDelete = useCanEdit("tickets.delete");
  const invalidate = useInvalidate();
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const [merging, setMerging] = useState(false);
  // Remote support with a code, for a ticket from someone whose computer IT-Kajigger does not manage.
  const canSupport = useCanEdit("remote.support");
  const [supportOpen, setSupportOpen] = useState(false);

  const key = ["ticket", String(id)];
  const { data: ticket, error, isLoading, refetch } = useQuery({
    queryKey: key,
    queryFn: () => api.get<TicketDetail>(`/tickets/${id}`),
    refetchInterval: 30_000,
  });

  const back = <Link to={scope.to("/tickets")} className="mb-3 inline-flex items-center gap-1 text-[13px] font-medium text-ink-500 hover:text-ink-800"><ArrowLeft className="size-3.5" />Tickets</Link>;

  if (isLoading) return <Loading label="Loading ticket" />;
  if (!ticket || noPage(error, ticket)) {
    const missing = error instanceof ApiError && error.status === 404;
    return (
      <>
        {back}
        {missing ? <EmptyState icon={TicketIcon} title="Ticket not found">It may have been deleted or merged into another ticket.</EmptyState> : <ErrorNote error={error ?? new Error("The ticket could not be loaded.")} />}
      </>
    );
  }

  const closed = ticket.status === "closed";
  const resolved = ticket.status === "resolved";
  const others = () => invalidate("list", "tickets-summary", "nav-counts", "client-overview");
  const apply = (t: TicketDetail) => {
    qc.setQueryData(["ticket", String(t.id)], t);
    others();
  };
  const patch = async (body: Record<string, unknown>, done?: string) => {
    try {
      apply(await api.patch<TicketDetail>(`/tickets/${ticket.id}`, body));
      if (done) toast(done);
      return true;
    } catch (e) {
      toast(errorMessage(e), "error");
      if (e instanceof ApiError && e.status === 409) void refetch();
      return false;
    }
  };
  const ctx: TicketCtx = { ticket, canEdit: canWrite && !closed, apply, patch, refetch: () => { void refetch(); others(); } };

  const close = async () => {
    if (!(await confirm({
      title: `Close ticket #${ticket.number}?`,
      message: "Closing is final: the ticket becomes read-only and no replies, edits, or attachments can be added. Only an administrator can reopen a closed ticket.",
      confirmLabel: "Close ticket", danger: true,
    }))) return;
    await patch({ status: "closed" }, "Ticket closed");
  };
  const remove = async () => {
    if (!(await confirm({
      title: `Delete ticket #${ticket.number}?`,
      message: "The ticket, its replies, watchers, and attachments are deleted for good. This cannot be undone.",
      confirmLabel: "Delete ticket", danger: true,
    }))) return;
    try {
      await api.del(`/tickets/${ticket.id}`);
      toast(`Ticket #${ticket.number} deleted`);
      others();
      navigate(scope.to("/tickets"));
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const more: MenuItem[] = [];
  if (canWrite && !closed) more.push({ label: "Merge into another ticket", icon: GitMerge, onSelect: () => setMerging(true) });
  if (canDelete) {
    if (more.length) more.push("separator");
    more.push({ label: "Delete ticket", icon: Trash2, danger: true, onSelect: () => void remove() });
  }

  return (
    <>
      {back}
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-[min(100%,18rem)] flex-1">
          <Subject ctx={ctx} />
          <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-ink-500">
            <span className="font-medium text-ink-700 tabular-nums">#{ticket.number}</span>
            <StatusBadge value={ticket.status} tones={ticketStatusTone} />
            <StatusBadge value={ticket.priority} tones={priorityTone} dot={false} />
            {isOverdue(ticket) && <Badge tone="red">Overdue since {fmtDateTime(ticket.due_at)}</Badge>}
            {ticket.client_name && <span>{ticket.client_name}</span>}
            <span>opened <Ago ts={ticket.created_at} /></span>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {canWrite && !closed && !resolved && <Button variant="primary" icon={CheckCircle2} onClick={() => void patch({ status: "resolved" }, "Ticket resolved")}>Resolve</Button>}
          {canWrite && resolved && <Button icon={RotateCcw} onClick={() => void patch({ status: "open" }, "Ticket reopened")}>Reopen</Button>}
          {canSupport && !closed && <Button icon={Headset} onClick={() => setSupportOpen(true)}>Remote support code</Button>}
          {canWrite && !closed && <Button icon={XCircle} onClick={() => void close()}>Close</Button>}
          {closed && isAdmin && <Button icon={RotateCcw} onClick={() => void patch({ status: "open" }, "Ticket reopened")}>Reopen</Button>}
          {more.length > 0 && <Menu trigger={<Button icon={MoreHorizontal} aria-label="More ticket actions" />} items={more} />}
        </div>
      </div>

      {closed && (
        <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-ink-200 bg-ink-100 px-4 py-3 text-[13px] text-ink-700">
          <Lock className="mt-0.5 size-4 shrink-0 text-ink-500" />
          <p>
            <span className="font-medium text-ink-900">Closed {ticket.closed_at ? fmtDateTime(ticket.closed_at) : ""} and read-only.</span>{" "}
            {isAdmin ? "Reopen it to make changes." : "Only an administrator can reopen it."}
          </p>
        </div>
      )}

      {/* Keyed by ticket so drafts and open editors never carry over to another ticket. */}
      <div key={ticket.id} className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_320px] xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 space-y-4">
          <DetailsCard ctx={ctx} />
          <Thread ctx={ctx} />
          {ctx.canEdit && <Composer ctx={ctx} />}
          {!single && <TicketMaterials ticket={ticket} canEdit={ctx.canEdit} />}
        </div>
        <TicketSidebar ctx={ctx} />
      </div>
      {merging && <MergeDialog ctx={ctx} open onClose={() => setMerging(false)} />}
      {supportOpen && (
        <SupportCodeDialog
          target={{ ticketId: ticket.id, ticketLabel: `#${ticket.number} ${ticket.subject}`, forName: ticket.contact_name ?? ticket.requester_name ?? undefined,
            email: ticket.requester_email ?? undefined }}
          onClose={() => setSupportOpen(false)}
        />
      )}
    </>
  );
}
