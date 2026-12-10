// Conversation thread: public replies, internal notes (tinted), system events (compact lines), and attachments in time order.
import { AlertTriangle, Clock, Lock, Mail, MailCheck, MessageSquare, Paperclip, Pencil, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { Markdown, MarkdownEditor } from "@/components/markdown";
import { Badge, Button, cx, ErrorNote, Input, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtMinutes, initials, plural } from "@/lib/format";
import { BilledTag } from "@/pages/billing/TicketBilling";
import { useIsAdmin, useUser } from "@/lib/scope";
import { Ago, RowMenu } from "../common";
import { AttachmentList } from "./Attachments";
import type { FileRecord, Reply, TicketDetail, TicketEmail } from "./types";

export type TicketCtx = {
  ticket: TicketDetail;
  /** The user may write and the ticket is not closed. */
  canEdit: boolean;
  /** Replace the cached ticket with the copy a write returned. */
  apply: (t: TicketDetail) => void;
  /** PATCH the ticket; shows the server message on failure. */
  patch: (body: Record<string, unknown>, done?: string) => Promise<boolean>;
  refetch: () => void;
};

type Item =
  | { type: "reply"; at: number; key: string; reply: Reply }
  | { type: "files"; at: number; key: string; files: FileRecord[]; by: string | null; ts: string };

/** Replies and attachment uploads merged by time. Uploads by one person within two minutes are shown together. */
function buildTimeline(t: TicketDetail): Item[] {
  const items: Item[] = t.replies.map((r) => ({ type: "reply", at: new Date(r.created_at).getTime(), key: `r${r.id}`, reply: r }));
  const files = [...t.attachments].sort((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime());
  let group: Extract<Item, { type: "files" }> | null = null;
  for (const f of files) {
    const at = new Date(f.created_at).getTime();
    if (group && group.by === f.uploaded_by_name && at - group.at < 120_000) {
      group.files.push(f);
    } else {
      group = { type: "files", at, key: `f${f.id}`, files: [f], by: f.uploaded_by_name, ts: f.created_at };
      items.push(group);
    }
  }
  return items.sort((a, b) => a.at - b.at || (a.type === "files" ? -1 : 1));
}

function Avatar({ name, tone }: { name: string; tone: "tech" | "contact" }) {
  return (
    <span className={cx("flex size-8 shrink-0 items-center justify-center rounded-full text-[11px] font-semibold", tone === "tech" ? "bg-ink-800 text-white" : "bg-sky-100 text-sky-800")}>
      {initials(name) || "?"}
    </span>
  );
}

function ReplyEditor({ ctx, reply, onDone }: { ctx: TicketCtx; reply: Reply; onDone: () => void }) {
  const { toast } = useFeedback();
  const [body, setBody] = useState(reply.body);
  const [kind, setKind] = useState(reply.kind);
  const [minutes, setMinutes] = useState(String(reply.minutes_worked || ""));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const save = async () => {
    const m = minutes.trim() === "" ? 0 : Number(minutes);
    if (!body.trim()) return setError(new Error("The reply cannot be empty."));
    if (!Number.isInteger(m) || m < 0 || m > 10080) return setError(new Error("Minutes worked must be a whole number between 0 and 10080."));
    setBusy(true);
    setError(null);
    try {
      ctx.apply(await api.patch<TicketDetail>(`/tickets/${ctx.ticket.id}/replies/${reply.id}`, { body, kind, minutes_worked: m }));
      toast("Reply saved");
      onDone();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-2.5">
      <MarkdownEditor value={body} onChange={setBody} rows={6} autoFocus />
      <ErrorNote error={error} />
      <div className="flex flex-wrap items-center gap-2">
        <div className="inline-flex rounded-md border border-ink-200 bg-white p-0.5 text-[12.5px]">
          {(["public", "internal"] as const).map((k) => (
            <button key={k} type="button" onClick={() => setKind(k)} className={cx("rounded px-2 py-0.5 font-medium", kind === k ? (k === "internal" ? "bg-amber-100 text-amber-900" : "bg-sky-100 text-sky-800") : "text-ink-500 hover:text-ink-800")}>
              {k === "public" ? "Public reply" : "Internal note"}
            </button>
          ))}
        </div>
        <label className="inline-flex items-center gap-1.5 text-[12.5px] whitespace-nowrap text-ink-600">
          Minutes worked
          <Input type="number" min={0} max={10080} value={minutes} onChange={(e) => setMinutes(e.target.value)} className="h-7! w-16! px-2!" placeholder="0" />
        </label>
        <div className="ml-auto flex gap-2">
          <Button size="sm" onClick={onDone}>Cancel</Button>
          <Button size="sm" variant="primary" loading={busy} onClick={() => void save()}>Save</Button>
        </div>
      </div>
    </div>
  );
}

function ReplyCard({ ctx, reply }: { ctx: TicketCtx; reply: Reply }) {
  const user = useUser();
  const isAdmin = useIsAdmin();
  const { toast, confirm } = useFeedback();
  const [editing, setEditing] = useState(false);
  const internal = reply.kind === "internal";
  const fromContact = !!reply.author_contact_id && !reply.author_user_id;
  const name = reply.author_name ?? (fromContact ? "Contact" : "Unknown");
  // The API lets the author or an administrator edit and delete a reply, and nobody once the ticket is closed.
  const mayChange = ctx.canEdit && (isAdmin || reply.author_user_id === user.id);

  const remove = async () => {
    if (!(await confirm({ title: `Delete this ${internal ? "note" : "reply"}?`, message: reply.minutes_worked ? `Its ${fmtMinutes(reply.minutes_worked)} of time worked is removed from the ticket total.` : "This cannot be undone.", confirmLabel: "Delete", danger: true }))) return;
    try {
      const res = await api.del<TicketDetail | { ok: boolean }>(`/tickets/${ctx.ticket.id}/replies/${reply.id}`);
      if ("replies" in res) ctx.apply(res);
      else ctx.refetch();
      toast(internal ? "Note deleted" : "Reply deleted");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  return (
    <li className="flex gap-3">
      <Avatar name={name} tone={fromContact ? "contact" : "tech"} />
      <div className={cx("min-w-0 flex-1 rounded-xl border shadow-card", internal ? "border-amber-200 bg-amber-50/70" : "border-ink-200 bg-white")}>
        <header className={cx("flex flex-wrap items-center gap-x-2 gap-y-1 border-b px-3.5 py-2 text-[13px]", internal ? "border-amber-200/70" : "border-ink-100")}>
          <span className="font-semibold text-ink-900">{name}</span>
          {fromContact && <Badge tone="blue">Contact</Badge>}
          {reply.via === "email" && <Badge><Mail className="size-3" />By email</Badge>}
          {internal ? (
            <Badge tone="yellow"><Lock className="size-3" />Internal note</Badge>
          ) : (
            <Badge tone="blue"><MessageSquare className="size-3" />Public reply</Badge>
          )}
          <Ago ts={reply.created_at} className="text-ink-500" />
          {reply.minutes_worked > 0 && (
            <span className="inline-flex items-center gap-1 text-ink-600"><Clock className="size-3.5 text-ink-400" />{fmtMinutes(reply.minutes_worked)} worked</span>
          )}
          {reply.minutes_worked > 0 && reply.invoice_id && <BilledTag invoiceId={reply.invoice_id} />}
          {mayChange && !editing && (
            <span className="-my-1 ml-auto">
              <RowMenu
                label={`${internal ? "note" : "reply"} by ${name}`}
                items={[
                  { label: "Edit", icon: Pencil, onSelect: () => setEditing(true) },
                  { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove() },
                ]}
              />
            </span>
          )}
        </header>
        <div className="px-3.5 py-3">
          {editing ? <ReplyEditor ctx={ctx} reply={reply} onDone={() => setEditing(false)} /> : <Markdown>{reply.body}</Markdown>}
        </div>
        {!internal && <EmailStatus emails={(ctx.ticket.emails ?? []).filter((e) => e.reply_id === reply.id && e.kind === "requester_reply")} />}
      </div>
    </li>
  );
}

/** Whether a public reply was emailed, and to whom. */
function EmailStatus({ emails }: { emails: TicketEmail[] }) {
  if (emails.length === 0) return null;
  return (
    <div className="space-y-0.5 border-t border-ink-100 px-3.5 py-1.5 text-[12px]">
      {emails.map((e) => {
        const to = [...e.to_addrs, ...e.cc_addrs].join(", ");
        if (e.status === "sent") return <p key={e.id} className="flex items-center gap-1.5 text-ink-500"><MailCheck className="size-3.5 text-emerald-600" />Emailed to {to}</p>;
        if (e.status === "failed") return <p key={e.id} className="flex items-center gap-1.5 text-red-700"><AlertTriangle className="size-3.5" />Not emailed to {to}: {e.last_error}</p>;
        return <p key={e.id} className="flex items-center gap-1.5 text-ink-500"><Mail className="size-3.5" />Sending to {to}{e.attempts > 0 && e.last_error ? ` (retrying: ${e.last_error})` : "…"}</p>;
      })}
    </div>
  );
}

function SystemLine({ reply }: { reply: Reply }) {
  return (
    <li className="flex items-baseline gap-2 pl-[13px] text-[12.5px] text-ink-500">
      <span className="mr-[17px] size-1.5 shrink-0 -translate-y-0.5 rounded-full bg-ink-300" />
      <span className="min-w-0">{reply.body}</span>
      <span className="text-ink-300">·</span>
      <Ago ts={reply.created_at} className="text-ink-400" />
    </li>
  );
}

function FilesLine({ ctx, item, onDelete }: { ctx: TicketCtx; item: Extract<Item, { type: "files" }>; onDelete: (f: FileRecord) => void }) {
  return (
    <li className="flex gap-3">
      <span className="flex size-8 shrink-0 items-center justify-center rounded-full bg-ink-100 text-ink-500"><Paperclip className="size-4" /></span>
      <div className="min-w-0 flex-1">
        <p className="mb-1.5 pt-1.5 text-[12.5px] text-ink-500">
          <span className="font-medium text-ink-700">{item.by ?? "Someone"}</span> attached {plural(item.files.length, "file")} · <Ago ts={item.ts} className="text-ink-400" />
        </p>
        <AttachmentList files={item.files} onDelete={ctx.canEdit ? onDelete : undefined} />
      </div>
    </li>
  );
}

export function Thread({ ctx }: { ctx: TicketCtx }) {
  const { toast, confirm } = useFeedback();
  const items = useMemo(() => buildTimeline(ctx.ticket), [ctx.ticket]);

  const deleteFile = async (f: FileRecord) => {
    if (!(await confirm({ title: `Delete ${f.name}?`, message: "The attachment is removed from this ticket for good.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await api.del(`/files/${f.id}`);
      toast("Attachment deleted");
      ctx.refetch();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  if (!items.length) {
    return <p className="rounded-xl border border-dashed border-ink-200 px-4 py-6 text-center text-[13px] text-ink-500">No replies yet.</p>;
  }
  return (
    <ol className="space-y-3.5">
      {items.map((it) =>
        it.type === "files" ? <FilesLine key={it.key} ctx={ctx} item={it} onDelete={(f) => void deleteFile(f)} />
          : it.reply.kind === "system" ? <SystemLine key={it.key} reply={it.reply} />
            : <ReplyCard key={it.key} ctx={ctx} reply={it.reply} />,
      )}
    </ol>
  );
}
