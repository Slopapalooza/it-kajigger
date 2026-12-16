// Administration > Canned replies: shared replies for the whole team and each technician's personal ones.
import { MessageSquareText, Plus } from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { LookupSelect } from "@/components/form";
import { Markdown, MarkdownEditor } from "@/components/markdown";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, cx, EmptyState, ErrorNote, Field, HelpTip, Input, Modal, PageHeader, Select, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { can, useInvalidate, useScope, useUser } from "@/lib/scope";
import { ArchivedBadge, ArchivedToggle, ShortAgo, dash, hideBelowXl, RowMenu, useArchiveActions, useNewParam } from "../common";
import { CANNED_PATH, focusAt, groupPlaceholders, MANAGE_PERM, preview, useCannedCategories, usePlaceholders, type CannedReply } from "./shared";

type ScopeFilter = "" | "shared" | "personal";

export default function CannedRepliesPage() {
  const scope = useScope();
  const user = useUser();
  const canManage = can(user, MANAGE_PERM);
  const canWrite = can(user, "tickets.edit");
  const [archived, setArchived] = useState(false);
  const [who, setWho] = useState<ScopeFilter>("");
  const [category, setCategory] = useState("");
  const [editing, setEditing] = useState<CannedReply | null | undefined>(undefined);
  const categories = useCannedCategories();
  const invalidate = useInvalidate();
  const actions = useArchiveActions(CANNED_PATH, "canned reply");
  useNewParam(() => canWrite && setEditing(null));

  const list = useList<CannedReply>(CANNED_PATH, {
    ...(scope.clientId ? { client_id: scope.clientId, include_global: 1 } : {}),
    ...(archived ? { archived: 1 } : {}),
    ...(who ? { scope: who } : {}),
    ...(category ? { category } : {}),
  });

  const columns: Column<CannedReply>[] = [
    {
      key: "name", header: "Name", sort: true,
      cell: (r) => (
        <span className="flex min-w-0 flex-col">
          <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="font-medium text-ink-900">{r.name}</span>
            {/* Below lg the other columns are hidden, so the essentials ride along here. */}
            {!r.shared && <Badge tone="yellow" className="lg:hidden">Only me</Badge>}
            {r.category && <span className="text-[12.5px] text-ink-500 lg:hidden">{r.category}</span>}
            {r.client_name && !scope.clientId && <Badge tone="blue" className="xl:hidden">{r.client_name}</Badge>}
            <ArchivedBadge row={r} />
          </span>
          <span className="block max-w-[15rem] truncate text-[12.5px] text-ink-500 sm:max-w-sm xl:max-w-md 2xl:max-w-xl">{preview(r.body)}</span>
        </span>
      ),
    },
    { key: "category", header: "Category", sort: true, wide: true, className: "whitespace-nowrap", cell: (r) => r.category ?? dash },
    {
      key: "shared", header: "Available to", wide: true, className: "whitespace-nowrap",
      // Shared is the normal case, so only "Only me" stands out.
      cell: (r) => (r.shared ? <span className="whitespace-nowrap text-ink-700">All technicians</span> : <Badge tone="yellow">Only me</Badge>),
    },
    ...(scope.clientId ? [] : [{
      key: "client_name", header: "Client", className: cx("whitespace-nowrap", hideBelowXl),
      cell: (r: CannedReply) => r.client_name ?? <span className="text-ink-400">All clients</span>,
    }]),
    {
      key: "use_count", header: "Used", sort: true, className: cx("whitespace-nowrap tabular-nums", hideBelowXl), help: "Times it was inserted into a ticket, and when it was last used.",
      cell: (r) => (r.use_count ? <span>{r.use_count} <span className="text-ink-400">· <ShortAgo ts={r.last_used_at} /></span></span> : dash),
    },
    {
      key: "actions", header: "", className: "w-12 text-right",
      cell: (r) => (r.can_edit ? <RowMenu label={r.name} items={actions.menu(r, () => setEditing(r))} /> : null),
    },
  ];

  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New canned reply</Button>;
  const filtered = !!list.q || !!who || !!category;
  return (
    <>
      <PageHeader
        icon={MessageSquareText}
        title="Canned replies"
        actions={newButton}
      />
      <DataTable
        columns={columns}
        list={list}
        searchPlaceholder="Search name, category, or text…"
        onRowClick={(r) => setEditing(r)}
        toolbar={
          <>
            <Select value={who} onChange={(e) => setWho(e.target.value as ScopeFilter)} aria-label="Available to" className="w-40">
              <option value="">Shared and mine</option>
              <option value="shared">Shared</option>
              <option value="personal">Mine</option>
            </Select>
            {(categories.data?.items.length ?? 0) > 0 && (
              <Select value={category} onChange={(e) => setCategory(e.target.value)} aria-label="Category" className="w-44">
                <option value="">All categories</option>
                {categories.data!.items.map((c) => <option key={c} value={c}>{c}</option>)}
              </Select>
            )}
            <ArchivedToggle value={archived} onChange={setArchived} />
          </>
        }
        empty={
          <EmptyState icon={MessageSquareText} title={filtered ? "No canned replies match" : archived ? "No archived canned replies" : "No canned replies yet"}
            action={!filtered && !archived ? newButton || undefined : undefined}>
            {filtered ? "Try a different search or filter." : archived ? undefined : "Save answers you send often, then insert them into a ticket reply from the Canned reply button."}
          </EmptyState>
        }
      />
      <CannedReplyEditor
        open={editing !== undefined}
        reply={editing ?? null}
        canManage={canManage}
        canWrite={canWrite}
        defaultClientId={scope.clientId ?? null}
        onClose={() => setEditing(undefined)}
        onSaved={() => invalidate("list", "canned")}
      />
    </>
  );
}

/** Create, edit, or (for replies the technician may not change) read a canned reply. */
export function CannedReplyEditor({ open, reply, canManage, canWrite, defaultClientId, onClose, onSaved }: {
  open: boolean; reply: CannedReply | null; canManage: boolean; canWrite: boolean; defaultClientId: number | null;
  onClose: () => void; onSaved: (r: CannedReply) => void;
}) {
  const readOnly = reply ? !reply.can_edit || !!reply.archived_at : !canWrite;
  const [busy, setBusy] = useState(false);
  return (
    <Modal open={open} onClose={onClose} size="lg" title={reply ? (readOnly ? reply.name : "Edit canned reply") : "New canned reply"}
      footer={readOnly ? <Button onClick={onClose}>Close</Button> : (
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="canned-form" loading={busy}>{reply ? "Save changes" : "Create canned reply"}</Button>
        </>
      )}>
      {open && (readOnly && reply ? <ReadOnlyReply reply={reply} /> : (
        <EditorForm key={reply?.id ?? "new"} reply={reply} canManage={canManage} defaultClientId={defaultClientId} onBusy={setBusy} onDone={(r) => { onSaved(r); onClose(); }} />
      ))}
    </Modal>
  );
}

function ReadOnlyReply({ reply }: { reply: CannedReply }) {
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-[13px] text-ink-600">
        {reply.shared ? <Badge>All technicians</Badge> : <Badge tone="yellow">Only {reply.owner_name}</Badge>}
        {reply.category && <Badge>{reply.category}</Badge>}
        <span>{reply.client_name ?? "All clients"}</span>
        <ArchivedBadge row={reply} />
      </div>
      <div className="rounded-md border border-ink-200 bg-ink-50/50 px-3 py-2"><Markdown>{reply.body}</Markdown></div>
      {reply.shared && !reply.can_edit && <p className="text-[12.5px] text-ink-500">Shared replies are changed by technicians with the Manage shared canned replies permission.</p>}
    </div>
  );
}

function EditorForm({ reply, canManage, defaultClientId, onBusy, onDone }: {
  reply: CannedReply | null; canManage: boolean; defaultClientId: number | null; onBusy: (v: boolean) => void; onDone: (r: CannedReply) => void;
}) {
  const { toast } = useFeedback();
  const placeholders = usePlaceholders();
  const categories = useCannedCategories();
  const [name, setName] = useState(reply?.name ?? "");
  const [category, setCategory] = useState(reply?.category ?? "");
  const [shared, setShared] = useState(reply ? reply.shared : canManage);
  const [clientId, setClientId] = useState<number | null>(reply ? reply.client_id : defaultClientId);
  const [body, setBody] = useState(reply?.body ?? "");
  const [error, setError] = useState<unknown>(null);
  const bodyBox = useRef<HTMLDivElement>(null);

  const addPlaceholder = (key: string) => {
    const ta = bodyBox.current?.querySelector("textarea");
    const token = `{{${key}}}`;
    // Placeholders go exactly at the cursor (no paragraph break), so they can sit inside a sentence.
    const start = ta?.selectionStart ?? body.length;
    const end = ta?.selectionEnd ?? body.length;
    const next = { value: body.slice(0, start) + token + body.slice(end), caret: start + token.length };
    setBody(next.value);
    focusAt(ta, next.caret);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    onBusy(true);
    setError(null);
    const payload = { name, category: category.trim() || null, shared, client_id: clientId, body };
    try {
      const row = reply
        ? await api.patch<CannedReply>(`${CANNED_PATH}/${reply.id}`, payload)
        : await api.post<CannedReply>(CANNED_PATH, payload);
      toast(reply ? "Canned reply saved" : "Canned reply created");
      onDone(row);
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      onBusy(false);
    }
  };

  // A shared reply the technician cannot manage is read-only (handled by the caller), so the choice here is only
  // offered when it can actually be made.
  const sharedLocked = !canManage;
  return (
    <form id="canned-form" onSubmit={submit} className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Name" required>
          <Input value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} />
        </Field>
        <Field label="Category">
          <Input value={category} onChange={(e) => setCategory(e.target.value)} list="canned-categories" maxLength={100} />
          <datalist id="canned-categories">{categories.data?.items.map((c) => <option key={c} value={c} />)}</datalist>
        </Field>
        <Field label="Available to" hint={sharedLocked ? "Sharing with all technicians needs the Manage shared canned replies permission." : undefined}>
          <Select value={shared ? "shared" : "personal"} onChange={(e) => setShared(e.target.value === "shared")} disabled={sharedLocked}>
            <option value="shared">All technicians</option>
            <option value="personal">Only me</option>
          </Select>
        </Field>
        <Field label="Client">
          <LookupSelect lookup={{ path: "/clients/", query: { sort: "name" } }} value={clientId} onChange={setClientId} placeholder="All clients" />
        </Field>
      </div>
      <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_14rem]">
        <Field label="Text" required>
          <div ref={bodyBox}><MarkdownEditor value={body} onChange={setBody} rows={12} /></div>
        </Field>
        <div className="min-w-0">
          <div className="mb-1.5 flex items-center gap-1 text-[13px] font-medium text-ink-700">
            Placeholders
            <HelpTip>Click one to insert it. It is filled in from the ticket when the reply is inserted; a value the ticket does not have is left blank.</HelpTip>
          </div>
          <div className="space-y-2">
            {groupPlaceholders(placeholders.data?.items ?? []).map(([group, items]) => (
              <div key={group}>
                <div className="text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{group}</div>
                <div className="mt-1 flex flex-wrap gap-1">
                  {items.map((p) => (
                    <Tooltip key={p.key} content={<span>{p.label}<br /><code>{`{{${p.key}}}`}</code></span>}>
                      <button type="button" onClick={() => addPlaceholder(p.key)}
                        className="rounded border border-ink-200 bg-ink-50 px-1.5 py-0.5 font-mono text-[11.5px] text-ink-700 hover:border-brand-300 hover:bg-brand-50 hover:text-brand-800">
                        {p.key.slice(group.length + 1)}
                      </button>
                    </Tooltip>
                  ))}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
      <ErrorNote error={error} />
    </form>
  );
}
