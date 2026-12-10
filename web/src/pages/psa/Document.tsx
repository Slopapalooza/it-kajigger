// Knowledge base article: reading view, editor, version history. Also serves "documents/new".
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, ArrowLeft, BookOpen, Folder, FolderInput, Globe, History, LayoutTemplate, MoreHorizontal, Pencil, RotateCcw, Save, Share2, Trash2 } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { Markdown, MarkdownEditor } from "@/components/markdown";
import { Badge, Button, Card, Checkbox, Drawer, EmptyState, ErrorNote, Field, Input, Loading, Menu, Modal, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { api, ApiError, errorMessage, type List } from "@/lib/api";
import { fmtBytes, fmtDateTime, plural } from "@/lib/format";
import { useCanEdit, useInvalidate, useMode, useScope } from "@/lib/scope";
import { Ago, ArchivedNote, useArchiveActions } from "./common";
import type { DocRow } from "./Documents";
import { FolderSelect } from "./FolderTree";

type Doc = DocRow & { content: string; portal_visible?: boolean };
type Version = { id: number; document_id: number; title: string; size: number; created_by_name: string | null; created_at: string; content?: string };
type Draft = { title: string; content: string; folder_id: number | null; is_template: boolean };

function BackLink() {
  const scope = useScope();
  return <Link to={scope.to("/documents")} className="mb-3 inline-flex items-center gap-1 text-[13px] font-medium text-ink-500 hover:text-ink-800"><ArrowLeft className="size-3.5" />Knowledge base</Link>;
}

/** Title, folder, template flag, and the Markdown body. Used for both new and existing articles. */
function Editor({ draft, setDraft, clientId, error, busy, onSubmit, onCancel, submitLabel, note }: {
  draft: Draft; setDraft: (d: Draft) => void; clientId: number | null; error: unknown; busy: boolean;
  onSubmit: () => void; onCancel: () => void; submitLabel: string; note?: string;
}) {
  const submit = (e: FormEvent) => {
    e.preventDefault();
    onSubmit();
  };
  return (
    <form onSubmit={submit}>
      <Card>
        <div className="space-y-3.5">
          {note && <p className="rounded-md bg-violet-50 px-3 py-2 text-[13px] text-violet-800">{note}</p>}
          <Field label="Title" required>
            <Input value={draft.title} required maxLength={300} autoFocus onChange={(e) => setDraft({ ...draft, title: e.target.value })} placeholder="How to reset a user's MFA" className="h-10! text-base! font-medium" />
          </Field>
          <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
            <Field label="Folder">
              <FolderSelect kind="document" clientId={clientId} value={draft.folder_id} onChange={(id) => setDraft({ ...draft, folder_id: id })} placeholder="Unfiled" />
            </Field>
            <div className="flex items-end pb-2">
              <Checkbox checked={draft.is_template} onChange={(v) => setDraft({ ...draft, is_template: v })} label={'Use as a template (offered under "New from template")'} />
            </div>
          </div>
          <div>
            <span className="mb-1 block text-[13px] font-medium text-ink-700">Content</span>
            <MarkdownEditor value={draft.content} onChange={(v) => setDraft({ ...draft, content: v })} rows={26} placeholder={"## Overview\n\nWrite the article in Markdown. Use headings, lists, tables, and code blocks."} />
          </div>
          <ErrorNote error={error} />
          <div className="flex justify-end gap-2 border-t border-ink-100 pt-3">
            <Button onClick={onCancel}>Cancel</Button>
            <Button variant="primary" type="submit" icon={Save} loading={busy}>{submitLabel}</Button>
          </div>
        </div>
      </Card>
    </form>
  );
}

export function NewDocument() {
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const canWrite = useCanEdit("docs.edit");
  const { toast } = useFeedback();
  const [params] = useSearchParams();
  const templateId = params.get("template");
  const [draft, setDraft] = useState<Draft>({ title: "", content: "", folder_id: Number(params.get("folder")) || null, is_template: false });
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const template = useQuery({ queryKey: ["document", templateId], queryFn: () => api.get<Doc>(`/documents/${templateId}`), enabled: !!templateId });

  useEffect(() => {
    if (template.data) setDraft((d) => (d.content ? d : { ...d, content: template.data.content ?? "" }));
  }, [template.data]);

  const clientId = scope.clientId ?? null;
  const save = async () => {
    if (!draft.title.trim()) return setError(new Error("Enter a title."));
    setBusy(true);
    setError(null);
    try {
      const doc = await api.post<Doc>("/documents", { ...draft, title: draft.title.trim(), client_id: clientId });
      toast("Article created");
      invalidate("list", "folders", "nav-counts", "client-overview");
      navigate(scope.to(`/documents/${doc.id}`), { replace: true });
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  if (!canWrite) return <><BackLink /><EmptyState icon={BookOpen} title="Read-only access">Your account cannot create articles.</EmptyState></>;
  return (
    <>
      <div className="mx-auto max-w-5xl">
        <BackLink />
        <h1 className="mb-1 text-[22px] leading-tight font-semibold text-ink-900">New article</h1>
        <p className="mb-4 flex items-center gap-1.5 text-[13px] text-ink-500">
          {clientId ? <>For {scope.client?.name ?? "this client"}</> : <><Globe className="size-3.5" />Global knowledge base article, visible for every client</>}
        </p>
        {templateId && template.isLoading ? <Loading label="Loading template" /> : (
          <>
            {template.error ? <ErrorNote error={template.error} className="mb-3" /> : null}
            <Editor
              draft={draft} setDraft={setDraft} clientId={clientId} error={error} busy={busy}
              onSubmit={() => void save()} onCancel={() => navigate(scope.to("/documents"))} submitLabel="Create article"
              note={template.data ? `Started from the template "${template.data.title}". Changes here do not affect the template.` : undefined}
            />
          </>
        )}
      </div>
    </>
  );
}

function HistoryDrawer({ doc, open, onClose, onRestored, canRestore }: { doc: Doc; open: boolean; onClose: () => void; onRestored: (d: Doc) => void; canRestore: boolean }) {
  const { toast, confirm } = useFeedback();
  const [viewing, setViewing] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (open) setViewing(null); }, [open]);
  const versions = useQuery({
    queryKey: ["document-versions", doc.id, doc.updated_at],
    queryFn: () => api.get<List<Version>>(`/documents/${doc.id}/versions`),
    enabled: open,
  });
  const version = useQuery({
    queryKey: ["document-version", doc.id, viewing],
    queryFn: () => api.get<Version>(`/documents/${doc.id}/versions/${viewing}`),
    enabled: open && viewing !== null,
  });
  const restore = async (v: Version) => {
    if (!(await confirm({ title: "Restore this version?", message: `The article goes back to the revision from ${fmtDateTime(v.created_at)}. The current text is saved as a new version first, so nothing is lost.`, confirmLabel: "Restore version" }))) return;
    setBusy(true);
    try {
      onRestored(await api.post<Doc>(`/documents/${doc.id}/versions/${v.id}/restore`));
      toast("Version restored");
      onClose();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  const v = version.data;
  return (
    <Drawer
      open={open}
      onClose={onClose}
      width="max-w-3xl"
      title="Version history"
      subtitle={doc.title}
      footer={viewing !== null && v ? (
        <>
          <Button className="mr-auto" icon={ArrowLeft} onClick={() => setViewing(null)}>All versions</Button>
          {canRestore && <Button variant="primary" icon={RotateCcw} loading={busy} onClick={() => void restore(v)}>Restore this version</Button>}
        </>
      ) : undefined}
    >
      {viewing !== null ? (
        version.isLoading ? <Loading /> : version.error || !v ? <ErrorNote error={version.error} /> : (
          <>
            <div className="mb-3 rounded-md bg-ink-50 px-3 py-2 text-[13px] text-ink-600">
              Revision by <span className="font-medium text-ink-800">{v.created_by_name ?? "Unknown"}</span> from {fmtDateTime(v.created_at)} · {fmtBytes(v.size)}
            </div>
            <h2 className="mb-3 text-lg font-semibold text-ink-900">{v.title}</h2>
            {v.content?.trim() ? <Markdown>{v.content}</Markdown> : <p className="text-[13px] text-ink-400">This revision had no content.</p>}
          </>
        )
      ) : versions.isLoading || (!versions.data && !versions.error) ? <Loading /> : versions.error ? <ErrorNote error={versions.error} /> : !versions.data?.items.length ? (
        <EmptyState icon={History} title="No earlier versions">A version is saved each time the title or content changes.</EmptyState>
      ) : (
        <>
          <div className="mb-3 flex items-center gap-3 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2.5 text-[13px]">
            <Badge tone="green">Current</Badge>
            <span className="min-w-0 flex-1 truncate font-medium text-ink-900">{doc.title}</span>
            <span className="text-ink-600">{doc.updated_by_name ?? doc.created_by_name ?? "Unknown"} · <Ago ts={doc.updated_at} /></span>
          </div>
          <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
            {versions.data.items.map((ver) => (
              <li key={ver.id}>
                <button type="button" onClick={() => setViewing(ver.id)} className="flex w-full items-center gap-3 px-3 py-2.5 text-left hover:bg-ink-50">
                  <History className="size-4 shrink-0 text-ink-400" />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm font-medium text-ink-900">{ver.title}</span>
                    <span className="block text-[12.5px] text-ink-500">{ver.created_by_name ?? "Unknown"} · {fmtDateTime(ver.created_at)} · {fmtBytes(ver.size)}</span>
                  </span>
                  <span className="text-[12.5px] font-medium text-brand-700">View</span>
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </Drawer>
  );
}

function MoveDialog({ doc, open, onClose, onMoved }: { doc: Doc; open: boolean; onClose: () => void; onMoved: (folderId: number | null) => Promise<boolean> }) {
  const [folderId, setFolderId] = useState<number | null>(doc.folder_id);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (open) setFolderId(doc.folder_id); }, [open, doc.folder_id]);
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title="Move to folder"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={folderId === doc.folder_id} onClick={async () => { setBusy(true); const ok = await onMoved(folderId); setBusy(false); if (ok) onClose(); }}>Move</Button>
        </>
      }
    >
      <Field label="Folder" hint={doc.client_id ? undefined : "Global articles can only go in global folders."}>
        <FolderSelect kind="document" clientId={doc.client_id} value={folderId} onChange={setFolderId} placeholder="Unfiled" />
      </Field>
    </Modal>
  );
}

export default function DocumentPage() {
  const { id } = useParams();
  const scope = useScope();
  const navigate = useNavigate();
  const canWrite = useCanEdit("docs.edit");
  const { single } = useMode(); // the portal is the employees' self-service portal
  const invalidate = useInvalidate();
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const [params, setParams] = useSearchParams();
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState<Draft>({ title: "", content: "", folder_id: null, is_template: false });
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [history, setHistory] = useState(false);
  const [moving, setMoving] = useState(false);

  const key = ["document", String(id)];
  const { data: doc, error: loadError, isLoading } = useQuery({ queryKey: key, queryFn: () => api.get<Doc>(`/documents/${id}`) });
  const actions = useArchiveActions("/documents", "article");
  const reloadDoc = (ok: boolean) => { if (ok) invalidate("document", "folders"); };

  const apply = (d: Doc) => {
    qc.setQueryData(["document", String(d.id)], d);
    invalidate("list", "folders", "document-versions");
  };
  const startEdit = (d: Doc) => {
    setDraft({ title: d.title, content: d.content ?? "", folder_id: d.folder_id, is_template: d.is_template });
    setError(null);
    setEditing(true);
  };

  // "Edit" from the list's row menu arrives as ?edit=1.
  useEffect(() => {
    if (!doc || !params.get("edit")) return;
    if (canWrite && !doc.archived_at) startEdit(doc);
    setParams({}, { replace: true });
  }, [doc, params]); // eslint-disable-line react-hooks/exhaustive-deps

  if (isLoading) return <Loading label="Loading article" />;
  if (loadError || !doc) {
    const missing = loadError instanceof ApiError && loadError.status === 404;
    return <><BackLink />{missing ? <EmptyState icon={BookOpen} title="Article not found">It may have been deleted.</EmptyState> : <ErrorNote error={loadError ?? new Error("The article could not be loaded.")} />}</>;
  }

  const save = async () => {
    if (!draft.title.trim()) return setError(new Error("Enter a title."));
    setBusy(true);
    setError(null);
    try {
      apply(await api.patch<Doc>(`/documents/${doc.id}`, { ...draft, title: draft.title.trim() }));
      toast("Article saved");
      setEditing(false);
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  const move = async (folderId: number | null) => {
    try {
      apply(await api.patch<Doc>(`/documents/${doc.id}`, { folder_id: folderId }));
      toast(folderId ? "Article moved" : "Article moved out of its folder");
      return true;
    } catch (e) {
      toast(errorMessage(e), "error");
      return false;
    }
  };

  const archived = !!doc.archived_at;
  const portal = single ? "self-service portal" : "client portal";
  const more: MenuItem[] = archived
    ? [{ label: "Delete permanently", icon: Trash2, danger: true, onSelect: () => void actions.remove(doc, doc.title).then((ok) => { if (ok) { qc.removeQueries({ queryKey: key }); navigate(scope.to("/documents")); } }) }]
    : [
        { label: "Move to folder", icon: FolderInput, onSelect: () => setMoving(true) },
        { label: doc.is_template ? "Stop using as a template" : "Use as a template", icon: LayoutTemplate, onSelect: () => void api.patch<Doc>(`/documents/${doc.id}`, { is_template: !doc.is_template }).then(apply, (e) => toast(errorMessage(e), "error")) },
        { label: doc.portal_visible ? `Stop sharing in the ${portal}` : `Share in the ${portal}`, icon: Share2,
          onSelect: () => void api.patch<Doc>(`/documents/${doc.id}`, { portal_visible: !doc.portal_visible }).then((d) => { apply(d); toast(d.portal_visible ? `Shared in the ${portal}` : "No longer shared in the portal"); }, (e) => toast(errorMessage(e), "error")) },
        "separator",
        { label: "Archive", icon: Archive, danger: true, onSelect: () => void actions.archive(doc, doc.title).then(reloadDoc) },
      ];

  return (
    <>
      <div className="mx-auto max-w-5xl">
        <BackLink />
        {editing ? (
          <>
            <h1 className="mb-4 text-[22px] leading-tight font-semibold text-ink-900">Edit article</h1>
            <Editor draft={draft} setDraft={setDraft} clientId={doc.client_id} error={error} busy={busy} onSubmit={() => void save()} onCancel={() => setEditing(false)} submitLabel="Save changes" />
          </>
        ) : (
          <>
            <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0 flex-1">
                <h1 className="text-[24px] leading-tight font-semibold break-words text-ink-900">{doc.title}</h1>
                <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-ink-500">
                  {doc.is_template && <Badge tone="purple">Template</Badge>}
                  {doc.portal_visible && (
                    <Tooltip content={single ? "Employees can read it in the self-service portal." : doc.client_id ? "This client's portal users can read it in the client portal." : "Every client's portal users can read it in the client portal."}>
                      <span><Badge tone="green"><Share2 className="size-3" />In the portal</Badge></span>
                    </Tooltip>
                  )}
                  {doc.client_id ? <span>{doc.client_name}</span> : <Badge tone="blue"><Globe className="size-3" />Global</Badge>}
                  <span className="inline-flex items-center gap-1"><Folder className="size-3.5 text-ink-400" />{doc.folder_name ?? "Unfiled"}</span>
                  <span>· Updated <Ago ts={doc.updated_at} />{(doc.updated_by_name ?? doc.created_by_name) && <> by {doc.updated_by_name ?? doc.created_by_name}</>}</span>
                  {doc.version_count > 0 && <span>· {plural(doc.version_count, "earlier version")}</span>}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button icon={History} onClick={() => setHistory(true)}>History</Button>
                {canWrite && !archived && <Button variant="primary" icon={Pencil} onClick={() => startEdit(doc)}>Edit</Button>}
                {canWrite && <Menu trigger={<Button icon={MoreHorizontal} aria-label="More article actions" />} items={more} />}
              </div>
            </div>
            <ArchivedNote row={doc} noun="article" onRestore={canWrite ? () => void actions.restore(doc).then(reloadDoc) : undefined} />
            <Card>
              <div className="px-2 py-1 sm:px-4 sm:py-3">
                {doc.content?.trim() ? <Markdown>{doc.content}</Markdown> : (
                  <EmptyState icon={BookOpen} title="This article is empty" action={canWrite && !archived ? <Button variant="primary" icon={Pencil} onClick={() => startEdit(doc)}>Write it</Button> : undefined} />
                )}
              </div>
            </Card>
          </>
        )}
      </div>
      <HistoryDrawer doc={doc} open={history} onClose={() => setHistory(false)} onRestored={apply} canRestore={canWrite && !archived} />
      <MoveDialog doc={doc} open={moving} onClose={() => setMoving(false)} onMoved={move} />
    </>
  );
}
