// Knowledge base: folder tree on the left, articles on the right.
import { useQuery } from "@tanstack/react-query";
import { BookOpen, FileText, Globe, LayoutTemplate, Plus } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Checkbox, EmptyState, ErrorNote, HelpTip, Modal, PageHeader, Spinner } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, qs, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCanEdit, useScope } from "@/lib/scope";
import { ArchivedBadge, ArchivedToggle, dash, hideBelow1400, RowMenu, ShortAgo, useArchiveActions, hideBelowXl, phoneHidden } from "./common";
import { FolderTree, type FolderSel } from "./FolderTree";

export type DocRow = {
  id: number; client_id: number | null; folder_id: number | null; title: string; is_template: boolean; excerpt?: string; content?: string;
  archived_at: string | null; created_at: string; updated_at: string; client_name: string | null; folder_name: string | null;
  created_by_name: string | null; updated_by_name: string | null; version_count: number;
};

/** List excerpts arrive as raw Markdown; strip the syntax so they read as a sentence. */
export function plainExcerpt(md: string | undefined): string {
  return (md ?? "")
    .replace(/```[a-z]*|`/gi, "")
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/(^|\s)(#{1,6}|>|[-*+]|\d+\.)(?=\s)/g, "$1")
    .replace(/\[[ xX]\]/g, "")
    .replace(/\|?\s*:?-{3,}:?\s*(?=\||$)/g, "")
    .replace(/\s*\|\s*/g, " · ")
    .replace(/\*{1,3}|~~|__/g, "")
    .replace(/(\s*·\s*){2,}/g, " · ")
    .replace(/^\s*·\s*|\s*·\s*$/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function TemplatePicker({ open, onClose, onPick }: { open: boolean; onClose: () => void; onPick: (id: number) => void }) {
  const scope = useScope();
  const query = scope.clientId ? { client_id: scope.clientId, include_global: 1 } : { global: 1 };
  const { data, error, isLoading } = useQuery({
    queryKey: ["list", "/documents", "templates", query],
    queryFn: () => api.get<List<DocRow>>("/documents", { ...query, is_template: 1, sort: "title", limit: 200 }),
    enabled: open,
  });
  return (
    <Modal open={open} onClose={onClose} title="New from template" size="md">
      {error ? <ErrorNote error={error} /> : isLoading || !data ? <div className="flex justify-center py-8"><Spinner /></div> : data.items.length === 0 ? (
        <EmptyState icon={LayoutTemplate} title="No templates yet">Open an article, choose Edit, and turn on "Use as a template" to reuse its structure here.</EmptyState>
      ) : (
        <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
          {data.items.map((t) => (
            <li key={t.id}>
              <button type="button" onClick={() => onPick(t.id)} className="flex w-full items-start gap-2.5 px-3 py-2.5 text-left hover:bg-ink-50">
                <LayoutTemplate className="mt-0.5 size-4 shrink-0 text-violet-500" />
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1.5 text-sm font-medium text-ink-900">{t.title}{!t.client_id && scope.clientId && <Badge tone="blue">Global</Badge>}</span>
                  {t.excerpt && <span className="mt-0.5 line-clamp-2 block text-[12.5px] text-ink-500">{plainExcerpt(t.excerpt)}</span>}
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </Modal>
  );
}

export default function Documents() {
  const scope = useScope();
  const canWrite = useCanEdit("docs.edit");
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const [folder, setFolder] = useState<FolderSel>("all");
  const [includeGlobal, setIncludeGlobal] = useState(false);
  const [templates, setTemplates] = useState(false);
  const [archived, setArchived] = useState(false);
  const [picking, setPicking] = useState(false);
  const actions = useArchiveActions("/documents", "article");

  const owner = scope.clientId ? (includeGlobal ? { client_id: scope.clientId, include_global: 1 } : { client_id: scope.clientId }) : { global: 1 };
  const list = useList<DocRow>(
    "/documents",
    { ...owner, folder_id: folder === "all" ? undefined : folder, is_template: templates ? 1 : undefined, archived: archived ? "1" : undefined },
    { sort: "title" },
  );

  const newPath = (extra: Record<string, number | undefined> = {}) => scope.to("/documents/new" + qs({ folder: typeof folder === "number" ? folder : undefined, ...extra }));

  // The top bar's "New > Knowledge base article" lands here with ?new=1.
  useEffect(() => {
    if (!params.get("new")) return;
    if (canWrite) navigate(newPath(), { replace: true });
    else setParams({}, { replace: true });
  }, [params]); // eslint-disable-line react-hooks/exhaustive-deps

  const columns: Column<DocRow>[] = [
    {
      key: "title", header: "Title", sort: true, className: "w-full max-w-0 min-w-[240px] max-sm:min-w-0",
      cell: (d) => (
        <div className="flex min-w-0 items-start gap-2.5">
          {d.is_template ? <LayoutTemplate className="mt-0.5 size-4 shrink-0 text-violet-500" /> : <FileText className="mt-0.5 size-4 shrink-0 text-ink-400" />}
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <Link to={scope.to(`/documents/${d.id}`)} className="font-medium text-ink-900 hover:text-brand-700">{d.title}</Link>
              {d.is_template && <Badge tone="purple">Template</Badge>}
              {scope.clientId && !d.client_id && <Badge tone="blue"><Globe className="size-3" />Global</Badge>}
              <ArchivedBadge row={d} />
            </div>
            {d.excerpt && <p className="mt-0.5 truncate text-[12.5px] text-ink-500">{plainExcerpt(d.excerpt)}</p>}
          </div>
        </div>
      ),
    },
    { key: "folder_name", header: "Folder", sort: true, className: hideBelow1400, cell: (d) => (d.folder_name ? <span className="whitespace-nowrap text-ink-700">{d.folder_name}</span> : <span className="text-ink-400">Unfiled</span>) },
    { key: "updated_at", header: "Updated", sort: true, className: phoneHidden, cell: (d) => <ShortAgo ts={d.updated_at} className="text-[12.5px] text-ink-700" /> },
    { key: "author", header: "Author", className: hideBelowXl, cell: (d) => (d.updated_by_name ?? d.created_by_name ? <span className="whitespace-nowrap">{d.updated_by_name ?? d.created_by_name}</span> : dash) },
    {
      key: "actions", header: "", className: "w-10 text-right",
      cell: (d) => canWrite && <RowMenu label={d.title} items={actions.menu(d, () => navigate(scope.to(`/documents/${d.id}?edit=1`)), [], d.title)} />,
    },
  ];

  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => navigate(newPath())}>New article</Button>;
  const filtered = !!list.q || templates || folder !== "all";

  return (
    <>
      <PageHeader
        icon={BookOpen}
        title="Knowledge base"
        subtitle={
          <>
            {scope.clientId ? <ScopeNote /> : (
              <span className="inline-flex items-center gap-1">
                <Globe className="size-3.5" />Global articles
                <HelpTip>Articles that belong to no client: how-tos and standards for every client. A client's own articles are listed when you pick that client.</HelpTip>
              </span>
            )}
            <span>{plural(list.total, "article")}</span>
          </>
        }
        actions={canWrite && (
          <>
            <Button icon={LayoutTemplate} onClick={() => setPicking(true)}>New from template</Button>
            {newButton}
          </>
        )}
      />
      <div className="grid items-start gap-4 lg:grid-cols-[250px_minmax(0,1fr)]">
        <FolderTree
          kind="document"
          query={owner}
          value={folder}
          onChange={setFolder}
          clientId={scope.clientId ?? null}
          canWrite={canWrite}
          allLabel="All articles"
          itemNoun="articles"
        />
        <DataTable
          columns={columns}
          list={list}
          rowHref={(d) => scope.to(`/documents/${d.id}`)}
          searchPlaceholder="Search titles and content…"
          toolbar={
            <>
              <Checkbox checked={templates} onChange={setTemplates} label="Templates only" />
              {scope.clientId && <Checkbox checked={includeGlobal} onChange={setIncludeGlobal} label="Include global articles" />}
              <ArchivedToggle value={archived} onChange={setArchived} />
            </>
          }
          empty={
            <EmptyState icon={BookOpen} title={filtered ? "No articles match" : archived ? "No archived articles" : "No articles yet"} action={!filtered && !archived ? newButton || undefined : undefined}>
              {filtered ? "Try another folder, search, or filter." : archived ? undefined : scope.clientId
                ? "Document how this client's environment works: runbooks, onboarding steps, network notes."
                : "Global articles are how-tos and standards that apply to every client."}
            </EmptyState>
          }
        />
      </div>
      <TemplatePicker open={picking} onClose={() => setPicking(false)} onPick={(id) => navigate(newPath({ template: id }))} />
    </>
  );
}
