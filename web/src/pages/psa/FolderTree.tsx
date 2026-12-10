// Folder tree for the knowledge base (document folders) and the file browser (file folders).
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronRight, Folder, FolderOpen, FolderPlus, Globe, Inbox, Layers, MoreHorizontal, Pencil, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { Button, cx, ErrorNote, Field, Input, Menu, Modal, Select, Spinner, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { api, errorMessage, type List, type Query } from "@/lib/api";
import { useInvalidate } from "@/lib/scope";

export type FolderRow = { id: number; name: string; kind: "document" | "file"; parent_id: number | null; client_id: number | null; client_name: string | null; folder_count: number; item_count: number };
/** "all" = everything, "none" = items without a folder, or a folder id. */
export type FolderSel = "all" | "none" | number;

export function useFolders(kind: "document" | "file", query: Query, enabled = true) {
  return useQuery({
    queryKey: ["folders", kind, query],
    queryFn: () => api.get<List<FolderRow>>("/folders", { ...query, kind, limit: 1000, sort: "name" }),
    enabled,
  });
}

type Node = FolderRow & { children: Node[]; depth: number; path: string };

function buildTree(rows: FolderRow[]): Node[] {
  const byId = new Map<number, Node>(rows.map((r) => [r.id, { ...r, children: [], depth: 0, path: r.name }]));
  const roots: Node[] = [];
  for (const n of byId.values()) {
    const parent = n.parent_id ? byId.get(n.parent_id) : undefined;
    if (parent) parent.children.push(n);
    else roots.push(n);
  }
  const walk = (list: Node[], depth: number, prefix: string) => {
    list.sort((a, b) => a.name.localeCompare(b.name));
    for (const n of list) {
      n.depth = depth;
      n.path = prefix ? `${prefix} / ${n.name}` : n.name;
      walk(n.children, depth + 1, n.path);
    }
  };
  walk(roots, 0, "");
  return roots;
}

function flatten(nodes: Node[]): Node[] {
  return nodes.flatMap((n) => [n, ...flatten(n.children)]);
}

/** Folder dropdown ("Parent / Child" labels) for move dialogs and editors. Only folders owned by `clientId` (null = global). */
export function FolderSelect({ kind, clientId, value, onChange, placeholder = "No folder", className }: {
  kind: "document" | "file"; clientId: number | null; value: number | null | undefined; onChange: (id: number | null) => void; placeholder?: string; className?: string;
}) {
  const { data, isLoading } = useFolders(kind, clientId ? { client_id: clientId } : { global: 1 });
  const options = useMemo(() => flatten(buildTree(data?.items ?? [])), [data]);
  return (
    <Select className={className} value={value ?? ""} onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}>
      <option value="">{isLoading ? "Loading…" : placeholder}</option>
      {options.map((f) => <option key={f.id} value={f.id}>{f.path}</option>)}
    </Select>
  );
}

function NameDialog({ state, onClose, kind, clientId, onDone }: {
  state: { mode: "create"; parent: FolderRow | null } | { mode: "rename"; folder: FolderRow } | null;
  onClose: () => void; kind: "document" | "file"; clientId: number | null; onDone: (f: FolderRow) => void;
}) {
  const { toast } = useFeedback();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (state) {
      setName(state.mode === "rename" ? state.folder.name : "");
      setError(null);
    }
  }, [state]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!state || !name.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const f = state.mode === "rename"
        ? await api.patch<FolderRow>(`/folders/${state.folder.id}`, { name: name.trim() })
        : await api.post<FolderRow>("/folders", { name: name.trim(), kind, parent_id: state.parent?.id ?? null, client_id: clientId });
      toast(state.mode === "rename" ? "Folder renamed" : "Folder created");
      onDone(f);
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={!!state}
      onClose={onClose}
      size="sm"
      title={state?.mode === "rename" ? "Rename folder" : state?.parent ? `New folder in ${state.parent.name}` : "New folder"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="folder-name-form" loading={busy}>{state?.mode === "rename" ? "Rename" : "Create folder"}</Button>
        </>
      }
    >
      <form id="folder-name-form" onSubmit={submit} className="space-y-3">
        <Field label="Folder name" required>
          <Input value={name} onChange={(e) => setName(e.target.value)} required autoFocus maxLength={200} />
        </Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

export function FolderTree({ kind, query, value, onChange, clientId, canWrite, allLabel, noneLabel = "Unfiled", itemNoun, header }: {
  kind: "document" | "file";
  /** Which folders to list: `{client_id}`, `{client_id, include_global: 1}`, or `{global: 1}`. */
  query: Query;
  value: FolderSel;
  onChange: (v: FolderSel) => void;
  /** Owner of new folders (null = global). Folders with another owner are shown read-only. */
  clientId: number | null;
  canWrite: boolean;
  allLabel: string;
  noneLabel?: string;
  /** "documents" or "files", for the delete confirmation. */
  itemNoun: string;
  header?: ReactNode;
}) {
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const qc = useQueryClient();
  const { data, error, isLoading } = useFolders(kind, query);
  const tree = useMemo(() => buildTree(data?.items ?? []), [data]);
  const [closed, setClosed] = useState<Set<number>>(new Set());
  const [dialog, setDialog] = useState<Parameters<typeof NameDialog>[0]["state"]>(null);

  // If the selected folder disappears (deleted here or elsewhere), fall back to "all".
  useEffect(() => {
    if (typeof value === "number" && data && !data.items.some((f) => f.id === value)) onChange("all");
  }, [data, value]); // eslint-disable-line react-hooks/exhaustive-deps

  const refresh = () => invalidate("folders", "list");
  const owned = (f: FolderRow) => (f.client_id ?? null) === clientId;

  const remove = async (f: FolderRow) => {
    const inside = f.item_count + f.folder_count > 0;
    if (!(await confirm({
      title: `Delete folder ${f.name}?`,
      message: inside
        ? `The folder and its subfolders are removed. The ${itemNoun} inside are kept and become unfiled.`
        : "The folder is empty and will be removed.",
      confirmLabel: "Delete folder", danger: true,
    }))) return;
    try {
      await api.del(`/folders/${f.id}`);
      toast("Folder deleted");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const row = (n: Node): ReactNode => {
    const selected = value === n.id;
    const open = !closed.has(n.id);
    const items: MenuItem[] = [
      { label: "New subfolder", icon: FolderPlus, onSelect: () => setDialog({ mode: "create", parent: n }) },
      { label: "Rename", icon: Pencil, onSelect: () => setDialog({ mode: "rename", folder: n }) },
      "separator",
      { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(n) },
    ];
    const Icon = selected ? FolderOpen : Folder;
    return (
      <li key={n.id}>
        <div
          className={cx("group flex items-center rounded-md pr-1 text-[13.5px]", selected ? "bg-brand-50 text-brand-800" : "text-ink-700 hover:bg-ink-100")}
          style={{ paddingLeft: 4 + n.depth * 14 }}
        >
          <button
            type="button"
            aria-label={open ? `Collapse ${n.name}` : `Expand ${n.name}`}
            onClick={() => setClosed((s) => { const next = new Set(s); if (open) next.add(n.id); else next.delete(n.id); return next; })}
            className={cx("flex size-5 shrink-0 items-center justify-center rounded text-ink-400 hover:text-ink-700", n.children.length === 0 && "invisible")}
          >
            <ChevronRight className={cx("size-3.5 transition-transform", open && "rotate-90")} />
          </button>
          <button type="button" onClick={() => onChange(n.id)} aria-current={selected || undefined} className="flex min-w-0 flex-1 items-center gap-1.5 py-1.5 text-left">
            <Icon className={cx("size-4 shrink-0", selected ? "text-brand-600" : "text-amber-500")} />
            <span className={cx("truncate", selected && "font-medium")}>{n.name}</span>
            {!owned(n) && <Tooltip content="Global knowledge base folder"><Globe className="size-3 shrink-0 text-ink-400" /></Tooltip>}
          </button>
          {n.item_count > 0 && <span className={cx("px-1 text-[11.5px] tabular-nums", selected ? "text-brand-700" : "text-ink-400", canWrite && owned(n) && "group-hover:hidden group-focus-within:hidden")}>{n.item_count}</span>}
          {canWrite && owned(n) && (
            <span className="hidden group-focus-within:inline-flex group-hover:inline-flex has-[[data-state=open]]:inline-flex">
              <Menu trigger={<button type="button" aria-label={`Actions for folder ${n.name}`} className="flex size-6 items-center justify-center rounded text-ink-500 hover:bg-ink-200"><MoreHorizontal className="size-4" /></button>} items={items} />
            </span>
          )}
        </div>
        {open && n.children.length > 0 && <ul>{n.children.map(row)}</ul>}
      </li>
    );
  };

  const fixed = (id: "all" | "none", label: string, Icon: typeof Layers) => (
    <li>
      <button
        type="button"
        onClick={() => onChange(id)}
        aria-current={value === id || undefined}
        className={cx("flex w-full items-center gap-1.5 rounded-md py-1.5 pr-2 pl-[26px] text-left text-[13.5px]", value === id ? "bg-brand-50 font-medium text-brand-800" : "text-ink-700 hover:bg-ink-100")}
      >
        <Icon className={cx("size-4 shrink-0", value === id ? "text-brand-600" : "text-ink-400")} />
        <span className="truncate">{label}</span>
      </button>
    </li>
  );

  return (
    <div className="rounded-xl border border-ink-200 bg-white shadow-card">
      <div className="flex items-center justify-between gap-2 border-b border-ink-100 py-2 pr-2 pl-3.5">
        <h3 className="text-[13px] font-semibold tracking-wide text-ink-700 uppercase">Folders</h3>
        {canWrite && <Tooltip content="New folder"><Button size="sm" variant="ghost" icon={FolderPlus} aria-label="New folder" onClick={() => setDialog({ mode: "create", parent: null })} /></Tooltip>}
      </div>
      {header}
      <nav aria-label="Folders" className="max-h-[calc(100vh-260px)] overflow-y-auto p-1.5">
        <ul>
          {fixed("all", allLabel, Layers)}
          {fixed("none", noneLabel, Inbox)}
        </ul>
        <div className="my-1.5 border-t border-ink-100" />
        {isLoading ? (
          <div className="flex justify-center py-6"><Spinner /></div>
        ) : error ? (
          <ErrorNote error={error} className="m-1.5" />
        ) : tree.length === 0 ? (
          <p className="px-3 py-4 text-center text-[12.5px] text-ink-400">{canWrite ? "No folders yet. Create one to organize things." : "No folders."}</p>
        ) : (
          <ul>{tree.map(row)}</ul>
        )}
      </nav>
      <NameDialog state={dialog} onClose={() => setDialog(null)} kind={kind} clientId={clientId} onDone={(f) => {
          if (dialog?.mode === "create") {
            qc.setQueryData<List<FolderRow>>(["folders", kind, query], (old) => (old ? { ...old, items: [...old.items, { ...f, folder_count: 0, item_count: 0 }] } : old));
            onChange(f.id);
          }
          refresh();
        }}
      />
    </div>
  );
}
