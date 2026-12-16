// Device folders with layered policies (docs/api/rmm.md, "Device folders"): the folder tree beside the device list,
// the folder drawer (ordered policies, replace inherited, where new devices land), and moving devices.
import { useQuery } from "@tanstack/react-query";
import {
  ArrowDown, ArrowUp, ChevronDown, ChevronRight, Folder as FolderIcon, FolderInput, FolderPlus, FolderTree as FolderTreeIcon, Globe2, Building2, Layers,
  MoreHorizontal, Plus, Settings2, Trash2, X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState, type DragEvent, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate } from "react-router";
import { Badge, Button, Checkbox, cx, Drawer, ErrorNote, Field, HelpTip, IconButton, Input, Menu, Modal, Select, Switch, useFeedback, type MenuItem } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCan, useInvalidate, useIsAdmin, useMode, useScope } from "@/lib/scope";
import { classLabel, DEVICE_CLASSES, usePolicies } from "@/pages/automation/policy/types";
import { bulkAction } from "./actions";
import type { BulkResult } from "./types";

export type FolderPolicy = { id: number; name: string; device_class: string; enabled: boolean };
export type Folder = {
  id: number; client_id: number | null; client_name: string | null; parent_id: number | null; kind: "global" | "client" | "folder";
  name: string; position: number; replace_inherited: boolean; auto_classes: string[]; policies: FolderPolicy[]; devices: number;
};

export const foldersKey = ["rmm-folders"];

/** The global level and the folders of every client (or one client). `refetchInterval` keeps the device counts
 * current where the tree stays on screen, as new devices enroll and others are approved or removed. */
export function useFolders(clientId?: number | null, enabled = true, refetchInterval?: number) {
  return useQuery({
    queryKey: [...foldersKey, clientId ?? "all"],
    queryFn: () => api.get<List<Folder>>("/rmm/device-folders", clientId ? { client_id: clientId } : {}),
    enabled, staleTime: 15_000, refetchInterval,
  });
}

/** Lookups over a folder list. */
export class FolderIndex {
  byId = new Map<number, Folder>();
  kids = new Map<number, Folder[]>();
  global?: Folder;
  roots: Folder[] = [];
  /** `single`: single company mode, where the global level is every device rather than every client. */
  constructor(items: Folder[], readonly single = false) {
    for (const f of items) {
      this.byId.set(f.id, f);
      if (f.kind === "global") this.global = f;
      else if (f.kind === "client") this.roots.push(f);
      else if (f.parent_id !== null) {
        const list = this.kids.get(f.parent_id) ?? [];
        list.push(f);
        this.kids.set(f.parent_id, list);
      }
    }
    for (const list of this.kids.values()) list.sort((a, b) => a.position - b.position || a.name.localeCompare(b.name));
    this.roots.sort((a, b) => a.name.localeCompare(b.name));
  }
  children(id: number) { return this.kids.get(id) ?? []; }
  root(clientId: number) { return this.roots.find((r) => r.client_id === clientId); }
  /** The levels from the global one down to this folder (weakest first). */
  chain(id: number): Folder[] {
    const out: Folder[] = [];
    let f = this.byId.get(id);
    while (f) {
      out.unshift(f);
      f = f.parent_id !== null ? this.byId.get(f.parent_id) : undefined;
    }
    if (this.global && out[0]?.kind !== "global") out.unshift(this.global);
    return out;
  }
  /** The global level's name: "All clients", or "All devices" in single company mode. */
  get globalName(): string { return this.single ? "All devices" : "All clients"; }
  /** What a level is called in the tree and in pickers. */
  levelName(f: Folder): string { return f.kind === "global" ? this.globalName : f.name; }
  /** "Client › Folder › Subfolder"; the global name for the global level. */
  path(id: number): string {
    const chain = this.chain(id).filter((f) => f.kind !== "global");
    return chain.length ? chain.map((f) => f.name).join(" › ") : this.globalName;
  }
  /** A folder and every folder below it. */
  subtree(id: number): Set<number> {
    const out = new Set<number>([id]);
    for (const c of this.children(id)) for (const x of this.subtree(c.id)) out.add(x);
    return out;
  }
  /** Devices in a folder and all its subfolders. */
  total(id: number): number {
    const f = this.byId.get(id);
    if (!f) return 0;
    if (f.kind === "global") return this.roots.reduce((n, r) => n + this.total(r.id), 0);
    return f.devices + this.children(id).reduce((n, c) => n + this.total(c.id), 0);
  }
  /** A client's folders in tree order, with their depth below the root (for pickers). */
  flat(clientId: number): { folder: Folder; depth: number }[] {
    const root = this.root(clientId);
    if (!root) return [];
    const out: { folder: Folder; depth: number }[] = [];
    const walk = (f: Folder, depth: number) => {
      out.push({ folder: f, depth });
      for (const c of this.children(f.id)) walk(c, depth + 1);
    };
    walk(root, 0);
    return out;
  }
}

const levelIcon = (f: Folder) => (f.kind === "global" ? Globe2 : f.kind === "client" ? Building2 : FolderIcon);

/** Drag data of devices dragged from the device list. */
export const DEVICE_DRAG = "application/x-kajigger-devices";
export type DeviceDrag = { ids: number[]; clients: number[] };
/** Drag data of a folder dragged within the tree (its id). */
const FOLDER_DRAG = "application/x-kajigger-folder";

/** Starts dragging devices: the selected ones when the row dragged is selected, else that one. With more than one,
 * the drag shows "N devices" instead of the one row, so it is clear they all move. */
export function startDeviceDrag(e: DragEvent, ids: number[], clientsOf: Map<number, number>) {
  e.dataTransfer.setData(DEVICE_DRAG, JSON.stringify({ ids, clients: ids.map((id) => clientsOf.get(id) ?? 0) } satisfies DeviceDrag));
  e.dataTransfer.effectAllowed = "move";
  if (ids.length > 1) {
    const ghost = document.createElement("div");
    ghost.textContent = plural(ids.length, "device");
    ghost.className = "fixed -top-96 left-0 rounded-md bg-brand-600 px-2.5 py-1 text-[13px] font-medium text-white shadow-card";
    document.body.appendChild(ghost);
    e.dataTransfer.setDragImage(ghost, 12, 12);
    setTimeout(() => ghost.remove(), 0);
  }
}

// ---------------------------------------------------------------- tree

/** Moves a folder one place up or down among its siblings. */
function useReorderFolder(folders: FolderIndex) {
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  return async (f: Folder, delta: -1 | 1) => {
    const siblings = f.parent_id !== null ? folders.children(f.parent_id) : [];
    const at = siblings.findIndex((x) => x.id === f.id);
    try {
      await api.patch(`/rmm/device-folders/${f.id}`, { position: Math.max(0, at + delta) });
      invalidate("rmm-folders");
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };
}

export const FOLDER_TEMPLATE_PATH = "/admin/settings?tab=device-folders";

// Folders start expanded; the ones a technician collapses stay collapsed for the browser session, so the tree looks
// the same when they come back from a device.
const COLLAPSED_KEY = "kj.folders.collapsed";

function loadCollapsed(): Set<number> {
  try {
    const ids: unknown = JSON.parse(sessionStorage.getItem(COLLAPSED_KEY) ?? "[]");
    return new Set(Array.isArray(ids) ? ids.filter((id): id is number => typeof id === "number") : []);
  } catch {
    return new Set();
  }
}

function saveCollapsed(ids: Set<number>) {
  try {
    sessionStorage.setItem(COLLAPSED_KEY, JSON.stringify([...ids]));
  } catch {
    // Storage is off: collapsing still works until the page is left.
  }
}

export function FolderTree({ folders, selected, onSelect, onDropDevices, onMoveFolder, onOpen, onNewFolder, clientId }: {
  folders: FolderIndex; selected: number | null; onSelect: (id: number | null) => void;
  onDropDevices?: (folder: Folder, drag: DeviceDrag) => void; onOpen: (folder: Folder) => void; onNewFolder?: (parent: Folder) => void;
  /** Moves a folder into another one when it is dropped there; without it folders cannot be dragged. */
  onMoveFolder?: (folder: Folder, into: Folder) => void;
  /** One client's tree only. */ clientId?: number | null;
}) {
  const [collapsed, setCollapsed] = useState<Set<number>>(loadCollapsed);
  const [over, setOver] = useState<number | null>(null);
  const [dragging, setDragging] = useState<Folder | null>(null);
  const opening = useRef<{ id: number; timer: number } | null>(null);
  const reorder = useReorderFolder(folders);
  const isAdmin = useIsAdmin();
  const navigate = useNavigate();
  // The selected folder and its ancestors open, so its subfolders show.
  useEffect(() => {
    if (selected === null) return;
    const chain = folders.chain(selected);
    setCollapsed((c) => {
      if (!chain.some((f) => c.has(f.id))) return c;
      const next = new Set(c);
      for (const f of chain) next.delete(f.id);
      saveCollapsed(next);
      return next;
    });
  }, [selected, folders]);

  const toggle = (id: number) => setCollapsed((c) => {
    const next = new Set(c);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    saveCollapsed(next);
    return next;
  });

  // Something dragged over a collapsed folder opens it after a moment, so a subfolder can take the drop.
  const stopOpening = () => {
    if (opening.current) window.clearTimeout(opening.current.timer);
    opening.current = null;
  };
  useEffect(() => stopOpening, []);
  const openSoon = (f: Folder) => {
    if (!collapsed.has(f.id) || folders.children(f.id).length === 0 || opening.current?.id === f.id) return;
    stopOpening();
    opening.current = {
      id: f.id,
      timer: window.setTimeout(() => {
        opening.current = null;
        setCollapsed((c) => {
          const next = new Set(c);
          next.delete(f.id);
          saveCollapsed(next);
          return next;
        });
      }, 700),
    };
  };

  // A folder moves within its client, and not into itself, a subfolder of its own, or where it already is. Devices go
  // into any folder or client root; the global level holds none.
  const accepts = (f: Folder, types: readonly string[]) => {
    if (f.kind === "global") return false;
    if (types.includes(FOLDER_DRAG)) {
      return !!onMoveFolder && !!dragging && f.client_id === dragging.client_id && f.id !== dragging.parent_id && !folders.subtree(dragging.id).has(f.id);
    }
    return !!onDropDevices && types.includes(DEVICE_DRAG);
  };
  const drop = (f: Folder) => ({
    onDragOver: (e: DragEvent) => {
      const types = [...e.dataTransfer.types];
      if (!types.includes(DEVICE_DRAG) && !types.includes(FOLDER_DRAG)) return;
      openSoon(f);
      if (!accepts(f, types)) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "move";
      setOver(f.id);
    },
    onDragLeave: (e: DragEvent) => {
      if (e.currentTarget.contains(e.relatedTarget as Node | null)) return; // onto a part of the same row
      setOver((o) => (o === f.id ? null : o));
      if (opening.current?.id === f.id) stopOpening();
    },
    onDrop: (e: DragEvent) => {
      setOver(null);
      stopOpening();
      if (e.dataTransfer.types.includes(FOLDER_DRAG)) {
        e.preventDefault();
        const moving = dragging;
        setDragging(null);
        if (moving && onMoveFolder && accepts(f, [FOLDER_DRAG])) onMoveFolder(moving, f);
        return;
      }
      const raw = e.dataTransfer.getData(DEVICE_DRAG);
      if (!raw || !onDropDevices) return;
      e.preventDefault();
      onDropDevices(f, JSON.parse(raw) as DeviceDrag);
    },
  });
  const drag = (f: Folder) => (onMoveFolder && f.kind === "folder" ? {
    draggable: true,
    onDragStart: (e: DragEvent) => {
      e.dataTransfer.setData(FOLDER_DRAG, String(f.id));
      e.dataTransfer.effectAllowed = "move";
      setDragging(f);
    },
    onDragEnd: () => {
      setDragging(null);
      setOver(null);
      stopOpening();
    },
  } : {});

  const node = (f: Folder, depth: number): ReactNode => {
    const kids = folders.children(f.id);
    // A client without subfolders gets no arrow, like an empty folder.
    const expandable = kids.length > 0;
    const isOpen = !collapsed.has(f.id) || (f.kind === "client" && !!clientId);
    const Icon = levelIcon(f);
    // With one client in scope and no folder chosen, the list shows that client's devices, so its root is the active level.
    const active = selected === null ? (clientId ? f.kind === "client" : f.kind === "global") : selected === f.id;
    // Editing folders (new, reorder) is offered where onNewFolder is, which the page passes only with automation.edit.
    const siblings = f.kind === "folder" && f.parent_id !== null ? folders.children(f.parent_id) : [];
    const at = siblings.findIndex((x) => x.id === f.id);
    const menu: MenuItem[] = [
      { label: "Policies and settings…", icon: Settings2, onSelect: () => onOpen(f) },
      ...(onNewFolder && f.kind !== "global" ? [{ label: "New subfolder…", icon: FolderPlus, onSelect: () => onNewFolder(f) } as MenuItem] : []),
      ...(onNewFolder && siblings.length > 1 ? [
        { label: "Move up", icon: ArrowUp, disabled: at <= 0, onSelect: () => void reorder(f, -1) } as MenuItem,
        { label: "Move down", icon: ArrowDown, disabled: at >= siblings.length - 1, onSelect: () => void reorder(f, 1) } as MenuItem,
      ] : []),
      ...(isAdmin && !folders.single && f.kind === "global" ? [{ label: "Folders for new clients…", icon: FolderTreeIcon, onSelect: () => navigate(FOLDER_TEMPLATE_PATH) } as MenuItem] : []),
    ];
    return (
      <li key={f.id}>
        <div
          {...drop(f)}
          {...drag(f)}
          className={cx(
            "group flex items-center gap-1 rounded-md pr-1 text-[13px]",
            active ? "bg-brand-50 text-brand-800" : "text-ink-700 hover:bg-ink-50",
            over === f.id && "ring-2 ring-brand-400 ring-inset",
            dragging?.id === f.id && "opacity-50",
          )}
          style={{ paddingLeft: 4 + depth * 14 }}
        >
          <button
            type="button" aria-label={isOpen ? "Collapse" : "Expand"} onClick={() => toggle(f.id)}
            className={cx("grid size-5 shrink-0 place-items-center rounded text-ink-400 hover:text-ink-700", !expandable && "invisible")}
          >
            {isOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
          </button>
          <button type="button" onClick={() => onSelect(f.kind === "global" ? null : f.id)} className="flex min-w-0 flex-1 items-center gap-1.5 py-1.5 text-left">
            <Icon className={cx("size-4 shrink-0", active ? "text-brand-600" : "text-ink-400")} />
            <span title={folders.levelName(f)} className={cx("truncate", (active || f.kind !== "folder") && "font-medium")}>{folders.levelName(f)}</span>
            {f.policies.length > 0 && (
              <span title={plural(f.policies.length, "policy", "policies")} className="inline-flex shrink-0 items-center gap-0.5 text-[11px] text-ink-400">
                <Layers className="size-3" />{f.policies.length}
              </span>
            )}
          </button>
          <span className="shrink-0 text-[11.5px] text-ink-400 tabular-nums">{folders.total(f.id) || ""}</span>
          <span className="opacity-0 group-hover:opacity-100 focus-within:opacity-100">
            <Menu align="start" trigger={<IconButton size="sm" label={`${f.name} options`} icon={MoreHorizontal} />} items={menu} />
          </span>
        </div>
        {expandable && isOpen && kids.length > 0 && <ul>{kids.map((k) => node(k, depth + 1))}</ul>}
      </li>
    );
  };

  const roots = clientId ? folders.roots.filter((r) => r.client_id === clientId) : folders.roots;
  return (
    <ul className="space-y-px">
      {folders.global && node(folders.global, 0)}
      {roots.map((r) => node(r, clientId ? 0 : 1))}
    </ul>
  );
}

// ---------------------------------------------------------------- policy list editor (folders and the template)

/** An ordered list of policies: the first one wins over those below it. */
export function PolicyListEditor({ value, onChange, disabled }: { value: number[]; onChange: (ids: number[]) => void; disabled?: boolean }) {
  const policies = usePolicies();
  const scope = useScope();
  const [pick, setPick] = useState("");
  const byId = new Map((policies.data?.items ?? []).map((p) => [p.id, p]));
  const move = (i: number, d: number) => {
    const next = [...value];
    [next[i], next[i + d]] = [next[i + d], next[i]];
    onChange(next);
  };
  const options = (policies.data?.items ?? []).filter((p) => !value.includes(p.id));
  return (
    <div>
      {value.length === 0 ? (
        <p className="rounded-md border border-dashed border-ink-200 px-3 py-2.5 text-[13px] text-ink-500">No policies at this level.</p>
      ) : (
        <ol className="divide-y divide-ink-100 rounded-md border border-ink-200">
          {value.map((id, i) => {
            const p = byId.get(id);
            return (
              <li key={id} className="flex items-center gap-2 px-2.5 py-1.5 text-[13px]">
                <span className="w-5 shrink-0 text-right text-[12px] text-ink-400 tabular-nums">{i + 1}</span>
                <div className="min-w-0 flex-1">
                  <Link to={scope.to(`/policies/${id}`)} className="truncate font-medium text-brand-700 hover:underline">{p?.name ?? `Policy ${id}`}</Link>
                  <div className="flex flex-wrap items-center gap-1.5 text-[12px] text-ink-500">
                    {p ? classLabel(p.device_class) : ""}
                    {p && !p.enabled && <Badge tone="yellow">Disabled</Badge>}
                  </div>
                </div>
                {!disabled && (
                  <span className="flex shrink-0 items-center">
                    <IconButton size="sm" label="Move up" icon={ArrowUp} disabled={i === 0} onClick={() => move(i, -1)} />
                    <IconButton size="sm" label="Move down" icon={ArrowDown} disabled={i === value.length - 1} onClick={() => move(i, 1)} />
                    <IconButton size="sm" label="Remove" icon={X} onClick={() => onChange(value.filter((v) => v !== id))} />
                  </span>
                )}
              </li>
            );
          })}
        </ol>
      )}
      {!disabled && (
        <div className="mt-2 flex gap-2">
          <Select aria-label="Add a policy" value={pick} onChange={(e) => setPick(e.target.value)} className="min-w-0 flex-1">
            <option value="">Add a policy…</option>
            {options.map((p) => <option key={p.id} value={p.id}>{p.name} ({classLabel(p.device_class)}){p.enabled ? "" : " (disabled)"}</option>)}
          </Select>
          <Button icon={Plus} disabled={!pick} onClick={() => { onChange([...value, Number(pick)]); setPick(""); }}>Add</Button>
        </div>
      )}
    </div>
  );
}

/** Device classes that land in a folder when they enroll. */
export function AutoClassPicker({ value, onChange, disabled }: { value: string[]; onChange: (v: string[]) => void; disabled?: boolean }) {
  return (
    <div className="grid gap-1.5 sm:grid-cols-2">
      {DEVICE_CLASSES.filter((c) => c.value !== "all").map((c) => (
        <Checkbox key={c.value} disabled={disabled} checked={value.includes(c.value)} label={c.plural}
          onChange={(on) => onChange(on ? [...value, c.value] : value.filter((v) => v !== c.value))} />
      ))}
    </div>
  );
}

export const REPLACE_HINT = "Devices that get at least one policy from this level ignore the policies of the levels above it.";
/** How the policies of one level combine, for help tips next to a level's policy list. */
export const POLICY_ORDER_HELP = "Applied in order: the first policy wins over those below it, and this level wins over the levels above. A policy applies only to devices of its class, and disabled policies are skipped.";
export const AUTO_CLASSES_HELP = "New devices of the checked classes enroll into this folder. The deepest matching folder wins; an installer made for a folder puts its devices there first. Devices already enrolled never move on their own.";

// ---------------------------------------------------------------- folder drawer

export function FolderDrawer({ folder, folders, onClose, onNewFolder }: {
  folder: Folder | null; folders: FolderIndex; onClose: () => void; onNewFolder?: (parent: Folder) => void;
}) {
  const canEdit = useCan("automation.edit");
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const scope = useScope();
  const [name, setName] = useState("");
  const [parent, setParent] = useState("");
  const [ids, setIds] = useState<number[]>([]);
  const [replace, setReplace] = useState(false);
  const [classes, setClasses] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!folder) return;
    setName(folder.name); setParent(String(folder.parent_id ?? "")); setIds(folder.policies.map((p) => p.id)); setReplace(folder.replace_inherited); setClasses(folder.auto_classes ?? []); setError(null);
  }, [folder]);
  if (!folder) return <Drawer open={false} onClose={onClose} title=""><span /></Drawer>;

  const isFolder = folder.kind === "folder";
  const moved = isFolder && parent !== String(folder.parent_id ?? "");
  const dirty = (isFolder && name.trim() !== folder.name) || moved || JSON.stringify(ids) !== JSON.stringify(folder.policies.map((p) => p.id))
    || (folder.kind !== "global" && replace !== folder.replace_inherited) || (isFolder && JSON.stringify([...classes].sort()) !== JSON.stringify([...(folder.auto_classes ?? [])].sort()));
  // The levels above, strongest first, and which of them a "replace inherited" level hides.
  const above = folders.chain(folder.id).slice(0, -1).reverse();

  const save = async (e?: FormEvent) => {
    e?.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body: Record<string, unknown> = { policy_ids: ids };
      if (isFolder && name.trim() !== folder.name) body.name = name.trim();
      if (moved) body.parent_id = Number(parent);
      if (folder.kind !== "global") body.replace_inherited = replace;
      if (isFolder) body.auto_classes = classes;
      await api.patch(`/rmm/device-folders/${folder.id}`, body);
      toast(`${folder.kind === "global" ? `Policies for ${folders.globalName.toLowerCase()}` : folders.path(folder.id)} saved`);
      invalidate("rmm-", "list");
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const remove = async () => {
    const n = folder.devices;
    if (!(await confirm({
      title: `Delete ${folder.name}?`, danger: true, confirmLabel: "Delete folder",
      message: n ? `Its ${plural(n, "device")} move up to ${folders.path(folder.parent_id!)} and get that folder's policies.` : "The folder is empty.",
    }))) return;
    try {
      await api.del(`/rmm/device-folders/${folder.id}`);
      toast(`${folder.name} deleted`);
      invalidate("rmm-", "list");
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    }
  };

  return (
    <Drawer
      open
      onClose={onClose}
      width="max-w-xl"
      title={folder.kind === "global" ? `Policies for ${folders.globalName.toLowerCase()}` : folders.path(folder.id)}
      subtitle={folder.kind === "global"
        ? `The weakest level: ${folders.single ? "the folders below" : "every client's folders"} override it.`
        : `${plural(folders.total(folder.id), "device")} here and in subfolders`}
      footer={
        <>
          {isFolder && canEdit && <Button variant="ghost" icon={Trash2} className="mr-auto text-red-700" onClick={() => void remove()}>Delete folder</Button>}
          <Button onClick={onClose}>{dirty ? "Cancel" : "Close"}</Button>
          {canEdit && <Button variant="primary" loading={busy} disabled={!dirty || (isFolder && !name.trim())} onClick={() => void save()}>Save</Button>}
        </>
      }
    >
      <form onSubmit={save} className="space-y-5">
        {isFolder && (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Name"><Input value={name} disabled={!canEdit} onChange={(e) => setName(e.target.value)} maxLength={100} /></Field>
            <Field label="Inside" help="Moving a folder moves its devices and subfolders with it. They then get the policies of the new place.">
              <FolderSelect folders={folders} clientId={folder.client_id!} value={parent} onChange={setParent} disabled={!canEdit} exclude={folders.subtree(folder.id)} />
            </Field>
          </div>
        )}
        <section>
          <h3 className="mb-2 flex items-center gap-1 text-[13px] font-semibold text-ink-900">Policies at this level<HelpTip>{POLICY_ORDER_HELP}</HelpTip></h3>
          <PolicyListEditor value={ids} onChange={setIds} disabled={!canEdit} />
        </section>
        {folder.kind !== "global" && <Switch checked={replace} disabled={!canEdit} onChange={setReplace} label="Replace inherited policies" help={REPLACE_HINT} />}
        {isFolder && (
          <section>
            <h3 className="mb-2 flex items-center gap-1 text-[13px] font-semibold text-ink-900">New devices land here<HelpTip>{AUTO_CLASSES_HELP}</HelpTip></h3>
            <AutoClassPicker value={classes} onChange={setClasses} disabled={!canEdit} />
          </section>
        )}
        {above.length > 0 && (
          <section>
            <h3 className="flex items-center gap-1 text-[13px] font-semibold text-ink-900">
              Inherited from above
              <HelpTip>The levels above this one, strongest first. They are weaker than this level: where both set the same thing, this level wins.</HelpTip>
            </h3>
            <p className="mb-2 text-[12.5px] text-ink-500">{replace && ids.length > 0 ? "Replaced for devices that get a policy at this level." : null}</p>
            <ul className="space-y-2">
              {above.map((l) => {
                const Icon = levelIcon(l);
                return (
                  <li key={l.id} className="rounded-md border border-ink-200 px-3 py-2 text-[13px]">
                    <div className="flex items-center gap-1.5 font-medium text-ink-800">
                      <Icon className="size-4 text-ink-400" />{folders.path(l.id)}
                      {l.replace_inherited && l.kind !== "global" && <Badge>Replaces inherited</Badge>}
                    </div>
                    {l.policies.length === 0 ? <p className="mt-1 text-ink-400">No policies</p> : (
                      <ol className="mt-1 list-inside list-decimal text-ink-700">
                        {l.policies.map((p) => (
                          <li key={p.id}>
                            <Link to={scope.to(`/policies/${p.id}`)} className="text-brand-700 hover:underline">{p.name}</Link>
                            <span className="text-ink-500"> · {classLabel(p.device_class)}{p.enabled ? "" : " · disabled"}</span>
                          </li>
                        ))}
                      </ol>
                    )}
                  </li>
                );
              })}
            </ul>
          </section>
        )}
        {folder.kind !== "global" && onNewFolder && canEdit && <Button icon={FolderPlus} onClick={() => onNewFolder(folder)}>New subfolder</Button>}
        <ErrorNote error={error} />
      </form>
    </Drawer>
  );
}

export function NewFolderDialog({ parent, folders, onClose, onCreated }: { parent: Folder | null; folders: FolderIndex; onClose: () => void; onCreated?: (id: number) => void }) {
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (parent) { setName(""); setError(null); } }, [parent]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!parent) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ id: number }>("/rmm/device-folders", { parent_id: parent.id, name: name.trim() });
      toast(`${name.trim()} created`);
      invalidate("rmm-folders");
      onCreated?.(res.id);
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={!!parent} onClose={onClose} size="sm" title="New folder" description={parent ? `In ${folders.path(parent.id)}` : undefined}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" type="submit" form="new-folder" loading={busy} disabled={!name.trim()}>Create</Button></>}>
      <form id="new-folder" onSubmit={submit} className="space-y-3">
        <Field label="Name" required><Input required autoFocus maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder="Remote" /></Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

// ---------------------------------------------------------------- moving devices

/** Picks a folder of one client: its root and folders, indented. */
export function FolderSelect({ folders, clientId, value, onChange, allowEmpty, emptyLabel, disabled, exclude }: {
  folders: FolderIndex; clientId: number; value: string; onChange: (v: string) => void; allowEmpty?: boolean; emptyLabel?: string; disabled?: boolean;
  /** Folders not to offer (a folder and its subfolders, when choosing where to move it). */ exclude?: Set<number>;
}) {
  return (
    <Select value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}>
      {allowEmpty && <option value="">{emptyLabel ?? "None"}</option>}
      {folders.flat(clientId).filter(({ folder }) => !exclude?.has(folder.id)).map(({ folder, depth }) => (
        <option key={folder.id} value={folder.id}>{"\u00a0\u00a0\u00a0".repeat(depth)}{depth === 0 ? `${folder.name} (${folders.single ? "top level" : "client root"})` : folder.name}</option>
      ))}
    </Select>
  );
}

export function MoveToFolderDialog({ open, onClose, targets, clientsOf, onDone }: {
  open: boolean; onClose: () => void; targets: { ids: number[]; label: string }; /** Client per selected device id. */ clientsOf: Map<number, number>;
  onDone: (res: BulkResult) => void;
}) {
  const list = useFolders(null, open);
  const { single } = useMode();
  const folders = useMemo(() => new FolderIndex(list.data?.items ?? [], single), [list.data, single]);
  const clients = [...new Set(targets.ids.map((id) => clientsOf.get(id)).filter((c): c is number => c !== undefined))];
  const [client, setClient] = useState<number | null>(null);
  const [folder, setFolder] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (open) { setClient(clients[0] ?? null); setFolder(""); setError(null); } }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const moving = targets.ids.filter((id) => clientsOf.get(id) === client);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await bulkAction(moving, "move_folder", { folder_id: Number(folder) });
      const skipped = targets.ids.filter((id) => !moving.includes(id)).map((id) => ({ device_id: id, error: "Skipped: the device belongs to another client." }));
      onDone({ done: res.done, failed: [...(res.failed ?? []), ...skipped] });
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} size="sm" title="Move to folder" description={`Target: ${targets.label}`}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={!folder || moving.length === 0} onClick={() => void submit()}>Move</Button></>}>
      <div className="space-y-3.5">
        {clients.length > 1 && (
          <Field label="Client" hint="Folders belong to one client. Devices of other clients are skipped.">
            <Select value={client ?? ""} onChange={(e) => { setClient(Number(e.target.value)); setFolder(""); }}>
              {clients.map((c) => <option key={c} value={c}>{folders.root(c)?.name ?? `Client ${c}`}</option>)}
            </Select>
          </Field>
        )}
        {client !== null && (
          <Field label="Folder" hint="The devices get the policies of the folder and the levels above it.">
            <FolderSelect folders={folders} clientId={client} value={folder} onChange={setFolder} allowEmpty emptyLabel="Choose a folder…" />
          </Field>
        )}
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

/** Moves a dragged folder into another one once the technician confirms: its devices then get the policies of the
 * new place. Undefined without automation.edit, so the tree does not offer dragging folders. */
export function useMoveFolder(folders: FolderIndex) {
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const canEdit = useCan("automation.edit");
  if (!canEdit) return undefined;
  return async (f: Folder, into: Folder) => {
    const where = folders.path(into.id);
    const n = folders.total(f.id);
    const subs = folders.subtree(f.id).size - 1;
    const what = [n ? plural(n, "device") : "", subs ? plural(subs, "subfolder") : ""].filter(Boolean).join(" and ");
    const message = !what ? "The folder is empty."
      : `It takes its ${what} along.${n ? ` ${n === 1 ? "The device then gets" : "The devices then get"} the policies of ${where} and the levels above it.` : ""}`;
    if (!(await confirm({ title: `Move ${f.name} into ${where}?`, message, confirmLabel: "Move folder" }))) return;
    try {
      await api.patch(`/rmm/device-folders/${f.id}`, { parent_id: into.id });
      toast(`${f.name} moved into ${where}`);
      invalidate("rmm-", "list");
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };
}

/** Moves dragged devices into a folder through the bulk action. */
export function useDropDevices(onResult: (title: string, res: BulkResult) => void) {
  const { toast } = useFeedback();
  const canMove = useCan("devices.manage");
  if (!canMove) return undefined;
  return async (folder: Folder, drag: DeviceDrag) => {
    const ids = drag.ids.filter((_, i) => drag.clients[i] === folder.client_id);
    if (ids.length === 0) {
      toast("Those devices belong to another client", "error");
      return;
    }
    try {
      const res = await bulkAction(ids, "move_folder", { folder_id: folder.id });
      const skipped = drag.ids.filter((id) => !ids.includes(id)).map((id) => ({ device_id: id, error: "Skipped: the device belongs to another client." }));
      onResult(`Move to ${folder.name}`, { done: res.done, failed: [...(res.failed ?? []), ...skipped] });
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };
}

export { FolderInput as MoveIcon };
