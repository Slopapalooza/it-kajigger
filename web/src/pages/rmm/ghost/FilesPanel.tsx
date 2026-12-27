// Files panel: the device's local drives as SYSTEM sees them (agent protocol 11.4), so it works with nobody signed in.
// A link shows its target and is opened only on a click; credential stores are listed, never read; every change
// carries what the technician saw, and the agent changes an item only if that still holds. Items can be selected
// together, copied or cut and pasted elsewhere on the device, and text files open in an editor.
import { useQueryClient } from "@tanstack/react-query";
import {
  ArrowDown, ArrowUp, ChartPie, ChevronDown, ChevronRight, ClipboardPaste, Cloud, Copy, Download, File as FileIcon, FilePlus, FileText, Fingerprint, Folder, FolderPlus, FolderUp,
  HardDrive, Info, Link2, Lock, Pencil, RefreshCcw, Ruler, Scissors, ShieldCheck, Trash2, TriangleAlert, Upload, UserX, X,
} from "lucide-react";
import { useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { useSearchParams } from "react-router";
import { Badge, Button, Card, cx, DL, Drawer, EmptyState, ErrorNote, Input, Loading, Menu, Meter, Modal, Tooltip, useDebounced, useFeedback, type MenuItem, type Tone } from "@/components/ui";
import { SearchInput } from "@/components/table";
import { ApiError, errorMessage } from "@/lib/api";
import { copyText } from "@/lib/clipboard";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { ghostCall, useGhostRead, type Workspace } from "./api";
import { ReadOnlyBadge } from "./parts";
import { ChangeDialog, outcomeMessage, type ChangeRequest } from "./ChangeDialog";
import { setClip, useClip, type Clip } from "./files/clipboard";
import {
  counted, downloadFile, driveFacts, driveName, expectOf, linkWords, MAX_BYTES, seen, uploadFile, type Drives, type FileItem, type FileLink, type Summary,
} from "./files/common";
import { DeleteDialog } from "./files/DeleteDialog";
import { JobsStrip, useFileJobs } from "./files/jobs";
import { NewItemDialog } from "./files/NewItemDialog";
import { PasteDialog } from "./files/PasteDialog";
import { ProfileLine, RemoveProfileDialog } from "./files/profiles";
import { isTextName } from "./files/text";
import { MAX_TEXT_BYTES, TextEditor } from "./files/TextEditor";

type Listing = { path: string; parent: string | null; protected: string | null; items: FileItem[]; total: number; offset: number; truncated: boolean };
type Version = {
  file_version?: string; product_version?: string; company?: string; description?: string; product?: string; original_name?: string; copyright?: string;
  file_version_text?: string; product_version_text?: string;
};
type Signature = {
  state: "valid" | "unsigned" | "untrusted" | "modified" | "distrusted" | "expired" | "invalid" | "not_checked";
  source?: "embedded" | "catalog"; subject?: string | null; issuer?: string | null; thumbprint?: string | null; timestamp?: string | null; why?: string;
};
type Properties = {
  path: string; name: string; kind: FileItem["kind"]; size: number | null; created: string | null; modified: string | null; accessed: string | null;
  attributes: string[]; cloud_only: boolean; links: number; owner: string | null; protected: string | null; link: FileLink | null;
  version: Version | null; signature: Signature | null; content: string | null;
};
type Sort = "name" | "size" | "modified" | "type";
type Selection = Map<string, FileItem>;

const PAGE = 200;

const signatureWords: Record<Signature["state"], [string, Tone]> = {
  valid: ["Signed", "green"], unsigned: ["Not signed", "gray"], untrusted: ["Signed by an untrusted publisher", "red"], modified: ["Changed since it was signed", "red"],
  distrusted: ["Publisher is distrusted", "red"], expired: ["Signature expired", "yellow"], invalid: ["Signature is not valid", "red"], not_checked: ["Not checked", "gray"],
};

const typeOf = (it: FileItem) =>
  it.link ? linkWords[it.link.type] : it.folder ? "Folder" : it.name.includes(".") ? `${it.name.split(".").pop()!.toUpperCase()} file` : "File";

/** A file whose content may be read: not a credential store, not only in the cloud. */
const readable = (it: FileItem) => it.kind === "file" && !it.protected && !it.cloud_only;
/** What can go on the clipboard to copy: not links (never copied), not credential stores, not cloud-only files. */
const copyable = (it: FileItem) => !it.protected && !it.link && !(it.kind === "file" && it.cloud_only);

export default function FilesPanel({ ws }: { ws: Workspace }) {
  const [sp, setSp] = useSearchParams();
  const path = sp.get("path") || null;
  const go = (p: string | null) => setSp(p ? { panel: "files", path: p } : { panel: "files" });
  const space = ws.files_scan_supported === false ? undefined : (p: string) => setSp({ panel: "space", path: p });
  const canChange = ws.write.includes("files");
  // Copies, moves, whole-folder deletes, and folder sizes need an agent with them (ghost_files_tree).
  const tree = ws.files_tree_supported !== false;
  // Offline, nobody knows what the agent can do; the change itself then says that the device is offline.
  const canMakeFolder = ws.files_create_supported !== false || !ws.online;
  const newer = " (needs a newer agent)";
  const [transfers, setTransfers] = useState<Transfer[]>([]);
  const [shown, setShown] = useState<FileItem | null>(null);
  const [change, setChange] = useState<ChangeRequest | null>(null);
  const [renaming, setRenaming] = useState<FileItem | null>(null);
  const [uploading, setUploading] = useState(false);
  const [creating, setCreating] = useState<"file" | "folder" | null>(null);
  const [editing, setEditing] = useState<FileItem | null>(null);
  const [deleting, setDeleting] = useState<FileItem[] | null>(null);
  const [removing, setRemoving] = useState<FileItem | null>(null);
  const [pasting, setPasting] = useState(false);
  const [working, setWorking] = useState(0);
  const [selected, setSelected] = useState<Selection>(new Map());
  const clip = useClip(ws.id);
  const jobs = useFileJobs(ws.id, working > 0, tree);
  const { toast } = useFeedback();
  useEffect(() => setSelected(new Map()), [path]);

  if (ws.files_supported === false && ws.online) {
    return (
      <div>
        <h2 className="mb-3.5 text-xl font-semibold">Files</h2>
        <EmptyState icon={HardDrive} title="This device's agent has no Files panel yet">The Files panel needs agent 0.1.32 or later. It appears here once the device updates.</EmptyState>
      </div>
    );
  }

  const onWorking = (on: boolean) => setWorking((n) => Math.max(0, n + (on ? 1 : -1)));
  const download = (it: FileItem) => {
    const id = `${Date.now()}-${Math.random()}`;
    const update = (t: Partial<Transfer>) => setTransfers((all) => all.map((x) => (x.id === id ? { ...x, ...t } : x)));
    setTransfers((all) => [{ id, name: it.name, up: false, size: it.size ?? 0, done: 0, state: "running" }, ...all.slice(0, 7)]);
    void downloadFile(ws, it.path, (done, size) => update({ done, size })).then(
      () => update({ state: "done" }),
      (e) => {
        update({ state: "failed", error: errorMessage(e) });
        toast(`${it.name}: ${errorMessage(e)}`, "error");
      },
    );
  };
  const open = (it: FileItem) => {
    if (it.link) {
      if (it.link.follow) go(it.link.follow);
      else toast(`This link is not followed: ${it.link.why_not ?? "its target cannot be opened here"}`, "info");
    } else if (it.folder) go(it.path);
    else if (readable(it) && isTextName(it.name) && (it.size ?? 0) <= MAX_TEXT_BYTES) setEditing(it);
    else setShown(it);
  };
  const toClipboard = (mode: Clip["mode"], items: FileItem[]) => {
    if (!tree) return;
    const fit = items.filter((it) => (mode === "copy" ? copyable(it) : !it.protected));
    if (!fit.length || !path) return;
    setClip(ws.id, { mode, from: path, items: fit });
    const left = items.length - fit.length;
    toast(`${counted(fit.length, "item")} ${mode === "copy" ? "copied" : "cut"}. Open a folder and paste.${left ? ` ${counted(left, "item")} left out (links, protected or cloud-only items).` : ""}`, "info");
  };
  const remove = (items: FileItem[]) => {
    const only = items[0];
    if (items.length === 1 && only && (only.kind !== "folder" || !tree)) setChange(deleteChange(only));
    else if (tree) setDeleting(items);
  };
  const actions = (it: FileItem): MenuItem[] => [
    ...(it.link ? [{ label: it.link.follow ? "Open the target" : "Target cannot be opened", icon: Link2, disabled: !it.link.follow, onSelect: () => open(it) }] : []),
    ...(it.kind === "file" ? [{ label: canChange ? "Open in the text editor" : "View as text", icon: FileText, disabled: !readable(it), onSelect: () => setEditing(it) }] : []),
    { label: "Properties", icon: Info, onSelect: () => setShown(it) },
    ...(it.kind === "file" ? [{ label: "Download", icon: Download, disabled: !readable(it), onSelect: () => download(it) }] : []),
    "separator" as const,
    { label: tree ? "Copy" : `Copy${newer}`, icon: Copy, disabled: !tree || !copyable(it), onSelect: () => toClipboard("copy", [it]) },
    ...(canChange ? [
      { label: tree ? "Cut" : `Cut${newer}`, icon: Scissors, disabled: !tree || !!it.protected, onSelect: () => toClipboard("cut", [it]) },
      { label: "Rename", icon: Pencil, disabled: !!it.protected, onSelect: () => setRenaming(it) },
      it.profile ? { label: "Remove profile…", icon: UserX, danger: !it.profile.why, disabled: !!it.profile.why, onSelect: () => setRemoving(it) } :
      { label: it.link ? "Delete the link" : it.folder ? (tree ? "Delete the folder…" : "Delete the empty folder") : "Delete", icon: Trash2, danger: true, disabled: !!it.protected, onSelect: () => remove([it]) },
    ] : []),
  ];
  const items = [...selected.values()];
  const keys = (e: KeyboardEvent<HTMLDivElement>) => {
    const t = e.target as HTMLElement;
    if (t.closest("input:not([type=checkbox]), textarea, select, .cm-editor, [role=dialog], [role=menu]")) return;
    const mod = e.ctrlKey || e.metaKey;
    if (mod && e.key.toLowerCase() === "c" && items.length) { e.preventDefault(); toClipboard("copy", items); }
    else if (mod && e.key.toLowerCase() === "x" && items.length && canChange) { e.preventDefault(); toClipboard("cut", items); }
    else if (mod && e.key.toLowerCase() === "v" && clip && canChange && path && tree) { e.preventDefault(); setPasting(true); }
    else if (e.key === "Delete" && items.length && canChange && (tree || items.length === 1)) { e.preventDefault(); remove(items); }
    else if (e.key === "Escape" && items.length) setSelected(new Map());
  };

  return (
    <div onKeyDown={keys}>
      <div className="mb-3.5 flex flex-wrap items-start justify-between gap-3">
        <h2 className="flex items-center gap-2 text-xl font-semibold">Files{!canChange && <ReadOnlyBadge />}</h2>
      </div>
      <Card pad={false} className="overflow-hidden">
        <PathBar path={path} onGo={go} />
        {path ? (
          <FolderView ws={ws} path={path} onGo={go} onOpen={open} actions={actions} onUpload={canChange ? () => setUploading(true) : undefined} onNew={canChange ? setCreating : undefined} canMakeFolder={canMakeFolder} onSpace={space}
            onRemoveProfile={canChange ? setRemoving : undefined} selected={selected} onSelected={setSelected} clip={tree ? clip : null} canChange={canChange} onPaste={() => setPasting(true)}
            selectionBar={items.length > 0 && (
              <div className="flex min-h-[53px] flex-wrap items-center gap-2 border-b border-brand-100 bg-brand-50/60 px-3 py-2.5 text-[13px]">
                <span className="font-medium text-ink-800">{counted(items.length, "item")} selected</span>
                {!tree && <span className="text-xs text-ink-500">Copy, cut, and deleting several items or whole folders need a newer agent on this device.</span>}
                <Button size="sm" icon={Copy} disabled={!tree || !items.some(copyable)} onClick={() => toClipboard("copy", items)}>Copy</Button>
                {canChange && <Button size="sm" icon={Scissors} disabled={!tree || items.every((it) => it.protected)} onClick={() => toClipboard("cut", items)}>Cut</Button>}
                <Button size="sm" icon={Download} disabled={!items.some(readable)} onClick={() => items.filter(readable).forEach(download)}>Download files</Button>
                {canChange && <Button size="sm" variant="danger" icon={Trash2} disabled={!tree && items.length > 1} onClick={() => remove(items)}>Delete…</Button>}
                <Button size="sm" variant="ghost" icon={X} className="ml-auto" onClick={() => setSelected(new Map())}>Clear</Button>
              </div>
            )} />
        ) : (
          <DrivesView ws={ws} onGo={go} onSpace={space} />
        )}
        <JobsStrip workspaceId={ws.id} jobs={jobs.data ?? []} />
        {transfers.length > 0 && <Transfers list={transfers} onClear={() => setTransfers((all) => all.filter((t) => t.state === "running"))} />}
      </Card>
      {shown && <PropertiesDrawer ws={ws} item={shown} canSize={tree} onClose={() => setShown(null)} onDownload={download} onEdit={(it) => { setShown(null); setEditing(it); }} />}
      {renaming && <RenameDialog ws={ws} item={renaming} onClose={() => setRenaming(null)} />}
      {uploading && path && <UploadDialog ws={ws} folder={path} onClose={() => setUploading(false)} />}
      {creating && path && <NewItemDialog ws={ws} folder={path} kind={creating} onClose={() => setCreating(null)} onCreated={(it) => { if (!it.folder) setEditing(it); }} />}
      {editing && <TextEditor ws={ws} item={editing} canEdit={canChange} onClose={() => setEditing(null)} onDownload={download} />}
      {deleting && <DeleteDialog ws={ws} items={deleting} jobs={jobs.data ?? []} onWorking={onWorking} onClose={() => { setDeleting(null); setSelected(new Map()); }} />}
      {removing && <RemoveProfileDialog ws={ws} it={removing} jobs={jobs.data ?? []} onWorking={onWorking} onClose={() => setRemoving(null)} />}
      {pasting && clip && path && <PasteDialog ws={ws} clip={clip} folder={path} jobs={jobs.data ?? []} onWorking={onWorking} onClose={() => setPasting(false)} />}
      <ChangeDialog workspace={ws} request={change} onClose={() => setChange(null)} onDone={() => setSelected(new Map())} />
    </div>
  );
}

function deleteChange(it: FileItem): ChangeRequest {
  const what = it.link ? `the ${linkWords[it.link.type].toLowerCase()} ${it.name}` : it.name;
  return {
    title: `Delete ${it.name}?`, danger: true, confirmLabel: "Delete", operation: "files.delete", params: { path: it.path }, expect: expectOf(it),
    impact: it.link
      ? <>Deletes {what} itself. What it points to ({it.link.target ?? "its target"}) is not touched.</>
      : it.folder
        ? <>Deletes the folder <span className="font-mono text-[12.5px]">{it.path}</span> if it is empty; one with anything in it is left as it is. This device's agent deletes only empty folders.</>
        : <><b className="font-semibold">There is no recycle bin here.</b> Deletes <span className="font-mono text-[12.5px]">{it.path}</span> for good. Programs that need it stop finding it.{it.cloud_only ? " It is only in the cloud, so it is deleted from the user's cloud storage too." : ""}</>,
    check: seen(it), done: `${it.name} deleted`,
  };
}

// ---------------------------------------------------------------- path bar, drives, folder

function PathBar({ path, onGo }: { path: string | null; onGo: (p: string | null) => void }) {
  const [text, setText] = useState(path ?? "");
  useEffect(() => setText(path ?? ""), [path]);
  const parts = path ? path.replace(/\\$/, "").split("\\") : [];
  const up = path && parts.length > 1 ? (parts.length === 2 ? `${parts[0]}\\` : parts.slice(0, -1).join("\\")) : null;
  const submit = () => {
    const t = text.trim().replace(/\//g, "\\");
    if (!t) return onGo(null);
    onGo(/^[a-z]:$/i.test(t) ? `${t}\\` : t);
  };
  return (
    <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
      <Button size="sm" variant="ghost" icon={HardDrive} onClick={() => onGo(null)} aria-label="All drives" />
      <Button size="sm" variant="ghost" icon={FolderUp} disabled={!path} onClick={() => onGo(up)} aria-label="Up one folder" />
      <nav aria-label="Folder" className="hidden min-w-0 items-center gap-0.5 text-[13px] md:flex">
        <button type="button" className="rounded px-1.5 py-0.5 text-ink-600 hover:bg-ink-50" onClick={() => onGo(null)}>This device</button>
        {parts.map((p, i) => {
          const to = i === 0 ? `${p}\\` : parts.slice(0, i + 1).join("\\");
          return (
            <span key={to} className="flex min-w-0 items-center gap-0.5">
              <ChevronRight className="size-3.5 shrink-0 text-ink-400" />
              <button type="button" className={cx("max-w-48 truncate rounded px-1.5 py-0.5 hover:bg-ink-50", i === parts.length - 1 ? "font-semibold text-ink-900" : "text-ink-600")} onClick={() => onGo(to)}>
                {i === 0 ? `${p}\\` : p}
              </button>
            </span>
          );
        })}
      </nav>
      <form className="ml-auto flex min-w-60 flex-1 md:max-w-md" onSubmit={(e) => { e.preventDefault(); submit(); }}>
        <Input value={text} onChange={(e) => setText(e.target.value)} placeholder="Go to a path, such as C:\Users" aria-label="Path" className="font-mono text-[12.5px]" spellCheck={false} />
      </form>
    </div>
  );
}

function DrivesView({ ws, onGo, onSpace }: { ws: Workspace; onGo: (p: string) => void; onSpace?: (p: string) => void }) {
  const q = useGhostRead<Drives>(ws.id, "files.drives");
  if (q.isLoading) return <Loading label="Reading the device's drives" />;
  if (q.error) return <ErrorNote error={q.error} className="m-3" />;
  const { drives = [], refused = [] } = q.data ?? {};
  return (
    <div>
      <div className="grid gap-2.5 p-3 sm:grid-cols-2 xl:grid-cols-3">
        {drives.map((d) => {
          const used = d.size ? ((d.size - (d.free ?? 0)) / d.size) * 100 : 0;
          return (
            <div key={d.path} className="flex flex-col">
              <button type="button" disabled={!d.ready} onClick={() => onGo(d.path)}
                className="flex flex-1 items-start gap-3 rounded-lg border border-ink-200 px-3.5 py-3 text-left hover:border-brand-300 hover:bg-brand-50/40 disabled:cursor-default disabled:opacity-60 disabled:hover:border-ink-200 disabled:hover:bg-transparent">
                <HardDrive className="mt-0.5 size-5 shrink-0 text-ink-500" />
                <div className="min-w-0 flex-1">
                  <div className="truncate font-semibold text-ink-900">{driveName(d)}</div>
                  <div className="text-xs text-ink-500">{driveFacts(d)}</div>
                  {d.ready && d.size ? (
                    <>
                      <Meter value={used} className="mt-2" />
                      <div className="mt-1 text-xs text-ink-600">{fmtBytes(d.free)} free of {fmtBytes(d.size)}</div>
                    </>
                  ) : (
                    <div className="mt-1 text-xs text-ink-500">{d.error ?? (d.ready ? "" : "Not ready")}</div>
                  )}
                </div>
              </button>
              {onSpace && d.ready && <Button size="sm" variant="ghost" icon={ChartPie} className="mt-1 self-start" aria-label={`Disk space of ${d.name}`} onClick={() => onSpace(d.path)}>Disk space</Button>}
            </div>
          );
        })}
      </div>
      {refused.length > 0 && (
        <div className="border-t border-ink-100 px-4 py-3 text-[13px]">
          <div className="mb-1.5 font-semibold text-ink-700">Not opened</div>
          <ul className="space-y-1 text-ink-600">
            {refused.map((r) => <li key={r.name}><span className="font-mono text-[12.5px] text-ink-800">{r.name}</span> is {r.why}</li>)}
          </ul>
          <p className="mt-2 text-xs text-ink-500">Network drives are never opened: as SYSTEM, Windows would sign in to their server as the computer, which an attacker on the network could relay to other servers.</p>
        </div>
      )}
    </div>
  );
}

function FolderView({ ws, path, onGo, onOpen, actions, onUpload, onNew, canMakeFolder, onSpace, onRemoveProfile, selected, onSelected, clip, canChange, onPaste, selectionBar }: {
  ws: Workspace; path: string; onGo: (p: string | null) => void; onOpen: (it: FileItem) => void; actions: (it: FileItem) => MenuItem[]; onUpload?: () => void; onNew?: (kind: "file" | "folder") => void; canMakeFolder: boolean; onSpace?: (p: string) => void;
  onRemoveProfile?: (it: FileItem) => void; selected: Selection; onSelected: (s: Selection) => void; clip: Clip | null; canChange: boolean; onPaste: () => void; selectionBar: ReactNode;
}) {
  const [sort, setSort] = useState<Sort>("name");
  const [desc, setDesc] = useState(false);
  const [offset, setOffset] = useState(0);
  const [filter, setFilter] = useState("");
  const [anchor, setAnchor] = useState<number | null>(null);
  const q = useDebounced(filter.trim(), 300);
  useEffect(() => { setOffset(0); setFilter(""); setAnchor(null); }, [path]);
  useEffect(() => { setOffset(0); setAnchor(null); }, [q, sort, desc]);
  const list = useGhostRead<Listing>(ws.id, "files.list", { path, offset, limit: PAGE, sort, desc, ...(q ? { q } : {}) });
  const data = list.data;
  const page = data?.items ?? [];
  const allOn = page.length > 0 && page.every((it) => selected.has(it.path));
  const someOn = page.some((it) => selected.has(it.path));
  const cut = clip?.mode === "cut" ? new Set(clip.items.map((it) => it.path.toLowerCase())) : null;
  const by = (s: Sort) => {
    if (sort === s) setDesc(!desc);
    else { setSort(s); setDesc(s === "modified" || s === "size"); }
  };
  const toggle = (i: number, shift: boolean) => {
    const it = page[i];
    if (!it) return;
    const next = new Map(selected);
    const on = !selected.has(it.path);
    if (shift && anchor != null) {
      for (let k = Math.min(anchor, i); k <= Math.max(anchor, i); k++) {
        const x = page[k]!;
        if (on) next.set(x.path, x);
        else next.delete(x.path);
      }
    } else {
      if (on) next.set(it.path, it);
      else next.delete(it.path);
    }
    setAnchor(i);
    onSelected(next);
  };
  const togglePage = () => {
    const next = new Map(selected);
    for (const it of page) {
      if (allOn) next.delete(it.path);
      else next.set(it.path, it);
    }
    onSelected(next);
  };
  const Head = ({ s, children, className }: { s: Sort; children: ReactNode; className?: string }) => (
    <th className={cx("px-3 py-2", className)}>
      <button type="button" className="inline-flex items-center gap-1 hover:text-ink-900" onClick={() => by(s)}>
        {children}{sort === s && (desc ? <ArrowDown className="size-3" /> : <ArrowUp className="size-3" />)}
      </button>
    </th>
  );
  return (
    <div>
      {/* While items are selected, their actions take the toolbar's place, so the rows below do not move. */}
      {selectionBar || <div className="flex min-h-[53px] flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
        <SearchInput value={filter} onChange={setFilter} placeholder="Find in this folder" />
        <Button size="sm" icon={RefreshCcw} loading={list.isFetching} onClick={() => void list.refetch()}>Refresh</Button>
        {onNew && (canMakeFolder
          ? <Button size="sm" icon={FolderPlus} disabled={!data || !!data.protected} onClick={() => onNew("folder")}>New folder</Button>
          : <Tooltip content="Needs a newer agent on this device"><span tabIndex={0} className="inline-flex cursor-not-allowed"><Button size="sm" icon={FolderPlus} disabled className="pointer-events-none">New folder</Button></span></Tooltip>)}
        {onNew && <Button size="sm" icon={FilePlus} disabled={!data || !!data.protected} onClick={() => onNew("file")}>New text file</Button>}
        {onUpload && <Button size="sm" icon={Upload} disabled={!data || !!data.protected} onClick={onUpload}>Upload</Button>}
        {onSpace && <Button size="sm" icon={ChartPie} disabled={!data} onClick={() => onSpace(path)}>What uses the space here</Button>}
        {clip && canChange && (
          <Tooltip content={`${counted(clip.items.length, "item")} ${clip.mode === "copy" ? "copied" : "cut"} from ${clip.from}`}>
            <Button size="sm" icon={ClipboardPaste} disabled={!data || !!data.protected} onClick={onPaste}>Paste {clip.items.length > 1 ? `${clip.items.length} items` : clip.items[0]?.name}</Button>
          </Tooltip>
        )}
        {clip && <Button size="sm" variant="ghost" icon={X} aria-label="Empty the clipboard" onClick={() => setClip(ws.id, null)} />}
        {data && <span className="ml-auto text-[12.5px] text-ink-500">{data.total.toLocaleString()} {data.total === 1 ? "item" : "items"}{data.truncated ? ", the first 100,000 only" : ""}</span>}
      </div>}
      {data?.protected && (
        <div className="flex items-center gap-2 border-b border-amber-100 bg-amber-50 px-4 py-2 text-[13px] text-amber-900">
          <Lock className="size-4 shrink-0" />This folder holds {data.protected}. Its files are listed here, never read or changed.
        </div>
      )}
      {list.isLoading ? <Loading label="Reading the folder on the device" /> : list.error ? (
        <div className="m-3 space-y-2">
          <ErrorNote error={list.error} />
          <Button size="sm" onClick={() => onGo(null)}>Back to the drives</Button>
        </div>
      ) : !data || data.items.length === 0 ? (
        <EmptyState icon={Folder} title={q ? "Nothing here matches" : "This folder is empty"} />
      ) : (
        <div className="max-h-[640px] overflow-auto">
          <table className="w-full text-[13px]">
            <thead className="sticky top-0 z-10 bg-ink-50 text-left text-xs font-semibold text-ink-600">
              <tr>
                <th className="w-8 py-2 pl-3">
                  <input ref={(el) => { if (el) el.indeterminate = someOn && !allOn; }} type="checkbox" className="size-4 cursor-pointer accent-brand-600 align-middle" checked={allOn} onChange={togglePage} aria-label="Select everything on this page" />
                </th>
                <Head s="name">Name</Head>
                <Head s="modified" className="hidden md:table-cell">Modified</Head>
                <Head s="type" className="hidden lg:table-cell">Type</Head>
                <Head s="size" className="hidden text-right sm:table-cell">Size</Head>
                <th />
              </tr>
            </thead>
            <tbody>
              {page.map((it, i) => (
                <Row key={it.path} it={it} onOpen={onOpen} onRemoveProfile={onRemoveProfile} actions={actions(it)} selected={selected.has(it.path)} dim={!!cut?.has(it.path.toLowerCase())}
                  onToggle={(shift) => toggle(i, shift)} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data && data.total > PAGE && (
        <div className="flex items-center justify-end gap-2 border-t border-ink-100 px-3 py-2 text-[12.5px] text-ink-600">
          {offset + 1}–{Math.min(offset + PAGE, data.total)} of {data.total.toLocaleString()}
          <Button size="sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</Button>
          <Button size="sm" disabled={offset + PAGE >= data.total} onClick={() => setOffset(offset + PAGE)}>Next</Button>
        </div>
      )}
    </div>
  );
}

function Row({ it, onOpen, onRemoveProfile, actions, selected, dim: cutAway, onToggle }: {
  it: FileItem; onOpen: (it: FileItem) => void; onRemoveProfile?: (it: FileItem) => void; actions: MenuItem[]; selected: boolean; dim: boolean; onToggle: (shift: boolean) => void;
}) {
  const Icon = it.link ? Link2 : it.folder ? Folder : isTextName(it.name) ? FileText : FileIcon;
  const dim = it.attributes.includes("hidden") || it.attributes.includes("system");
  return (
    <tr className={cx("group border-t border-ink-100 align-top", selected ? "bg-brand-50/70" : "hover:bg-ink-50", cutAway && "opacity-50")}>
      <td className="w-8 py-1.5 pl-3">
        <input type="checkbox" className="mt-0.5 size-4 cursor-pointer accent-brand-600" checked={selected} aria-label={`Select ${it.name}`}
          onChange={(e) => onToggle((e.nativeEvent as MouseEvent).shiftKey === true)} />
      </td>
      <td className="px-3 py-1.5">
        <button type="button" className="flex min-w-0 items-start gap-2 text-left" onClick={() => onOpen(it)}>
          <Icon className={cx("mt-0.5 size-4 shrink-0", it.folder || it.link ? "text-brand-600" : "text-ink-400")} />
          <span className="min-w-0">
            <span className={cx("break-all", dim ? "text-ink-500" : "text-ink-900", (it.folder || it.link) && "font-medium")}>{it.name}</span>
            {it.link && (
              <span className="block text-xs text-ink-500">
                → <span className="font-mono">{it.link.target ?? "unknown target"}</span>{!it.link.follow && it.link.why_not ? ` · ${it.link.why_not}` : ""}
              </span>
            )}
          </span>
          {it.protected && <Tooltip content={`${it.protected}: listed, never read or changed`}><Lock className="mt-0.5 size-3.5 shrink-0 text-amber-600" /></Tooltip>}
          {it.cloud_only && <Tooltip content="Only in the cloud: reading it would download it to the device"><Cloud className="mt-0.5 size-3.5 shrink-0 text-sky-600" /></Tooltip>}
        </button>
        <ProfileLine it={it} onRemove={onRemoveProfile && (() => onRemoveProfile(it))} />
      </td>
      <td className="hidden px-3 py-1.5 whitespace-nowrap text-ink-600 md:table-cell">{fmtDateTime(it.modified)}</td>
      <td className="hidden px-3 py-1.5 text-ink-600 lg:table-cell">{typeOf(it)}</td>
      <td className="hidden px-3 py-1.5 text-right whitespace-nowrap text-ink-700 tabular-nums sm:table-cell">{it.kind === "file" ? fmtBytes(it.size) : ""}</td>
      <td className="px-2 py-1 text-right">
        <Menu trigger={<Button size="sm" variant="ghost" aria-label={`Actions for ${it.name}`}><ChevronDown className="size-3.5 text-ink-400" /></Button>} items={actions} />
      </td>
    </tr>
  );
}

// ---------------------------------------------------------------- properties

function PropertiesDrawer({ ws, item, canSize, onClose, onDownload, onEdit }: {
  ws: Workspace; item: FileItem; canSize: boolean; onClose: () => void; onDownload: (it: FileItem) => void; onEdit: (it: FileItem) => void;
}) {
  const props = useGhostRead<Properties>(ws.id, "files.properties", { path: item.path });
  const [hash, setHash] = useState<{ sha256: string; size: number } | null>(null);
  const [hashing, setHashing] = useState(false);
  const [hashError, setHashError] = useState<unknown>(null);
  const [size, setSize] = useState<Summary | null>(null);
  const [sizing, setSizing] = useState(false);
  const [sizeError, setSizeError] = useState<unknown>(null);
  const { toast } = useFeedback();
  const p = props.data;
  const canRead = readable(item);
  const computeHash = async () => {
    setHashing(true);
    setHashError(null);
    try {
      const res = await ghostCall<{ sha256: string; size: number }>(ws.id, "files.hash", { path: item.path });
      if (res.status !== "ok" || !res.result) throw new ApiError(409, res.error ?? `The device answered ${res.status}`, res.status);
      setHash(res.result);
    } catch (e) {
      setHashError(e);
    } finally {
      setHashing(false);
    }
  };
  const computeSize = async () => {
    setSizing(true);
    setSizeError(null);
    try {
      const res = await ghostCall<Summary>(ws.id, "files.summary", { path: item.path });
      if (res.status !== "ok" || !res.result) throw new ApiError(409, res.error ?? `The device answered ${res.status}`, res.status);
      setSize(res.result);
    } catch (e) {
      setSizeError(e);
    } finally {
      setSizing(false);
    }
  };
  const sig = p?.signature;
  const v = p?.version;
  return (
    <Drawer open onClose={onClose} title={item.name} subtitle={<span className="font-mono text-xs break-all">{item.path}</span>}
      footer={item.kind === "file" ? (
        <>
          <Button icon={FileText} disabled={!canRead} onClick={() => onEdit(item)}>Open in the text editor</Button>
          <Button icon={Download} disabled={!canRead} onClick={() => onDownload(item)}>Download</Button>
        </>
      ) : undefined}>
      {props.isLoading ? <Loading label="Reading the file's properties" /> : props.error ? <ErrorNote error={props.error} /> : p ? (
        <div className="space-y-5">
          {(p.protected || p.cloud_only || p.content) && (
            <div className="flex gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-[13px] text-amber-950">
              <Lock className="mt-0.5 size-4 shrink-0" />
              <div>{p.protected ? `${p.protected[0]!.toUpperCase()}${p.protected.slice(1)}: listed, never read or changed.` : p.content}</div>
            </div>
          )}
          <DL items={[
            ["Type", p.link ? linkWords[p.link.type] : p.kind === "folder" ? "Folder" : "File"],
            ...(p.link ? [["Points to", <span className="font-mono text-xs">{p.link.target ?? "unknown"}</span>] as [ReactNode, ReactNode]] : []),
            ...(p.kind === "file" ? [["Size", `${fmtBytes(p.size)} (${(p.size ?? 0).toLocaleString()} bytes)`] as [ReactNode, ReactNode]] : []),
            ["Modified", fmtDateTime(p.modified)],
            ["Created", fmtDateTime(p.created)],
            ["Accessed", fmtDateTime(p.accessed)],
            ["Owner", p.owner],
            ["Attributes", p.attributes.length ? p.attributes.map((a) => a.replace(/_/g, " ")).join(", ") : "none"],
            ...(p.links > 1 ? [["Hard links", `${p.links} names for the same file`] as [ReactNode, ReactNode]] : []),
          ]} />
          {p.kind === "folder" && !p.link && canSize && (
            <section>
              <h3 className="mb-2 text-[13px] font-semibold tracking-wide text-ink-700 uppercase">What it holds</h3>
              {size ? (
                <DL items={[
                  ["Size", `${fmtBytes(size.bytes)} (${size.bytes.toLocaleString()} bytes)`],
                  ["Files", size.files.toLocaleString()],
                  ["Folders", size.folders.toLocaleString()],
                  ...(size.links ? [["Links", `${size.links.toLocaleString()} (not entered)`] as [ReactNode, ReactNode]] : []),
                  ...(size.cloud_only ? [["Only in the cloud", counted(size.cloud_only, "file")] as [ReactNode, ReactNode]] : []),
                  ...(size.protected_count ? [["Protected", counted(size.protected_count, "item")] as [ReactNode, ReactNode]] : []),
                  ...(size.truncated ? [["Counted", `in part: ${size.truncated}`] as [ReactNode, ReactNode]] : []),
                ]} />
              ) : (
                <Button size="sm" icon={Ruler} loading={sizing} onClick={() => void computeSize()}>Compute size</Button>
              )}
              {sizing && <p className="mt-1.5 text-xs text-ink-500">The device counts every file in it, without entering links; a large folder takes a while.</p>}
              <ErrorNote error={sizeError} className="mt-2" />
            </section>
          )}
          {v && (
            <section>
              <h3 className="mb-2 text-[13px] font-semibold tracking-wide text-ink-700 uppercase">Version</h3>
              <DL items={[
                ["Description", v.description], ["Company", v.company], ["Product", v.product], ["File version", v.file_version_text || v.file_version],
                ["Product version", v.product_version_text || v.product_version], ["Original name", v.original_name], ["Copyright", v.copyright],
              ]} />
            </section>
          )}
          {sig && (
            <section>
              <h3 className="mb-2 flex items-center gap-2 text-[13px] font-semibold tracking-wide text-ink-700 uppercase">Digital signature</h3>
              <div className="mb-2"><Badge tone={signatureWords[sig.state][1]} dot>{signatureWords[sig.state][0]}</Badge></div>
              {sig.state !== "unsigned" && (
                <DL items={[
                  ["Signed by", sig.subject], ["Issued by", sig.issuer], ["Signed", fmtDateTime(sig.timestamp) || (sig.timestamp === null ? "no timestamp" : "")],
                  ["Where", sig.source === "catalog" ? "In a Windows catalog file" : sig.source === "embedded" ? "In the file" : ""],
                  ["Thumbprint", sig.thumbprint ? <span className="font-mono text-xs break-all">{sig.thumbprint}</span> : null],
                  ...(sig.why ? [["Note", sig.why] as [ReactNode, ReactNode]] : []),
                ]} />
              )}
              <p className="mt-2 text-xs text-ink-500">Checked on the device without going online, so a revoked certificate is not detected here.</p>
            </section>
          )}
          {p.kind === "file" && (
            <section>
              <h3 className="mb-2 text-[13px] font-semibold tracking-wide text-ink-700 uppercase">SHA-256</h3>
              {hash ? (
                <div className="flex items-start gap-2">
                  <span className="min-w-0 flex-1 font-mono text-xs break-all text-ink-900">{hash.sha256}</span>
                  <Button size="sm" variant="ghost" icon={Copy} aria-label="Copy the hash" onClick={() => void copyText(hash.sha256).then((ok) => toast(ok ? "Hash copied" : "The browser did not copy it", ok ? "success" : "error"))} />
                </div>
              ) : (
                <Button size="sm" icon={Fingerprint} loading={hashing} disabled={!canRead} onClick={() => void computeHash()}>Compute SHA-256</Button>
              )}
              {hashing && <p className="mt-1.5 text-xs text-ink-500">The device reads the whole file; a large one takes a while.</p>}
              <ErrorNote error={hashError} className="mt-2" />
            </section>
          )}
        </div>
      ) : null}
    </Drawer>
  );
}

// ---------------------------------------------------------------- rename

function RenameDialog({ ws, item, onClose }: { ws: Workspace; item: FileItem; onClose: () => void }) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const [name, setName] = useState(item.name);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const bad = !name.trim() || /[\\/:*?"<>|]/.test(name) || name === item.name;
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await ghostCall(ws.id, "files.rename", { path: item.path, new_name: name.trim() }, expectOf(item));
      const msg = outcomeMessage(res, `Renamed to ${name.trim()}`);
      toast(msg.text, msg.tone);
      void qc.invalidateQueries({ queryKey: ["ghost", ws.id] });
      void qc.invalidateQueries({ queryKey: ["ghost-operations", ws.id] });
      onClose();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={onClose} size="md" title={`Rename ${item.name}`}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={bad} onClick={() => void run()}>Rename</Button></>}>
      <form className="space-y-3 text-[13.5px]" onSubmit={(e) => { e.preventDefault(); if (!bad) void run(); }}>
        <Input value={name} onChange={(e) => setName(e.target.value)} aria-label="New name" spellCheck={false} />
        {/[\\/:*?"<>|]/.test(name) && <p className="text-xs text-red-700">A name cannot hold \ / : * ? " &lt; &gt; or |.</p>}
        <p className="text-ink-700">Stays in the same folder. An item that already has the new name is never replaced. Programs and shortcuts that use the old name stop finding it.</p>
        <div className="flex gap-2.5 rounded-lg border border-ink-100 bg-ink-50 px-3 py-2.5 text-ink-800">
          <ShieldCheck className="mt-0.5 size-4 shrink-0" />
          <div><b className="font-semibold">Checked right before it runs:</b> {seen(item)} The change is recorded before it is sent.</div>
        </div>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

// ---------------------------------------------------------------- upload

function UploadDialog({ ws, folder, onClose }: { ws: Workspace; folder: string; onClose: () => void }) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const input = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const target = `${folder.replace(/\\$/, "")}\\${name.trim()}`;
  const badName = !name.trim() || /[\\/:*?"<>|]/.test(name);
  // What is at the target now: the upload replaces it only if it is still the same when the file moves into place.
  const existing = useGhostRead<Properties>(ws.id, "files.properties", { path: target }, { enabled: !!file && !badName, staleTime: 0 });
  const missing = existing.error instanceof ApiError && /not found$/i.test(existing.error.message);
  const replaces = existing.data && !missing ? existing.data : null;
  const blocked = replaces && (replaces.kind !== "file" || replaces.protected);
  const tooBig = !!file && file.size > MAX_BYTES;
  const ready = !!file && !badName && !tooBig && !blocked && (missing || !!replaces) && !existing.isFetching;
  const run = async () => {
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      const res = await uploadFile(ws, target, file, replaces ? expectOf(replaces) : { exists: false });
      const msg = outcomeMessage(res, replaces ? `${name.trim()} replaced` : `${name.trim()} uploaded`);
      toast(msg.text, msg.tone);
      // The old file was in use, so the agent could not delete it after the swap: it stays beside the new one.
      const keptOld = res.status === "ok" ? (res.result as { kept_old?: string | null } | null)?.kept_old : null;
      if (keptOld) toast(`The old file was in use and could not be deleted. It is kept as ${keptOld}; delete it when it is closed.`, "info");
      void qc.invalidateQueries({ queryKey: ["ghost", ws.id] });
      void qc.invalidateQueries({ queryKey: ["ghost-operations", ws.id] });
      onClose();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={busy ? () => undefined : onClose} size="md" title="Upload a file"
      description={<>To <span className="font-mono text-xs">{folder}</span></>}
      footer={<><Button onClick={onClose} disabled={busy}>Cancel</Button><Button variant={replaces ? "danger" : "primary"} loading={busy} disabled={!ready} onClick={() => void run()}>{replaces ? "Replace" : "Upload"}</Button></>}>
      <div className="space-y-3 text-[13.5px]">
        <input ref={input} type="file" className="hidden" onChange={(e) => { const f = e.target.files?.[0] ?? null; setFile(f); if (f) setName(f.name); }} />
        <div className="flex items-center gap-3">
          <Button icon={Upload} onClick={() => input.current?.click()} disabled={busy}>{file ? "Choose another file" : "Choose a file"}</Button>
          {file && <span className="min-w-0 truncate text-ink-700">{file.name} · {fmtBytes(file.size)}</span>}
        </div>
        {tooBig && <p className="text-red-700">Files larger than 256 MiB cannot be uploaded through Ghost Shell.</p>}
        {file && (
          <label className="block">
            <span className="mb-1 block text-xs font-medium text-ink-600">Name on the device</span>
            <Input value={name} onChange={(e) => setName(e.target.value)} spellCheck={false} disabled={busy} />
          </label>
        )}
        {file && !badName && (existing.isFetching ? <Loading label="Checking the target" /> : blocked ? (
          <p className="text-red-700">{replaces!.protected ? `${target} holds ${replaces!.protected}; it is never changed.` : `${target} is a ${replaces!.kind}; only a file can be replaced.`}</p>
        ) : replaces ? (
          <div className="flex gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-amber-950">
            <TriangleAlert className="mt-0.5 size-4 shrink-0" />
            <div><b className="font-semibold">Replaces the file that is there now</b> ({fmtBytes(replaces.size)}, modified {fmtDateTime(replaces.modified)}). Programs that have it open may stop the replacement.</div>
          </div>
        ) : existing.error && !missing ? <ErrorNote error={existing.error} /> : null)}
        <div className="flex gap-2.5 rounded-lg border border-ink-100 bg-ink-50 px-3 py-2.5 text-ink-800">
          <ShieldCheck className="mt-0.5 size-4 shrink-0" />
          <div>The file goes to a staging folder on the device first, and moves into place only if {replaces ? "the file there is still the one shown" : "nothing has taken the name meanwhile"}. Its SHA-256 is recorded in the audit log.</div>
        </div>
        {busy && <p className="text-xs text-ink-500">Uploading through the agent's connection. Keep this page open until it finishes.</p>}
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- transfers

type Transfer = { id: string; name: string; up: boolean; size: number; done: number; state: "running" | "done" | "failed"; error?: string };

function Transfers({ list, onClear }: { list: Transfer[]; onClear: () => void }) {
  return (
    <div className="border-t border-ink-100 bg-ink-50/60 px-3 py-2">
      <div className="mb-1 flex items-center justify-between text-xs font-semibold text-ink-600">
        Downloads
        {list.some((t) => t.state !== "running") && <Button size="sm" variant="ghost" icon={X} onClick={onClear}>Clear finished</Button>}
      </div>
      <ul className="space-y-1.5">
        {list.map((t) => (
          <li key={t.id} className="flex items-center gap-3 text-[12.5px]">
            <Download className="size-3.5 shrink-0 text-ink-500" />
            <span className="w-48 min-w-0 truncate text-ink-800">{t.name}</span>
            {t.state === "running" ? (
              <>
                <Meter value={t.size ? (t.done / t.size) * 100 : 0} tone="brand" className="max-w-56 flex-1" />
                <span className="text-ink-500 tabular-nums">{fmtBytes(t.done)} of {fmtBytes(t.size)}</span>
              </>
            ) : t.state === "done" ? <Badge tone="green" dot>Saved</Badge> : <span className="min-w-0 flex-1 truncate text-red-700">{t.error}</span>}
          </li>
        ))}
      </ul>
    </div>
  );
}
