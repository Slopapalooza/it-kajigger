// The rows of the Disk space view: a folder's items, or the largest files below it, with the share each one takes.
import { ArrowDown, ArrowUp, ChevronDown, Cloud, Copy, File as FileIcon, FileText, Folder, FolderOpen, Link2, Lock, Trash2, UserX } from "lucide-react";
import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Button, cx, Menu, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { copyText } from "@/lib/clipboard";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { folderOf } from "../files/common";
import { ProfileLine } from "../files/profiles";
import { isTextName } from "../files/text";
import { muchLonger, percent, staysBecause, type SpaceItem, type Sort } from "./scan";
import { shareColor } from "./SizeMap";

export type Selection = Map<string, SpaceItem>;
export type RowTools = {
  selected: Selection; onSelected: (s: Selection) => void; canChange: boolean; running: boolean;
  /** Whether the scan got through everything. */
  complete: boolean;
  onOpen: (path: string) => void; onFiles: (path: string) => void; onDelete: (items: SpaceItem[]) => void; onRemoveProfile: (it: SpaceItem) => void;
  /** Folders the scan could not read, by path in lower case, with the reason. */
  unreadable: Map<string, string>;
};

/**
 * While the scan runs and the pointer is over the rows, they keep their places: numbers change, and new items come
 * last. The order is right again as soon as the pointer leaves.
 */
function useSteady(items: SpaceItem[], hold: boolean, list: string) {
  const order = useRef<{ list: string; paths: string[] }>({ list: "", paths: [] });
  return useMemo(() => {
    if (!hold || order.current.list !== list) {
      order.current = { list, paths: items.map((it) => it.path) };
      return items;
    }
    const at = new Map(order.current.paths.map((p, i) => [p, i]));
    const place = (it: SpaceItem) => at.get(it.path) ?? at.size;
    return [...items].sort((a, b) => place(a) - place(b));
  }, [items, hold, list]);
}

export function SpaceTable({ items, list, whole, sort, busy, folders, tools }: {
  items: SpaceItem[];
  /** Names the list shown (folder, order, page), so rows keep their places only within it. */
  list: string;
  /** What the shares are of: the space of the folder in view. */
  whole: number;
  /** The sort order and a way to change it; left out where the order is fixed. */
  sort?: { by: Sort; desc: boolean; onSort: (s: Sort) => void };
  busy: boolean;
  /** Shows the folder each file is in, linked. */
  folders?: boolean;
  tools: RowTools;
}) {
  const [over, setOver] = useState(false);
  const [anchor, setAnchor] = useState<string | null>(null);
  const rows = useSteady(items, over && tools.running, list);
  const box = useRef<HTMLDivElement>(null);
  const before = useRef(list);
  // Another list starts at its top. The folder that was opened from the keyboard is no longer there, so its focus moves on.
  useEffect(() => {
    if (before.current === list) return;
    before.current = list;
    if (box.current) box.current.scrollTop = 0;
    if (document.activeElement === document.body) box.current?.focus({ preventScroll: true });
  }, [list]);
  const { selected, onSelected, canChange } = tools;
  const free = canChange ? rows.filter((it) => !staysBecause(it)) : [];
  const allOn = free.length > 0 && free.every((it) => selected.has(it.path));
  const someOn = free.some((it) => selected.has(it.path));
  const toggle = (it: SpaceItem, shift: boolean) => {
    const next = new Map(selected);
    const on = !selected.has(it.path);
    const i = rows.indexOf(it);
    const from = shift && anchor != null ? rows.findIndex((x) => x.path === anchor) : -1;
    for (const x of from < 0 ? [it] : rows.slice(Math.min(from, i), Math.max(from, i) + 1)) {
      if (staysBecause(x)) continue;
      if (on) next.set(x.path, x);
      else next.delete(x.path);
    }
    setAnchor(it.path);
    onSelected(next);
  };
  const toggleAll = () => {
    const next = new Map(selected);
    for (const it of free) {
      if (allOn) next.delete(it.path);
      else next.set(it.path, it);
    }
    onSelected(next);
  };
  const head = (s: Sort, label: string, className?: string) => (
    <th className={cx("px-3 py-2 whitespace-nowrap", className)} aria-sort={sort?.by === s ? (sort.desc ? "descending" : "ascending") : undefined}>
      {sort ? (
        <button type="button" className="inline-flex items-center gap-1 hover:text-ink-900" onClick={() => sort.onSort(s)}>
          {label}{sort.by === s && (sort.desc ? <ArrowDown aria-hidden className="size-3" /> : <ArrowUp aria-hidden className="size-3" />)}
        </button>
      ) : label}
    </th>
  );
  return (
    <div ref={box} tabIndex={-1} className={cx("max-h-[640px] overflow-auto outline-none transition-opacity", busy && "pointer-events-none opacity-50")}
      onPointerEnter={(e) => setOver(e.pointerType === "mouse")} onPointerLeave={() => setOver(false)}>
      <table className="w-full text-[13px]">
        <thead className="sticky top-0 z-10 bg-ink-50 text-left text-xs font-semibold text-ink-600">
          <tr>
            {canChange && (
              <th className="w-8 py-2 pl-3">
                <input ref={(el) => { if (el) el.indeterminate = someOn && !allOn; }} type="checkbox" className="size-4 cursor-pointer accent-brand-600 align-middle"
                  checked={allOn} disabled={!free.length} onChange={toggleAll} aria-label="Select everything on this page that can be deleted" />
              </th>
            )}
            {head("name", "Name", "w-full")}
            <th className="hidden px-3 py-2 sm:table-cell">Share</th>
            {head("allocated", "Space on disk", "text-right")}
            {!folders && head("files", "Files inside", "hidden text-right md:table-cell")}
            {head("modified", "Last changed", "hidden xl:table-cell")}
            <th className="w-10"><span className="sr-only">Actions</span></th>
          </tr>
        </thead>
        <tbody>
          {rows.map((it) => <Row key={it.path} it={it} whole={whole} folders={folders} tools={tools} onToggle={(shift) => toggle(it, shift)} />)}
        </tbody>
      </table>
    </div>
  );
}

function Row({ it, whole, folders, tools, onToggle }: { it: SpaceItem; whole: number; folders?: boolean; tools: RowTools; onToggle: (shift: boolean) => void }) {
  const { toast } = useFeedback();
  const { canChange, unreadable, onOpen, onFiles, onDelete, onRemoveProfile } = tools;
  const selected = tools.selected.has(it.path);
  const stays = staysBecause(it);
  const u = it.usage;
  const Icon = it.link ? Link2 : it.folder ? Folder : isTextName(it.name) ? FileText : FileIcon;
  const quiet = it.attributes.includes("hidden") || it.attributes.includes("system");
  const denied = unreadable.get(it.path.toLowerCase());
  const share = u && !it.link && !it.counted_elsewhere ? percent(u.allocated, whole) : null;
  const name = (
    <>
      <Icon aria-hidden className={cx("mt-0.5 size-4 shrink-0", it.folder || it.link ? "text-brand-600" : "text-ink-400")} />
      <span className={cx("min-w-0 break-all", quiet ? "text-ink-500" : "text-ink-900", (it.folder || it.link) && "font-medium")}>{it.name}</span>
    </>
  );
  const actions: MenuItem[] = [
    { label: "Show in Files", icon: FolderOpen, onSelect: () => onFiles(it.kind === "folder" ? it.path : folderOf(it.path)) },
    { label: "Copy the path", icon: Copy, onSelect: () => void copyText(it.path).then((ok) => toast(ok ? "Path copied" : "The browser did not copy it", ok ? "success" : "error")) },
    ...(canChange ? [
      "separator" as const,
      it.profile ? { label: "Remove profile…", icon: UserX, danger: !it.profile.why, disabled: !!it.profile.why, onSelect: () => onRemoveProfile(it) } : {
        label: stays ? <span>Delete<span className="block max-w-56 text-xs text-ink-600">{stays}</span></span> : it.link ? "Delete the link…" : "Delete…",
        icon: Trash2, danger: !stays, disabled: !!stays, onSelect: () => onDelete([it]),
      },
    ] : []),
  ];
  const bar = share != null && (
    <span className="flex items-center gap-2">
      <span aria-hidden className="h-1.5 min-w-10 flex-1 overflow-hidden rounded-full bg-ink-100">
        <span className="block h-full rounded-full" style={{ width: `${whole > 0 ? Math.min(100, (u!.allocated / whole) * 100) : 0}%`, backgroundColor: shareColor(it) }} />
      </span>
      <span className="w-11 shrink-0 text-right text-xs text-ink-600 tabular-nums">{share}</span>
    </span>
  );
  return (
    <tr className={cx("border-t border-ink-100 align-top", selected ? "bg-brand-50/70" : "hover:bg-ink-50")}>
      {canChange && (
        <td className="w-8 py-1.5 pl-3">
          {stays ? (
            <Tooltip content={stays}>
              <span tabIndex={0} role="img" aria-label={`${it.name}: ${stays}`} className="mt-0.5 flex size-4 items-center justify-center rounded text-ink-400"><Lock className="size-3.5" /></span>
            </Tooltip>
          ) : (
            <input type="checkbox" className="mt-0.5 size-4 cursor-pointer accent-brand-600" checked={selected} aria-label={`Select ${it.name}`}
              onChange={(e) => onToggle((e.nativeEvent as MouseEvent).shiftKey === true)} />
          )}
        </td>
      )}
      <td className="px-3 py-1.5">
        <div className="flex items-start gap-1.5">
          {it.kind === "folder"
            ? <button type="button" className="flex min-w-0 flex-1 items-start gap-2 rounded text-left hover:underline" onClick={() => onOpen(it.path)}>{name}</button>
            : <span className="flex min-w-0 flex-1 items-start gap-2">{name}</span>}
          {it.cloud_only && (
            <Tooltip content="Only in the cloud: it takes up next to nothing here">
              <span tabIndex={0} role="img" aria-label="Only in the cloud" className="mt-0.5 shrink-0 rounded text-sky-600"><Cloud className="size-3.5" /></span>
            </Tooltip>
          )}
        </div>
        {folders && (
          <button type="button" className="mt-0.5 ml-6 block text-left font-mono text-[11.5px] wrap-anywhere text-ink-500 hover:text-brand-700 hover:underline" onClick={() => onOpen(folderOf(it.path))}>
            <PathText path={folderOf(it.path)} />
          </button>
        )}
        <ProfileLine it={it} onRemove={canChange ? () => onRemoveProfile(it) : undefined} />
        {it.link && <Note>→ <span className="font-mono">{it.link.target ?? "unknown target"}</span> · a link, not followed</Note>}
        {denied && <Note warn>Could not be read: {denied}</Note>}
        {it.kind === "folder" && !u && !denied && <Note>{unmeasured(it, tools)}</Note>}
        {it.counted_elsewhere && <Note>One of several names of the same file: its space is counted under another one</Note>}
        {bar && <div className="mt-1 ml-6 sm:hidden">{bar}</div>}
      </td>
      <td className="hidden px-3 py-2 sm:table-cell"><div className="w-38">{bar}</div></td>
      <td className="px-3 py-1.5 text-right whitespace-nowrap text-ink-900 tabular-nums">
        {it.link ? "" : u ? fmtBytes(u.allocated) : <span className="text-ink-400">—</span>}
        {muchLonger(it) && <span className="block text-[11.5px] text-ink-500">size {fmtBytes(u!.size)}</span>}
      </td>
      {!folders && <td className="hidden px-3 py-1.5 text-right text-ink-600 tabular-nums md:table-cell">{it.kind === "folder" && u ? u.files.toLocaleString() : ""}</td>}
      <td className="hidden px-3 py-1.5 whitespace-nowrap text-ink-600 xl:table-cell">{fmtDateTime(it.modified)}</td>
      <td className="px-2 py-1 text-right">
        <Menu trigger={<Button size="sm" variant="ghost" aria-label={`Actions for ${it.name}`}><ChevronDown className="size-3.5 text-ink-400" /></Button>} items={actions} />
      </td>
    </tr>
  );
}

/** Why a folder has no numbers. */
function unmeasured(it: SpaceItem, { running, complete }: RowTools) {
  if (it.cloud_only) return "Only in the cloud: not opened";
  if (running) return "Not read yet";
  if (!complete) return "Not measured: the scan ended before it got here";
  return "Not measured: it is newer than the scan, could not be read, or is one of more folders than a scan keeps apart";
}

/** A path that wraps between its folders rather than within a name. */
export function PathText({ path }: { path: string }) {
  return path.split("\\").map((p, i) => <Fragment key={i}>{i > 0 && <>\<wbr /></>}{p}</Fragment>);
}

function Note({ warn, children }: { warn?: boolean; children: ReactNode }) {
  return <div className={cx("mt-0.5 ml-6 text-xs break-words", warn ? "text-amber-800" : "text-ink-500")}>{children}</div>;
}
