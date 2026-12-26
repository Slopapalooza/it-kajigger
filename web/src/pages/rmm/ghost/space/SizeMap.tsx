// The size map: a folder's biggest items as tiles whose areas are the space they take up. The table under it lists the
// same items, so nothing is only in the map.
import { ChartPie, File as FileIcon, Folder } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Button, cx, Tooltip } from "@/components/ui";
import { fmtBytes } from "@/lib/format";
import { counted } from "../files/common";
import { adds, percent, wholeOf, type SpaceFolder, type SpaceItem } from "./scan";
import { squarify } from "./treemap";

/** One hue for folders and one for files, told apart also without color vision (and by the tile's icon). */
const FOLDER = "#9480ff";
const FILE = "#12a594";
export const shareColor = (it: { folder: boolean }) => (it.folder ? FOLDER : FILE);

/** A tile smaller than this (in square pixels) would be too small to point at: it goes to the smaller items. */
const MIN_AREA = 26 * 26;
const MAX_TILES = 40;

const HIDE_KEY = "kj.ghost.sizemap.hidden";

export function useMapHidden(): [boolean, (hidden: boolean) => void] {
  const [hidden, setHidden] = useState(() => {
    try {
      return localStorage.getItem(HIDE_KEY) === "1";
    } catch {
      return false;
    }
  });
  return [hidden, (next) => {
    setHidden(next);
    try {
      if (next) localStorage.setItem(HIDE_KEY, "1");
      else localStorage.removeItem(HIDE_KEY);
    } catch { /* storage unavailable */ }
  }];
}

type Tile = { key: string; value: number; item: SpaceItem | null; count: number };

/** The items that get a tile of their own, then one tile for the rest. */
function tilesOf(folder: SpaceFolder, area: number): Tile[] {
  const sized = folder.items.filter((it) => adds(it) > 0);
  const whole = wholeOf(folder.usage?.allocated, sized);
  if (whole <= 0) return [];
  const own = sized.slice(0, MAX_TILES).filter((it) => (it.usage!.allocated / whole) * area >= MIN_AREA);
  const rest = whole - own.reduce((n, it) => n + it.usage!.allocated, 0);
  const tiles: Tile[] = own.map((it) => ({ key: it.path, value: it.usage!.allocated, item: it, count: 1 }));
  const count = folder.total - own.length;
  // Next to nothing would be a line, not a tile.
  if (count > 0 && (rest / whole) * area >= 100) tiles.push({ key: "", value: rest, item: null, count });
  return tiles;
}

let pen: CanvasRenderingContext2D | null = null;
function textWidth(text: string, font: string) {
  pen ??= document.createElement("canvas").getContext("2d");
  if (!pen) return Infinity;
  pen.font = `${font} "Inter Variable", system-ui, sans-serif`;
  return pen.measureText(text).width;
}

/** The part of a name that fits, or null: a tile without room for a readable piece of it has no label. */
function fitted(name: string, room: number): string | null {
  if (textWidth(name, "500 12px") <= room) return name;
  if (room < 64) return null;
  let end = name.length - 1;
  while (end > 4 && textWidth(`${name.slice(0, end).trimEnd()}…`, "500 12px") > room) end--;
  return end > 4 ? `${name.slice(0, end).trimEnd()}…` : null;
}

export function SizeMap({ folder, busy, onOpen }: { folder: SpaceFolder; busy: boolean; onOpen: (path: string) => void }) {
  const box = useRef<HTMLDivElement>(null);
  const [size, setSize] = useState({ w: 0, h: 0 });
  const [held, setHeld] = useState<SpaceFolder | null>(null);
  const [focus, setFocus] = useState(0);
  useLayoutEffect(() => {
    const el = box.current!;
    const measure = () => setSize({ w: el.clientWidth, h: el.clientHeight });
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  // While someone points into the map, its tiles stay where they are, even when the scan has newer numbers.
  const shown = held && held.scan_id === folder.scan_id && held.path === folder.path ? held : folder;
  const latest = useRef(folder);
  latest.current = folder;
  const hold = useCallback((on: boolean) => setHeld(on ? latest.current : null), []);
  useEffect(() => { setHeld(null); setFocus(0); }, [folder.path]);

  const tiles = size.w > 0 ? tilesOf(shown, size.w * size.h) : [];
  const rects = squarify(tiles.map((t) => t.value), size.w, size.h);
  const whole = wholeOf(shown.usage?.allocated, shown.items);
  const current = Math.min(focus, Math.max(0, tiles.length - 1));
  // One stop for the Tab key; the arrow keys go from tile to tile, from the largest on.
  const keys = (e: KeyboardEvent<HTMLDivElement>) => {
    const to = e.key === "ArrowRight" || e.key === "ArrowDown" ? current + 1 : e.key === "ArrowLeft" || e.key === "ArrowUp" ? current - 1
      : e.key === "Home" ? 0 : e.key === "End" ? tiles.length - 1 : null;
    if (to == null || to < 0 || to >= tiles.length) return;
    e.preventDefault();
    setFocus(to);
    box.current?.querySelectorAll<HTMLElement>("[data-tile]")[to]?.focus();
  };

  return (
    <div
      ref={box}
      role="group"
      aria-label={`Size map of ${shown.path}, largest first. The table lists the same items.`}
      onKeyDown={keys}
      onPointerEnter={() => hold(true)}
      onPointerLeave={() => hold(false)}
      className={cx("relative h-40 w-full overflow-hidden transition-opacity sm:h-60", busy && "pointer-events-none opacity-50")}
    >
      {tiles.map((t, i) => (
        <TileView key={t.key} tile={t} rect={rects[i]!} whole={whole} tabIndex={i === current ? 0 : -1} onFocus={() => setFocus(i)} onOpen={onOpen} />
      ))}
    </div>
  );
}

function TileView({ tile, rect, whole, tabIndex, onFocus, onOpen }: {
  tile: Tile; rect: { x: number; y: number; w: number; h: number }; whole: number; tabIndex: number; onFocus: () => void; onOpen: (path: string) => void;
}) {
  const it = tile.item;
  const name = it ? it.name : counted(tile.count, "smaller item");
  const amount = `${fmtBytes(tile.value)} · ${percent(tile.value, whole)}`;
  // Two pixels of the card between neighbors, instead of a line around each.
  const w = Math.max(1, rect.w - 2);
  const h = Math.max(1, rect.h - 2);
  const Icon = !it ? null : it.folder ? Folder : FileIcon;
  const label = h >= 24 ? fitted(name, w - 14 - (Icon ? 17 : 0)) : null;
  const second = label && h >= 42 && textWidth(amount, "400 11px") <= w - 14 ? amount : null;
  const about = `${name}, ${amount}${it?.folder ? `, folder with ${counted(it.usage!.files, "file")}` : it ? ", file" : ""}`;
  const shared = {
    "data-tile": true, tabIndex, onFocus, "aria-label": about,
    className: cx(
      "absolute flex flex-col items-start overflow-hidden rounded text-left text-ink-950 transition-[left,top,width,height,filter] duration-300 motion-reduce:transition-none",
      "hover:brightness-108 focus-visible:-outline-offset-3 focus-visible:outline-ink-950",
    ),
    style: { left: rect.x + 1, top: rect.y + 1, width: w, height: h, backgroundColor: it ? shareColor(it) : "var(--color-ink-200)" },
  };
  const content: ReactNode = label && (
    <span aria-hidden className="block px-[7px] pt-1 leading-tight">
      <span className="flex items-center gap-[5px] text-[12px] font-medium whitespace-nowrap">{Icon && <Icon className="size-3 shrink-0" />}{label}</span>
      {second && <span className="block text-[11px] whitespace-nowrap">{second}</span>}
    </span>
  );
  return (
    <Tooltip content={
      <span className="block py-0.5">
        <span className="block text-[13px] font-semibold">{amount}</span>
        <span className="block break-all">{name}</span>
        {it && <span className="block text-ink-300">{it.folder ? `Folder with ${counted(it.usage!.files, "file")}` : "File"}</span>}
      </span>
    }>
      {it?.folder
        ? <button type="button" {...shared} onClick={() => onOpen(it.path)}>{content}</button>
        : <div role="img" {...shared}>{content}</div>}
    </Tooltip>
  );
}

/** What the colors mean, and whether the map is shown. */
export function MapBar({ hidden, onHidden }: { hidden: boolean; onHidden: (hidden: boolean) => void }) {
  return (
    <div className="flex min-h-7 flex-wrap items-center gap-x-4 gap-y-1 text-xs text-ink-600">
      {!hidden && (
        <>
          <Key color={FOLDER}>Folders</Key>
          <Key color={FILE}>Files</Key>
          <Key color="var(--color-ink-200)">Smaller items</Key>
        </>
      )}
      <Button size="sm" variant="ghost" icon={ChartPie} className="ml-auto" aria-expanded={!hidden} onClick={() => onHidden(!hidden)}>{hidden ? "Show the size map" : "Hide the size map"}</Button>
    </div>
  );
}

function Key({ color, children }: { color: string; children: ReactNode }) {
  return <span className="inline-flex items-center gap-1.5"><span aria-hidden className="size-2.5 rounded-[3px]" style={{ backgroundColor: color }} />{children}</span>;
}
