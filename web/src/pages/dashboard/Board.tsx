// The dashboard's cards in their places, and arranging them: move, resize, add, remove, and each card's settings.
// Where a card goes is worked out in lib/dashboardLayout.ts; what a card is, in cards.tsx.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, ChevronsDownUp, GripVertical, MoreHorizontal, Pencil, Plus, RotateCcw, X } from "lucide-react";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent, type ReactNode } from "react";
import { Button, Card, cx, EmptyState, IconButton, Menu, Modal, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { add, clean, COLS, GAP, inReadingOrder, keepHidden, moveTo, nudge, place, resize, same, shift, STEP, stepsFor, stepsHigh, type CardPlace } from "@/lib/dashboardLayout";
import { useMode, useScope, useUser, type AuthStatus } from "@/lib/scope";
import { allowed, builtIn, CARDS, cardDef, minWidth, optionOf, type Base, type CardContext, type CardDef, type Kind } from "./cards";

/** Below this width the cards are one column, in their order. */
const GRID_FROM = 940;
/** A number with one line under it. Tiles are all as high as the tallest, which a line that wraps makes higher. */
const TILE = 112;

type Settings = Partial<Record<Kind, { cards: CardPlace[] } | null>>;
type Heights = Record<string, number>;

/**
 * The technician's layout of a dashboard: their own, else the administrator's default, else the built-in one. The
 * layouts of the page of one client count for every client.
 */
function useLayout(kind: Kind) {
  const user = useUser();
  const { single } = useMode();
  const qc = useQueryClient();
  const key = `dashboard_${kind}`;
  const settings = useQuery({ queryKey: ["settings", "dashboard"], queryFn: () => api.get<Settings>("/settings/dashboard"), staleTime: 60_000, retry: 1 });
  const own = user.preferences?.[key];
  const shared = settings.data?.[kind];
  return useMemo(() => {
    const visible = (cards: CardPlace[]) => cards.filter((c) => allowed(cardDef(c.id), kind, user, single));
    const stored = clean(own, minWidth);
    const standard = visible(clean(shared, minWidth) ?? builtIn(kind, user));
    return {
      // The default is needed only when there is no layout of one's own, so the page waits for it only then.
      ready: !!stored || !settings.isLoading,
      cards: stored ? visible(stored) : standard,
      standard,
      hasShared: !!shared,
      /** Saves the layout as the technician's own. One equal to the default is not kept, so later changes to the default still arrive. */
      save: async (cards: CardPlace[]) => {
        const value = same(cards, standard) ? null : { cards: keepHidden(cards, stored ?? [], (id) => !allowed(cardDef(id), kind, user, single)) };
        await api.patch("/me", { preferences: { [key]: value } });
        qc.setQueryData<AuthStatus>(["auth-status"], (s) => (s?.user ? { ...s, user: { ...s.user, preferences: { ...s.user.preferences, [key]: value } } } : s));
      },
      /** Administrators: the default for technicians without their own layout; null is the built-in one again. */
      setShared: async (cards: CardPlace[] | null) => {
        const next = { ...(await api.get<Settings>("/settings/dashboard")), [kind]: cards && { cards } };
        await api.put("/settings/dashboard", next);
        qc.setQueryData(["settings", "dashboard"], next);
      },
    };
  }, [own, shared, settings.isLoading, kind, user, single, key, qc]);
}

/** What the shown cards need beyond the page's own data, in one request. */
function useCardData(cards: CardPlace[], clientId: number | undefined) {
  const names = cards.map((c) => c.id).filter((id) => cardDef(id)?.loads).sort().join(",");
  return useQuery({
    queryKey: ["dashboard-cards", clientId ?? 0, names],
    queryFn: () => api.get<{ cards: Record<string, any> }>("/dashboard/cards", { cards: names, client_id: clientId }),
    enabled: names !== "",
    refetchInterval: 30_000,
    // A card that is added keeps the others' contents while it loads; another client's are never shown.
    placeholderData: (prev, query) => (query?.queryKey[1] === (clientId ?? 0) ? prev : undefined),
  });
}

/** Reports the height a card's contents need, at once and whenever it changes. The card itself fills its steps. */
function Measured({ id, onHeight, children }: { id: string; onHeight: (id: string, height: number) => void; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const el = ref.current!;
    const read = () => {
      const card = el.firstElementChild, last = card?.lastElementChild;
      onHeight(id, card && last ? Math.ceil(last.getBoundingClientRect().bottom - card.getBoundingClientRect().top + parseFloat(getComputedStyle(card).borderBottomWidth)) : 0);
    };
    const ro = new ResizeObserver(read);
    // The parts of the card are watched, not the card: they are what grows, and they come and go.
    const watch = () => {
      ro.disconnect();
      ro.observe(el);
      for (const part of el.firstElementChild?.children ?? []) ro.observe(part);
      read();
    };
    watch();
    const mo = new MutationObserver(watch);
    mo.observe(el, { childList: true, subtree: true });
    return () => { ro.disconnect(); mo.disconnect(); };
  }, [id, onHeight]);
  return <div ref={ref} className="h-full [&>section]:h-full">{children}</div>;
}

/** A number tile. It fills its place, so the height it needs is read from where its last line ends. */
function Tile({ id, onHeight, children }: { id: string; onHeight: (id: string, height: number) => void; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    const read = () => {
      const last = ref.current?.querySelector(":scope > * > :last-child > :last-child, :scope > div > :last-child");
      const box = last?.parentElement;
      if (last && box) onHeight(id, Math.ceil(last.getBoundingClientRect().bottom - box.getBoundingClientRect().top + parseFloat(getComputedStyle(box).paddingBottom) + 1));
    };
    read();
    const ro = new ResizeObserver(read);
    ro.observe(ref.current!);
    return () => ro.disconnect();
  });
  return <div ref={ref} className="h-full [&>*]:h-full">{children}</div>;
}

// A card with a chosen height fills it, and its contents scroll under its heading.
const FILL = "h-full [&>section]:flex [&>section]:h-full [&>section]:flex-col [&>section>div:last-child]:min-h-0 [&>section>div:last-child]:flex-1 [&>section>div:last-child]:overflow-y-auto";

type Edge = "left" | "right" | "bottom" | "corner";
const EDGES: [Edge, string][] = [
  ["left", "inset-y-2 -left-1.5 w-3 cursor-ew-resize"], ["right", "inset-y-2 -right-1.5 w-3 cursor-ew-resize"],
  ["bottom", "inset-x-2 -bottom-1.5 h-3 cursor-ns-resize"], ["corner", "-right-2 -bottom-2 size-5 cursor-nwse-resize"],
];

/** A page with a dashboard: `header` gets the button that starts arranging. */
export function Board({ kind, base, header }: { kind: Kind; base: Base; header: (customize: ReactNode) => ReactNode }) {
  const scope = useScope();
  const user = useUser();
  const { single } = useMode();
  const { toast, confirm } = useFeedback();
  const layout = useLayout(kind);
  const [draft, setDraft] = useState<CardPlace[] | null>(null);
  const [adding, setAdding] = useState(false);
  const [saving, setSaving] = useState(false);
  const [said, setSaid] = useState("");
  const arranging = draft !== null;
  const cards = draft ?? layout.cards;
  const loaded = useCardData(cards, kind === "client" ? scope.clientId : undefined);

  // The page's width decides between the grid and one column. A callback ref, because the element comes and goes.
  const [width, setWidth] = useState(0);
  const area = useRef<HTMLDivElement | null>(null);
  const observer = useRef<ResizeObserver | null>(null);
  const areaRef = useCallback((el: HTMLDivElement | null) => {
    observer.current?.disconnect();
    area.current = el;
    if (!el) return;
    const read = () => setWidth(el.clientWidth);
    read();
    observer.current = new ResizeObserver(read);
    observer.current.observe(el);
  }, []);
  const grid = width >= GRID_FROM;
  const col = (width + GAP) / COLS;

  const [heights, setHeights] = useState<Heights>({});
  const onHeight = useCallback((id: string, height: number) => setHeights((h) => (h[id] === height ? h : { ...h, [id]: height })), []);
  const tileHeight = stepsHigh(stepsFor(Math.max(TILE, ...cards.filter((c) => cardDef(c.id)?.tile).map((c) => heights[c.id] ?? 0))));
  const heightIn = (list: CardPlace[]) => (id: string) => {
    if (cardDef(id)?.tile) return tileHeight;
    const h = list.find((c) => c.id === id)?.h;
    const steps = h ?? stepsFor(heights[id] ?? 200);
    // A card with nothing to show takes no space, but while arranging it still needs room for its name and buttons.
    return heights[id] === 0 && !arranging ? 0 : stepsHigh(steps);
  };
  const { boxes, height: total } = place(cards, heightIn(cards), GAP);
  const boxOf = new Map(boxes.map((b) => [b.id, b]));

  // The card in hand follows the pointer; its place in the layout shows as an outline.
  const [held, setHeld] = useState<{ id: string; left: number; top: number } | null>(null);
  const stopHold = useRef<(() => void) | null>(null);
  useEffect(() => () => stopHold.current?.(), []);

  // The page keeps its cards in one order while arranging, so the one in hand is never re-inserted (it would lose the
  // pointer or the keyboard focus).
  const order = useRef<string[]>([]);
  if (!arranging) order.current = [];
  else order.current = [...order.current.filter((id) => cards.some((c) => c.id === id)), ...cards.map((c) => c.id).filter((id) => !order.current.includes(id))];
  const drawn = arranging && grid ? order.current.map((id) => cards.find((c) => c.id === id)!) : cards;

  const hold = (e: ReactPointerEvent, id: string, edge?: Edge) => {
    if (e.button !== 0 || !area.current || !draft) return;
    e.preventDefault();
    e.stopPropagation();
    stopHold.current?.();
    const start = draft;
    const heightOf = heightIn(start);
    const card = start.find((c) => c.id === id)!;
    const box = boxOf.get(id)!;
    const origin = area.current.getBoundingClientRect();
    const off = { x: e.clientX - origin.left - card.x * col, y: e.clientY - origin.top - box.top };
    const grab = { right: (card.x + card.w) * col - (e.clientX - origin.left), bottom: box.top + box.height - (e.clientY - origin.top) };
    const at = { x: e.clientX, y: e.clientY };
    const scroller = area.current.closest("main");
    let moved = false;
    const apply = () => {
      const r = area.current?.getBoundingClientRect();
      if (!r || !moved) return;
      const x = at.x - r.left, y = at.y - r.top;
      if (!edge) {
        const left = x - off.x, top = y - off.y;
        setHeld({ id, left, top });
        setDraft(moveTo(start, id, Math.round(left / col), Math.max(0, top), heightOf, GAP));
        return;
      }
      setDraft(resize(start, id, {
        left: edge === "left" ? Math.round((x - off.x) / col) : undefined,
        right: edge === "right" || edge === "corner" ? Math.round((x + grab.right) / col) : undefined,
        h: edge === "bottom" || edge === "corner" ? (y + grab.bottom - box.top + GAP) / STEP : undefined,
      }, minWidth));
    };
    const onMove = (ev: PointerEvent) => {
      if (!moved && Math.hypot(ev.clientX - at.x, ev.clientY - at.y) < 4) return;
      moved = true;
      at.x = ev.clientX;
      at.y = ev.clientY;
      apply();
    };
    // Near the top or bottom of the page, the page scrolls along.
    let frame = 0;
    const tick = () => {
      if (scroller && moved) {
        const r = scroller.getBoundingClientRect();
        const by = at.y < r.top + 60 ? -10 : at.y > r.bottom - 60 ? 10 : 0;
        const before = scroller.scrollTop;
        if (by) scroller.scrollTop += by;
        if (scroller.scrollTop !== before) apply();
      }
      frame = requestAnimationFrame(tick);
    };
    const stop = () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", stop);
      window.removeEventListener("pointercancel", undo);
      window.removeEventListener("keydown", onKey, true);
      stopHold.current = null;
      setHeld(null);
    };
    const undo = () => { stop(); setDraft(start); };
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape") return;
      ev.preventDefault();
      ev.stopPropagation();
      undo();
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", stop);
    window.addEventListener("pointercancel", undo);
    window.addEventListener("keydown", onKey, true);
    stopHold.current = stop;
    frame = requestAnimationFrame(tick);
  };

  const describe = (list: CardPlace[], id: string) => {
    const i = list.findIndex((c) => c.id === id);
    const c = list[i];
    return c ? `${cardDef(id)?.title}: card ${i + 1} of ${list.length}, from column ${c.x + 1}, ${c.w} of ${COLS} columns wide` : "";
  };
  const change = (next: CardPlace[], id: string) => { setDraft(next); setSaid(describe(next, id)); };
  const onKeyDown = (e: React.KeyboardEvent, c: CardPlace) => {
    const dir = ({ ArrowLeft: "left", ArrowRight: "right", ArrowUp: "up", ArrowDown: "down" } as const)[e.key as "ArrowLeft"];
    if (!dir || !draft) return;
    e.preventDefault();
    if (!e.shiftKey) return change(nudge(draft, c.id, dir, heightIn(draft), GAP), c.id);
    if (dir === "left" || dir === "right") return change(resize(draft, c.id, { right: c.x + c.w + (dir === "left" ? -1 : 1) }, minWidth), c.id);
    if (cardDef(c.id)?.tile) return;
    change(resize(draft, c.id, { h: stepsFor(boxOf.get(c.id)!.height) + (dir === "up" ? -1 : 1) }, minWidth), c.id);
  };
  const patch = (id: string, fn: (c: CardPlace) => CardPlace) => setDraft((d) => d && d.map((c) => (c.id === id ? fn(c) : c)));
  const remove = (id: string) => { setDraft((d) => d && d.filter((c) => c.id !== id)); setSaid(`${cardDef(id)?.title} removed`); };
  const setOption = (def: CardDef, key: "rows" | "days", value: number) => patch(def.id, ({ opts, ...c }) => {
    const { [key]: _, ...rest } = opts ?? {};
    const next = value === def[key]!.initial ? rest : { ...rest, [key]: value };
    return Object.keys(next).length ? { ...c, opts: next } : c;
  });

  const last = useRef<string | null>(null);
  const addCard = (def: CardDef) => {
    setDraft((d) => d && add(d, { id: def.id, w: def.w }, heightIn(d), GAP));
    last.current = def.id;
    setSaid(`${def.title} added`);
  };
  const closeAdding = () => {
    setAdding(false);
    const id = last.current;
    last.current = null;
    if (id) requestAnimationFrame(() => area.current?.querySelector(`[data-card="${id}"]`)?.scrollIntoView({ block: "center", behavior: "smooth" }));
  };

  const finish = async () => {
    if (!draft) return;
    const next = grid && !same(draft, layout.standard) ? inReadingOrder(draft, heightIn(draft), GAP) : draft;
    if (same(draft, layout.cards)) return setDraft(null);
    setSaving(true);
    try {
      await layout.save(next);
      setDraft(null);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setSaving(false);
    }
  };
  const where = kind === "client" ? "the page of each client" : "this dashboard";
  const share = async (cards: CardPlace[] | null) => {
    const ok = await confirm(cards
      ? { title: "Make this the default?", message: `Technicians who have not arranged ${where} themselves get this layout. Cards their role does not allow are left out.`, confirmLabel: "Make default" }
      : { title: "Go back to the built-in default?", message: `Technicians who have not arranged ${where} themselves get the layout IT-Kajigger comes with.`, confirmLabel: "Use built-in" });
    if (!ok) return;
    try {
      await layout.setShared(cards);
      toast(cards ? "This layout is now the default" : "The built-in layout is the default again");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const draw = (c: CardPlace, def: CardDef) => {
    let data: any;
    if (def.loads) {
      data = loaded.data?.cards[c.id];
      if (!data || data.error) {
        const waiting = !data && (loaded.isFetching || loaded.isPending) && !loaded.isError;
        return <Card title={def.title}><p className="py-4 text-center text-[13px] text-ink-500">{waiting ? "Loading…" : "This card could not be loaded."}</p></Card>;
      }
    }
    const ctx: CardContext = { kind, base, scope, user, single, data, rows: optionOf(def, c, "rows"), days: optionOf(def, c, "days") };
    return def.render(ctx);
  };

  const options = (c: CardPlace, def: CardDef) => (["rows", "days"] as const).filter((key) => def[key]).map((key) => (
    <select key={key} aria-label={`${def.title}: ${key}`} value={optionOf(def, c, key)} onChange={(e) => setOption(def, key, Number(e.target.value))}
      className="h-6 rounded border border-ink-200 bg-white px-1 text-[12px] text-ink-700">
      {def[key]!.choices.map((n) => <option key={n} value={n}>{key === "rows" ? `Up to ${n} rows` : `${n} days`}</option>)}
    </select>
  ));

  const customize = !arranging && layout.ready && <Button icon={Pencil} onClick={() => setDraft(layout.cards)}>Customize</Button>;
  return (
    <>
      {header(customize)}
      {arranging && (
        <div className="sticky top-0 z-30 mb-4 flex flex-wrap items-center gap-2 rounded-xl border border-brand-200 bg-brand-50 px-3 py-2 shadow-card" role="toolbar" aria-label="Arrange the dashboard">
          <Button icon={Plus} onClick={() => setAdding(true)}>Add card</Button>
          <Button variant="ghost" icon={RotateCcw} disabled={same(cards, layout.standard)} onClick={() => { setDraft(layout.standard); setSaid("Default layout"); }}>Reset to default</Button>
          {user.role === "admin" && (
            <Menu align="start" trigger={<IconButton label="Default for everyone" icon={MoreHorizontal} variant="ghost" />} items={[
              { heading: "Technicians without their own layout" },
              { label: "Give them this layout", onSelect: () => void share(cards) },
              { label: "Give them the built-in layout", disabled: !layout.hasShared, onSelect: () => void share(null) },
            ]} />
          )}
          <span className="hidden text-[12.5px] text-ink-600 xl:inline">{kind === "client" ? "This layout is used for every client." : ""}</span>
          <span className="ml-auto flex gap-2">
            <Button onClick={() => setDraft(null)} disabled={saving}>Cancel</Button>
            <Button variant="primary" onClick={() => void finish()} loading={saving}>Done</Button>
          </span>
        </div>
      )}
      <p className="sr-only" role="status">{said}</p>
      <div ref={areaRef} className="relative" style={grid && layout.ready ? { height: total + (arranging ? 120 : 0) } : undefined}>
        {width > 0 && layout.ready && (
          cards.length === 0 ? (
            <Card><EmptyState title="No cards here" action={arranging ? <Button icon={Plus} onClick={() => setAdding(true)}>Add card</Button> : undefined}>{!arranging && "Customize adds some."}</EmptyState></Card>
          ) : grid ? <>
            {held && (() => {
              const c = cards.find((k) => k.id === held.id)!;
              const b = boxOf.get(held.id)!;
              return <div className="absolute rounded-xl border-2 border-dashed border-brand-300 bg-brand-50" style={{ left: c.x * col, top: b.top, width: c.w * col - GAP, height: b.height }} />;
            })()}
            {drawn.map((c) => {
              const def = cardDef(c.id)!;
              const b = boxOf.get(c.id)!;
              const inHand = held?.id === c.id;
              const fixed = def.tile || c.h !== undefined;
              return (
                <div key={c.id} data-card={c.id} className={cx("@container absolute", arranging && !inHand && "transition-[left,top] duration-150 motion-reduce:transition-none", inHand && "z-20 opacity-95")}
                  style={{ left: inHand ? held.left : c.x * col, top: inHand ? held.top : b.top, width: c.w * col - GAP, height: b.height }}>
                  <div inert={arranging} className={c.h !== undefined && !def.tile ? FILL : "h-full"}>
                    {def.tile ? <Tile id={c.id} onHeight={onHeight}>{draw(c, def)}</Tile> : fixed ? draw(c, def) : <Measured id={c.id} onHeight={onHeight}>{draw(c, def)}</Measured>}
                  </div>
                  {arranging && (
                    <div className={cx("absolute inset-0 cursor-grab rounded-xl ring-2 ring-brand-300", inHand && "cursor-grabbing shadow-pop ring-brand-500")}
                      // A finger on a card scrolls the page; only the handle picks the card up.
                      onPointerDown={(e) => e.pointerType === "mouse" && hold(e, c.id)}>
                      <div className={cx("flex items-center gap-1 rounded-t-xl border-b border-brand-200 bg-brand-50 px-1", def.tile ? "h-9" : "h-[42px]")}>
                        <button type="button" aria-label={`Move ${def.title}`} title="Arrow keys move the card. Shift and an arrow key resize it." onPointerDown={(e) => hold(e, c.id)} onKeyDown={(e) => onKeyDown(e, c)}
                          className="flex size-7 shrink-0 cursor-grab touch-none items-center justify-center rounded text-ink-500 hover:bg-brand-100">
                          <GripVertical className="size-4" />
                        </button>
                        <span className="min-w-0 flex-1 truncate text-[12.5px] font-medium text-ink-800">{def.title}</span>
                        <span className="flex shrink-0 items-center gap-1" onPointerDown={(e) => e.stopPropagation()}>
                          {options(c, def)}
                          {c.h !== undefined && <IconButton size="sm" variant="ghost" label={`Fit the height of ${def.title} to its contents`} icon={ChevronsDownUp} onClick={() => patch(c.id, ({ h: _, ...rest }) => rest)} />}
                          <IconButton size="sm" variant="ghost" label={`Remove ${def.title}`} icon={X} onClick={() => remove(c.id)} />
                        </span>
                      </div>
                      {EDGES.filter(([edge]) => !def.tile || edge === "left" || edge === "right").map(([edge, cls]) => (
                        <div key={edge} data-edge={edge} className={cx("absolute touch-none rounded-full hover:bg-brand-400/50", cls)} onPointerDown={(e) => hold(e, c.id, edge)} />
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </> : arranging ? (
            <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white shadow-card">
              {cards.map((c, i) => {
                const def = cardDef(c.id)!;
                const move = (by: -1 | 1) => change(shift(cards, c.id, by), c.id);
                return (
                  <li key={c.id} data-card={c.id} className="flex flex-wrap items-center gap-2 px-3 py-2">
                    <def.icon className="size-4 shrink-0 text-ink-400" />
                    <span className="min-w-0 flex-1 text-sm text-ink-900">{def.title}</span>
                    {options(c, def)}
                    <IconButton variant="ghost" label={`Move ${def.title} up`} icon={ArrowUp} disabled={i === 0} onClick={() => move(-1)} />
                    <IconButton variant="ghost" label={`Move ${def.title} down`} icon={ArrowDown} disabled={i === cards.length - 1} onClick={() => move(1)} />
                    <IconButton variant="ghost" label={`Remove ${def.title}`} icon={X} onClick={() => remove(c.id)} />
                  </li>
                );
              })}
            </ul>
          ) : (
            <Stack cards={cards} draw={draw} />
          )
        )}
      </div>
      {arranging && adding && <AddCards kind={kind} shown={cards} onAdd={addCard} onClose={closeAdding} />}
    </>
  );
}

/** One column: every card at the page's width, with numbers that follow each other side by side. */
function Stack({ cards, draw }: { cards: CardPlace[]; draw: (c: CardPlace, def: CardDef) => ReactNode }) {
  const groups: CardPlace[][] = [];
  for (const c of cards) {
    const prev = groups[groups.length - 1];
    if (cardDef(c.id)!.tile && prev && cardDef(prev[0]!.id)!.tile) prev.push(c);
    else groups.push([c]);
  }
  return (
    <div className="@container">
      <div className="space-y-4 [&>:empty]:hidden">
        {groups.map((g) => {
          const def = cardDef(g[0]!.id)!;
          if (!def.tile) return <div key={g[0]!.id} className="@container has-[>:empty]:hidden">{draw(g[0]!, def)}</div>;
          return (
            // Two in a row, an odd last one across both; all in one row where they fit.
            <div key={g[0]!.id} className={cx("grid grid-cols-2 gap-3 [&>*]:min-w-0", g.length <= 5 ? "@2xl:grid-flow-col @2xl:auto-cols-fr @2xl:grid-cols-none @max-2xl:[&>*:last-child:nth-child(odd)]:col-span-2" : "[&>*:last-child:nth-child(odd)]:col-span-2")}>
              {g.map((c) => <div key={c.id} className="[&>*]:h-full">{draw(c, cardDef(c.id)!)}</div>)}
            </div>
          );
        })}
      </div>
    </div>
  );
}

/** The cards that are not on the dashboard yet, each with what it is for. */
function AddCards({ kind, shown, onAdd, onClose }: { kind: Kind; shown: CardPlace[]; onAdd: (def: CardDef) => void; onClose: () => void }) {
  const user = useUser();
  const { single } = useMode();
  const have = new Set(shown.map((c) => c.id));
  const left = CARDS.filter((d) => !have.has(d.id) && allowed(d, kind, user, single));
  const groups = [...new Set(left.map((d) => d.group))];
  return (
    <Modal open onClose={onClose} title="Add cards" size="lg" footer={<Button variant="primary" onClick={onClose}>Close</Button>}>
      {left.length === 0 && <p className="py-6 text-center text-[13px] text-ink-500">Every card is on the dashboard.</p>}
      <div className="space-y-5">
        {groups.map((g) => (
          <section key={g}>
            <h3 className="mb-1.5 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{g}</h3>
            <ul className="grid gap-2 sm:grid-cols-2">
              {left.filter((d) => d.group === g).map((d) => (
                <li key={d.id} className="flex items-start gap-3 rounded-lg border border-ink-200 px-3 py-2.5">
                  <d.icon className="mt-0.5 size-4 shrink-0 text-ink-400" />
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-medium text-ink-900">{d.title}</p>
                    <p className="text-[12.5px] text-ink-500">{d.about}</p>
                  </div>
                  <Button size="sm" icon={Plus} aria-label={`Add ${d.title}`} onClick={() => onAdd(d)}>Add</Button>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </Modal>
  );
}
