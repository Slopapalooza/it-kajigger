import * as Popover from "@radix-ui/react-popover";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { BookOpen, Building2, Check, ChevronDown, ChevronRight, Contact, Globe, KeyRound, LogOut, type LucideIcon, Menu as MenuIcon, Monitor, PanelLeftClose, PanelLeftOpen, Plus, Search, SlidersHorizontal, Sparkles, SquareTerminal, Ticket, UserCog, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { PageBoundary } from "@/components/ErrorPage";
import { AddDeviceDialog, useAddDevice } from "@/pages/rmm/AddDevice";
import { Badge, Button, cx, Menu, Tooltip, useDebounced, type MenuItem } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { initials, titleCase } from "@/lib/format";
import { can, useAuthStatus, useCan, useMode, useScope, useUser, type Client } from "@/lib/scope";
import { WaitingToasts } from "@/pages/jit/WaitingToasts";
import { TimerChip } from "@/pages/psa/time";
import { HattiePopup, onGizmo, useGizmoClicks } from "./GizmoEasterEgg";
import { NAV, navFor, type Counts, type NavLeaf, type NavNode, type NavSection } from "./nav";
import SystemBanners from "./SystemBanners";
import WhatsNew from "./WhatsNew";

function useStored<T>(key: string, initial: T): [T, (v: T) => void] {
  const [v, setV] = useState<T>(() => {
    try {
      const raw = localStorage.getItem(key);
      return raw ? (JSON.parse(raw) as T) : initial;
    } catch {
      return initial;
    }
  });
  return [v, (next) => {
    setV(next);
    try {
      localStorage.setItem(key, JSON.stringify(next));
    } catch { /* storage unavailable */ }
  }];
}

/** Badge counts for the sidebar: client-scoped when a client is selected. */
function useCounts(): Counts {
  const { clientId } = useScope();
  const { data } = useQuery({
    queryKey: ["nav-counts", clientId ?? 0],
    queryFn: async () => {
      const res = clientId
        ? await api.get<{ counts: Counts; expiring: unknown[] }>(`/clients/${clientId}/overview`)
        : await api.get<{ counts: Counts }>("/dashboard");
      return { ...res.counts, expiring: "expiring" in res ? (res.expiring as unknown[]).length : 0 } as Counts;
    },
    refetchInterval: 60_000,
  });
  // Admin access counts come from their own endpoint, only for technicians who may see them. A failure (an older
  // server, a role change) just leaves the badges off.
  const canJit = useCan("jit.view");
  const jit = useQuery({
    queryKey: ["jit", "nav-counts", clientId ?? 0],
    queryFn: () => api.get<{ awaiting_approval?: number; closure_unverified?: number | null }>("/jit/summary", clientId ? { client_id: clientId } : {}),
    enabled: canJit,
    refetchInterval: 30_000,
    retry: false,
  });
  // People waiting for remote support with a code (GET /rmm/remote/support), for technicians who may connect to them.
  const canSupport = useCan("remote.support");
  const support = useQuery({
    queryKey: ["rmm-support", "nav-count", clientId ?? 0],
    queryFn: () => api.get<{ total: number }>("/rmm/remote/support", { state: "waiting", limit: 1, ...(clientId ? { client_id: clientId } : {}) }),
    enabled: canSupport,
    refetchInterval: 20_000,
    retry: false,
  });
  return useMemo(
    () => ({ ...(data ?? {}), jit_awaiting: jit.data?.awaiting_approval ?? 0, jit_cleanup: jit.data?.closure_unverified ?? 0, support_waiting: support.data?.total ?? 0 }),
    [data, jit.data, support.data],
  );
}

function useMediaQuery(query: string) {
  const [match, setMatch] = useState(() => window.matchMedia(query).matches);
  useEffect(() => {
    const mq = window.matchMedia(query);
    const on = () => setMatch(mq.matches);
    on();
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [query]);
  return match;
}

export default function AppShell() {
  // "Collapsed" is the icons-only rail. It only applies on wide screens; small screens keep the slide-out drawer.
  const [collapsed, setCollapsed] = useStored("kj.sidebar.collapsed", false);
  const wide = useMediaQuery("(min-width: 1024px)");
  const [mobileOpen, setMobileOpen] = useState(false);
  const [whatsNew, setWhatsNew] = useState(false);
  const location = useLocation();
  useEffect(() => setMobileOpen(false), [location.pathname]);
  useEffect(() => {
    if (!mobileOpen) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setMobileOpen(false); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [mobileOpen]);

  return (
    <div className="flex h-screen overflow-hidden">
      <Sidebar rail={collapsed && wide} onToggleRail={() => setCollapsed(!collapsed)} mobileOpen={mobileOpen} onCloseMobile={() => setMobileOpen(false)} />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopBar onOpenMobile={() => setMobileOpen(true)} onWhatsNew={() => setWhatsNew(true)} />
        <SystemBanners />
        <WaitingToasts />
        <main className="min-h-0 flex-1 overflow-y-auto">
          <div className="mx-auto max-w-[1600px] px-4 py-5 sm:px-6">
            <PageBoundary>
              <Outlet />
            </PageBoundary>
          </div>
        </main>
        <AddDeviceDialog />
        <WhatsNew open={whatsNew} onClose={() => setWhatsNew(false)} />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- sidebar

type Match = { label: string; path: string; where: string; icon?: LucideIcon };

/** The menu for the current operating mode (single company mode hides MSP-only entries). */
function useNav(): NavSection[] {
  const { single } = useMode();
  return useMemo(() => navFor(single), [single]);
}

/** Who sees a menu entry: admin-only items and permission checks. */
function useVisible() {
  const user = useUser();
  return (n: { admin?: boolean; perm?: string | string[] }) => (!n.admin || user.role === "admin") && (!n.perm || can(user, n.perm));
}

const tokens = (...parts: string[]) => parts.join(" ").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
/** Every typed word starts a word of the text ("vat" finds "VAT", not "reservations"). */
const covers = (words: string[], toks: string[]) => words.every((w) => toks.some((t) => t.startsWith(w)));

/**
 * Menu search: every item whose label, section, heading, or keywords start with each typed word. Items whose own
 * label matches come first ("sla" lists SLAs before Client settings, which only mentions SLAs).
 */
function menuMatches(q: string, visible: (n: { admin?: boolean; perm?: string | string[] }) => boolean, nav: NavSection[]): Match[] {
  const words = tokens(q);
  const matches: (Match & { rank: number })[] = [];
  if (!words.length) return matches;
  const seen = new Set<string>();
  // Several shortcuts may open the same page (different cards on one tab); list each once.
  const add = (m: Match, label: string) => {
    const k = m.path + "|" + m.label;
    if (!seen.has(k)) { seen.add(k); matches.push({ ...m, rank: covers(words, tokens(label)) ? 0 : 1 }); }
  };
  for (const s of nav.filter(visible)) {
    if (s.path) {
      if (covers(words, tokens(s.label, s.keywords ?? ""))) add({ label: s.label, path: s.path, where: "", icon: s.icon }, s.label);
      continue;
    }
    let heading = "";
    for (const n of s.children ?? []) {
      if ("heading" in n) { heading = n.heading; continue; }
      const leaves: (NavLeaf & { group?: string })[] = "children" in n ? n.children.map((c) => ({ ...c, group: n.label })) : [n];
      for (const l of leaves) {
        if (!visible(l)) continue;
        if (covers(words, tokens(s.label, heading, l.group ?? "", l.label, l.keywords ?? ""))) {
          add({ label: l.label, path: l.path, where: [s.label, l.group ?? heading].filter(Boolean).join(" › "), icon: l.icon ?? s.icon }, l.label);
        }
      }
    }
  }
  return matches.sort((a, b) => a.rank - b.rank); // stable: menu order within each rank
}

/** The "Find in menu" box and its results, shared by the full sidebar and the rail's search flyout. */
function MenuSearch({ onGo, autoFocus, children }: { onGo: (path: string) => void; autoFocus?: boolean; children?: ReactNode }) {
  const visible = useVisible();
  const [q, setQ] = useState("");
  const [sel, setSel] = useState(0);
  const nav = useNav();
  const matches = menuMatches(q, visible, nav);
  const go = (path: string) => { setQ(""); onGo(path); };
  return (
    <>
      <div className="relative shrink-0 border-b border-white/5 px-3 py-2.5">
        <Search className="pointer-events-none absolute top-1/2 left-5.5 size-3.5 -translate-y-1/2 text-ink-400" />
        <input
          autoFocus={autoFocus}
          value={q}
          onChange={(e) => { setQ(e.target.value); setSel(0); }}
          onKeyDown={(e) => {
            if (e.key === "Escape" && q) { e.stopPropagation(); setQ(""); }
            else if (e.key === "ArrowDown") { e.preventDefault(); setSel((v) => Math.min(v + 1, matches.length - 1)); }
            else if (e.key === "ArrowUp") { e.preventDefault(); setSel((v) => Math.max(v - 1, 0)); }
            else if (e.key === "Enter" && matches[sel]) go(matches[sel].path);
          }}
          placeholder="Find in menu…"
          aria-label="Find in menu"
          className="h-8 w-full rounded-md border border-white/10 bg-white/5 pr-7 pl-8 text-[13px] text-white placeholder:text-ink-400 focus:border-brand-400 focus:bg-white/10 focus:outline-none"
        />
        {q && <button type="button" aria-label="Clear" onClick={() => setQ("")} className="absolute top-1/2 right-5 -translate-y-1/2 text-ink-400 hover:text-white"><X className="size-3.5" /></button>}
      </div>
      {q.trim() ? (
        <div className="sidebar-scroll min-h-0 flex-1 overflow-y-auto py-2">
          {matches.length === 0 ? <p className="px-4 py-3 text-[13px] text-ink-400">Nothing in the menu matches.</p> : (
            <ul role="listbox" aria-label="Menu matches">
              {matches.map((m, i) => (
                <li key={m.path + "|" + m.label} role="option" aria-selected={i === sel}>
                  <button type="button" onMouseEnter={() => setSel(i)} onClick={() => go(m.path)}
                    className={cx("flex w-full items-center gap-3 px-4 py-[7px] text-left transition-colors", i === sel ? "bg-white/[0.08] text-white" : "text-ink-300 hover:bg-white/5")}>
                    {m.icon && <m.icon className={cx("size-4 shrink-0", i === sel ? "text-brand-300" : "text-ink-400")} />}
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-[13.5px]">{m.label}</span>
                      {m.where && <span className="block truncate text-[11.5px] text-ink-400">{m.where}</span>}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      ) : children}
    </>
  );
}

/** Every page path in the menu, so a page under one entry's path ("/jit/rules" under "/jit") marks only its own entry. */
const PAGE_PATHS = NAV.flatMap((s) => [s.path, ...(s.children ?? []).flatMap((n) => ("children" in n ? n.children.map((c) => c.path) : "path" in n ? [n.path] : []))])
  .filter((p): p is string => !!p && !p.includes("?"));

/** Visible menu entries that open one tab of a page. */
const TAB_ENTRIES = NAV.flatMap((s) => s.children ?? []).filter((n): n is NavLeaf => "path" in n && n.path.includes("?") && !n.searchOnly).map((n) => n.path);

function Sidebar({ rail, onToggleRail, mobileOpen, onCloseMobile }: { rail: boolean; onToggleRail: () => void; mobileOpen: boolean; onCloseMobile: () => void }) {
  const counts = useCounts();
  const visible = useVisible();
  const nav = useNav();
  const { base, clientId } = useScope();
  const location = useLocation();
  const navigate = useNavigate();
  const rel = (location.pathname.slice(base.length) || "/").replace(/\/$/, "") || "/";
  const [open, setOpen] = useStored<Record<string, boolean>>("kj.sidebar.open", { desk: true, rmm: true });
  const navRef = useRef<HTMLElement>(null);
  /** Set when the page changes: the next render brings the current page's entry into view. */
  const reveal = useRef(true);

  // A menu entry for one tab of a page ("/products?tab=tax-rates") is the active one on that tab, instead of the page's own entry.
  const onTab = (path: string) => {
    const [p, query] = path.split("?");
    return !!query && rel === p && new URLSearchParams(location.search).toString().includes(query);
  };
  const isActive = (path: string) => {
    if (path.includes("?")) return onTab(path);
    if (TAB_ENTRIES.some((t) => t.startsWith(path + "?") && onTab(t))) return false;
    if (path === "/") return rel === "/";
    if (rel === path) return true;
    return rel.startsWith(path + "/") && !PAGE_PATHS.some((p) => p.length > path.length && (rel === p || rel.startsWith(p + "/")));
  };
  const sectionActive = (s: NavSection) =>
    !!s.children?.some((n) => ("path" in n && isActive(n.path)) || ("children" in n && n.children.some((c) => isActive(c.path))));

  // Open the section (and sub-group) containing the current page.
  useEffect(() => {
    const next = { ...open };
    let changed = false;
    for (const s of nav) {
      if (!s.children || !sectionActive(s)) continue;
      if (!next[s.id]) { next[s.id] = true; changed = true; }
      for (const n of s.children) {
        if ("children" in n && n.children.some((c) => isActive(c.path)) && !next[n.id]) { next[n.id] = true; changed = true; }
      }
    }
    if (changed) setOpen(next);
    reveal.current = true;
  }, [rel]); // eslint-disable-line react-hooks/exhaustive-deps

  // A section opened lower down (Admin access, Administration) can sit below the sidebar's edge, so it looks closed:
  // scroll the menu to the current page's entry. Only after a change of page, never when a section is toggled.
  useEffect(() => {
    if (!reveal.current) return;
    const nav = navRef.current;
    // Not there yet while the section is opening: the render that opens it tries again.
    const item = nav?.querySelector<HTMLElement>("[data-active]");
    if (!nav || !item) return;
    reveal.current = false;
    const top = item.getBoundingClientRect().top - nav.getBoundingClientRect().top + nav.scrollTop;
    if (top < nav.scrollTop || top + item.offsetHeight > nav.scrollTop + nav.clientHeight) {
      nav.scrollTop = top - (nav.clientHeight - item.offsetHeight) / 2;
    }
  });

  const toggle = (id: string) => {
    reveal.current = false;
    setOpen({ ...open, [id]: !open[id] });
  };
  /** A section's visible items, without headings that have nothing under them. */
  const shown = (children: NavNode[]) => {
    const out = children.filter((n) => "heading" in n || !("path" in n) || (visible(n) && !n.searchOnly));
    return out.filter((n, i) => !("heading" in n) || (i + 1 < out.length && !("heading" in out[i + 1])));
  };
  const href = (path: string) => base + (path === "/" ? "" : path) || "/";
  const go = (path: string) => {
    navigate(href(path));
    onCloseMobile();
  };
  const sections = nav.filter((s) => visible(s) && !s.searchOnly && (!s.clientOnly || !!clientId));
  const gizmo = useGizmoClicks();

  return (
    <>
      {mobileOpen && <div className="fixed inset-0 z-30 bg-ink-950/50 lg:hidden" onClick={onCloseMobile} />}
      <aside
        className={cx(
          "fixed inset-y-0 left-0 z-40 flex flex-col bg-ink-900 text-ink-200 transition-[width,transform] duration-150 lg:static lg:translate-x-0 print:hidden",
          rail ? "lg:w-[60px]" : "lg:w-[252px]",
          mobileOpen ? "w-[272px] translate-x-0" : "w-[272px] -translate-x-full",
        )}
      >
        <div className={cx("flex h-14 shrink-0 items-center border-b border-white/5", rail ? "justify-center" : "px-4")}>
          <Link to={base || "/"} aria-label="IT-Kajigger home" className="flex items-center gap-2.5" onClick={(e) => { if (onGizmo(e, rail)) gizmo.click(); }}>
            {rail ? <img src={`${import.meta.env.BASE_URL}favicon.svg`} alt="" className="size-7" /> : <img src={`${import.meta.env.BASE_URL}logo-on-dark.svg`} alt="" className="h-[26px] w-auto" />}
          </Link>
          <HattiePopup open={gizmo.shown} onClose={gizmo.hide} />
          <button type="button" onClick={onCloseMobile} aria-label="Close menu" className="-mr-1.5 ml-auto rounded-md p-1.5 text-ink-400 hover:bg-white/5 hover:text-white lg:hidden">
            <X className="size-5" />
          </button>
        </div>

        {rail ? (
          <>
            <RailSearch onGo={go} />
            <nav className="sidebar-scroll min-h-0 flex-1 overflow-x-hidden overflow-y-auto py-1" aria-label="Main">
              {sections.map((s) => {
                const badge = s.badge ? counts[s.badge] ?? 0 : 0;
                if (s.path) {
                  return (
                    <Tooltip key={s.id} content={s.label} side="right">
                      <NavLink to={href(s.path)} end aria-label={s.label} className={railItem(isActive(s.path))}>
                        <RailIcon icon={s.icon} active={isActive(s.path)} badge={badge} />
                      </NavLink>
                    </Tooltip>
                  );
                }
                return (
                  <RailSection key={s.id} section={s} active={sectionActive(s)} badge={badge} wide={shown(s.children!).length > 20}>
                    {/* Each heading with its items stays in one column of a two-column flyout. */}
                    {(close) => byHeading(shown(s.children!)).map((group, g) => (
                      <div key={g} className="break-inside-avoid">
                        {group.map((n, i) => <FlyNode key={i} node={n} href={href} isActive={isActive} counts={counts} onPick={close} />)}
                      </div>
                    ))}
                  </RailSection>
                );
              })}
            </nav>
          </>
        ) : (
          <MenuSearch onGo={go}>
            <nav ref={navRef} className="sidebar-scroll min-h-0 flex-1 overflow-y-auto py-2" aria-label="Main">
              {sections.map((s) => {
                const badge = s.badge ? counts[s.badge] : 0;
                if (s.path) {
                  return <SideLink key={s.id} to={href(s.path)} icon={s.icon} label={s.label} active={isActive(s.path)} top />;
                }
                const expanded = !!open[s.id];
                const active = sectionActive(s);
                // An open section whose own item shows the same count does not repeat it on its header.
                const repeated = expanded && !!s.badge && shown(s.children!).some((n) => "badge" in n && n.badge === s.badge);
                return (
                  <div key={s.id} className="border-t border-white/5 first:border-0">
                    <button
                      onClick={() => toggle(s.id)}
                      aria-expanded={expanded}
                      className={cx(
                        "group relative flex w-full items-center gap-3 px-4 py-2.5 text-left text-[14px] font-medium transition-colors hover:bg-white/5",
                        active ? "text-white" : "text-ink-200",
                      )}
                    >
                      <s.icon className={cx("size-[18px] shrink-0", active ? "text-brand-300" : "text-ink-400 group-hover:text-ink-200")} />
                      <span className="flex-1 truncate">{s.label}</span>
                      {badge > 0 && !repeated && <CountPill n={badge} />}
                      <ChevronRight className={cx("size-4 text-ink-500 transition-transform", expanded && "rotate-90")} />
                    </button>
                    {expanded && (
                      <div className="pb-2">
                        {shown(s.children!).map((n, i) => (
                          <SideNode key={i} node={n} base={base} isActive={isActive} counts={counts} open={open} toggle={toggle} />
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </nav>
          </MenuSearch>
        )}

        {/* The one control for switching between the full menu and the icon rail (wide screens only). */}
        <div className="hidden shrink-0 border-t border-white/5 lg:block">
          {rail ? (
            <Tooltip content="Expand menu" side="right">
              <button type="button" onClick={onToggleRail} aria-label="Expand menu" className="flex h-11 w-full items-center justify-center text-ink-400 transition-colors hover:bg-white/5 hover:text-white">
                <PanelLeftOpen className="size-[18px]" />
              </button>
            </Tooltip>
          ) : (
            <button type="button" onClick={onToggleRail} className="flex h-11 w-full items-center gap-3 px-4 text-left text-[13px] text-ink-400 transition-colors hover:bg-white/5 hover:text-white">
              <PanelLeftClose className="size-[18px] shrink-0" />
              <span className="flex-1 whitespace-nowrap">Collapse to icons</span>
            </button>
          )}
        </div>
      </aside>
    </>
  );
}

// ---------------------------------------------------------------- icon rail

const railItem = (active: boolean) =>
  cx(
    "group relative flex h-10 w-full items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-brand-400",
    active ? "bg-white/[0.08]" : "hover:bg-white/5 data-[state=open]:bg-white/5",
  );

function RailIcon({ icon: Icon, active, badge }: { icon: LucideIcon; active: boolean; badge: number }) {
  return (
    <>
      {active && <span className="absolute inset-y-1 left-0 w-[3px] rounded-r bg-brand-400" />}
      <Icon className={cx("size-[18px] shrink-0", active ? "text-brand-300" : "text-ink-400 group-hover:text-ink-200 group-data-[state=open]:text-ink-200")} />
      {badge > 0 && (
        <span className="absolute top-1 left-[31px] h-4 min-w-4 rounded-full bg-red-600 px-1 text-center text-[10px] leading-4 font-semibold text-white ring-2 ring-ink-900">
          {badge > 99 ? "99+" : badge}
        </span>
      )}
    </>
  );
}

const flyPanel = "animate-in z-50 overflow-y-auto rounded-lg border border-white/10 bg-ink-900 text-ink-200 shadow-pop";

/** Arrow keys, Home, and End move between the links in a flyout. */
function flyKeys(e: React.KeyboardEvent<HTMLElement>) {
  if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
  const items = [...e.currentTarget.querySelectorAll<HTMLElement>("a[href]")];
  if (!items.length) return;
  e.preventDefault();
  const i = items.indexOf(document.activeElement as HTMLElement);
  const next = e.key === "Home" ? 0 : e.key === "End" ? items.length - 1 : e.key === "ArrowDown" ? (i + 1) % items.length : (i <= 0 ? items.length - 1 : i - 1);
  items[next].focus();
}

/**
 * A top-level section in the rail: hovering shows its submenu beside the rail; clicking (or Enter, Space, or the
 * right arrow) opens it and moves focus into it, where the arrow keys move between links and Escape goes back.
 */
function RailSection({ section: s, active, badge, wide, children }: {
  section: NavSection; active: boolean; badge: number; children: (close: () => void) => ReactNode;
  /** A long section (Administration) in two columns, so its last group does not hide below the screen's edge. */
  wide?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const hoverOpened = useRef(false);
  const noFocus = useRef(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const timer = useRef<number | undefined>(undefined);
  const later = (v: boolean, ms: number) => {
    window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setOpen(v), ms);
  };
  useEffect(() => () => window.clearTimeout(timer.current), []);
  const close = () => { window.clearTimeout(timer.current); setOpen(false); };

  return (
    <Popover.Root open={open} onOpenChange={(v) => { window.clearTimeout(timer.current); setOpen(v); }}>
      <Popover.Trigger asChild>
        <button
          type="button"
          ref={triggerRef}
          aria-label={s.label + (badge > 0 ? ` (${badge})` : "")}
          className={railItem(active)}
          onPointerEnter={(e) => { if (e.pointerType === "mouse") { if (!open) { hoverOpened.current = true; noFocus.current = true; } later(true, 120); } }}
          onPointerLeave={(e) => { if (e.pointerType === "mouse") later(false, 250); }}
          onClick={(e) => {
            // A click on a section the pointer just opened keeps it open; otherwise a click toggles it. Opening from
            // the keyboard (Enter or Space, so no mouse clicks) moves focus to the first link.
            e.preventDefault();
            window.clearTimeout(timer.current);
            if (!open) { noFocus.current = e.detail > 0; hoverOpened.current = false; setOpen(true); }
            else if (hoverOpened.current) hoverOpened.current = false;
            else setOpen(false);
          }}
          onKeyDown={(e) => { if (e.key === "ArrowRight" && !open) { e.preventDefault(); noFocus.current = false; setOpen(true); } }}
        >
          <RailIcon icon={s.icon} active={active} badge={badge} />
        </button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          side="right"
          align="start"
          sideOffset={2}
          collisionPadding={8}
          onOpenAutoFocus={(e) => {
            e.preventDefault();
            if (!noFocus.current) (e.currentTarget as HTMLElement).querySelector<HTMLElement>("a[href]")?.focus();
          }}
          // Only a keyboard close (Escape, left arrow) returns focus to the icon. Returning it after a pointer close
          // would pull focus out of the next section's flyout, which closes that one too.
          onEscapeKeyDown={(e) => { e.preventDefault(); close(); triggerRef.current?.focus(); }}
          onCloseAutoFocus={(e) => e.preventDefault()}
          onPointerEnter={() => window.clearTimeout(timer.current)}
          onPointerLeave={(e) => { if (e.pointerType === "mouse") later(false, 250); }}
          onKeyDown={(e) => { if (e.key === "ArrowLeft") { e.preventDefault(); close(); triggerRef.current?.focus(); } else flyKeys(e); }}
          aria-label={s.label}
          className={cx(flyPanel, "sidebar-scroll max-h-[var(--radix-popover-content-available-height)] py-1.5", wide ? "w-[32rem]" : "w-64")}
        >
          <div className="flex items-center gap-2 px-3.5 pt-1 pb-2 text-[13px] font-semibold text-white">
            <span className="flex-1 truncate">{s.label}</span>
            {badge > 0 && <CountPill n={badge} />}
          </div>
          {wide ? <div className="columns-2 gap-0">{children(close)}</div> : children(close)}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

function FlyLink({ to, icon: Icon, label, active, badge, onPick, indent }: {
  to: string; icon?: LucideIcon; label: string; active: boolean; badge?: number; onPick: () => void; indent?: boolean;
}) {
  return (
    <NavLink
      to={to}
      end
      onClick={onPick}
      className={cx(
        "group relative flex items-center gap-2.5 py-[6px] pr-3.5 text-[13.5px] transition-colors focus-visible:bg-white/10 focus-visible:text-white focus-visible:outline-none",
        indent ? "pl-[38px]" : "pl-3.5",
        active ? "bg-white/[0.08] text-white" : "text-ink-300 hover:bg-white/5 hover:text-white",
      )}
    >
      {active && <span className="absolute inset-y-1 left-0 w-[3px] rounded-r bg-brand-400" />}
      {Icon && <Icon className={cx("size-4 shrink-0", active ? "text-brand-300" : "text-ink-400 group-hover:text-ink-200")} />}
      <span className="flex-1 truncate">{label}</span>
      {!!badge && badge > 0 && <CountPill n={badge} />}
    </NavLink>
  );
}

function FlyNode({ node, href, isActive, counts, onPick }: {
  node: NavNode; href: (p: string) => string; isActive: (p: string) => boolean; counts: Counts; onPick: () => void;
}) {
  if ("heading" in node) {
    return <div className="break-after-avoid px-3.5 pt-2.5 pb-1 text-[10.5px] font-semibold tracking-[0.09em] text-brand-300/90 uppercase">{node.heading}</div>;
  }
  if ("children" in node) {
    // Sub-groups (Infrastructure, Networking) are listed under a small label rather than a second flyout.
    return (
      <div className="pt-1">
        <div className="flex items-center gap-2.5 px-3.5 py-[5px] text-[12px] font-medium text-ink-400">
          <node.icon className="size-4 shrink-0" />
          <span className="truncate">{node.label}</span>
        </div>
        {node.children.map((c) => <FlyLink key={c.path} to={href(c.path)} label={c.label} active={isActive(c.path)} onPick={onPick} indent />)}
      </div>
    );
  }
  return <FlyLink to={href(node.path)} icon={node.icon} label={node.label} active={isActive(node.path)} badge={node.badge ? counts[node.badge] : 0} onPick={onPick} />;
}

/** Splits a section's entries into runs that each start at a heading. */
function byHeading(nodes: NavNode[]): NavNode[][] {
  const out: NavNode[][] = [];
  for (const n of nodes) {
    if ("heading" in n || out.length === 0) out.push([n]);
    else out[out.length - 1].push(n);
  }
  return out;
}

/** The rail's search button: opens "Find in menu" beside the rail. */
function RailSearch({ onGo }: { onGo: (path: string) => void }) {
  const [open, setOpen] = useState(false);
  // After picking a page, leave focus alone instead of returning it to the button (which would pop its tooltip).
  const picked = useRef(false);
  return (
    <Popover.Root open={open} onOpenChange={setOpen}>
      <Tooltip content="Find in menu" side="right">
        <Popover.Trigger asChild>
          <button type="button" aria-label="Find in menu" className={cx(railItem(false), "h-[53px] shrink-0 border-b border-white/5")}>
            <Search className="size-[18px] text-ink-400 group-hover:text-ink-200 group-data-[state=open]:text-ink-200" />
          </button>
        </Popover.Trigger>
      </Tooltip>
      <Popover.Portal>
        <Popover.Content side="right" align="start" sideOffset={2} collisionPadding={8}
          onCloseAutoFocus={(e) => { if (picked.current) { e.preventDefault(); picked.current = false; } }}
          className={cx(flyPanel, "flex max-h-[min(70vh,var(--radix-popover-content-available-height))] w-80 flex-col")}>
          <MenuSearch autoFocus onGo={(p) => { picked.current = true; setOpen(false); onGo(p); }} />
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

// ---------------------------------------------------------------- full sidebar items

function CountPill({ n }: { n: number }) {
  return <span className="min-w-5 rounded-full bg-red-600 px-1.5 text-center text-[11px] leading-[18px] font-semibold text-white">{n > 99 ? "99+" : n}</span>;
}

function SideLink({ to, icon: Icon, label, active, top, badge, depth = 0 }: {
  to: string; icon?: LucideIcon; label: string; active: boolean; top?: boolean; badge?: number; depth?: number;
}) {
  return (
    <NavLink
      to={to}
      end
      data-active={active || undefined}
      className={cx(
        "group relative flex items-center gap-3 transition-colors",
        top ? "px-4 py-2.5 text-[14px] font-medium" : "py-[7px] pr-4 text-[13.5px]",
        !top && (depth === 0 ? "pl-[30px]" : "pl-[58px]"),
        active ? "bg-white/[0.08] text-white" : "text-ink-300 hover:bg-white/5 hover:text-white",
      )}
    >
      {active && <span className="absolute inset-y-1 left-0 w-[3px] rounded-r bg-brand-400" />}
      {Icon && <Icon className={cx(top ? "size-[18px]" : "size-4", "shrink-0", active ? "text-brand-300" : "text-ink-400 group-hover:text-ink-200")} />}
      <span className="flex-1 truncate">{label}</span>
      {!!badge && badge > 0 && <CountPill n={badge} />}
    </NavLink>
  );
}

function SideNode({ node, base, isActive, counts, open, toggle }: {
  node: NavNode; base: string; isActive: (p: string) => boolean; counts: Counts; open: Record<string, boolean>; toggle: (id: string) => void;
}) {
  if ("heading" in node) {
    return <div className="px-4 pt-3 pb-1 text-[10.5px] font-semibold tracking-[0.09em] text-brand-300/90 uppercase">{node.heading}</div>;
  }
  if ("children" in node) {
    const expanded = !!open[node.id];
    const active = node.children.some((c) => isActive(c.path));
    return (
      <div>
        <button
          onClick={() => toggle(node.id)}
          aria-expanded={expanded}
          className={cx("group flex w-full items-center gap-3 py-[7px] pr-4 pl-[30px] text-left text-[13.5px] transition-colors hover:bg-white/5 hover:text-white", active ? "text-white" : "text-ink-300")}
        >
          <node.icon className={cx("size-4 shrink-0", active ? "text-brand-300" : "text-ink-400 group-hover:text-ink-200")} />
          <span className="flex-1 truncate">{node.label}</span>
          <ChevronRight className={cx("size-3.5 text-ink-500 transition-transform", expanded && "rotate-90")} />
        </button>
        {expanded && node.children.map((c: NavLeaf) => (
          <SideLink key={c.path} to={base + c.path} label={c.label} active={isActive(c.path)} depth={1} />
        ))}
      </div>
    );
  }
  return <SideLink to={base + node.path} icon={node.icon} label={node.label} active={isActive(node.path)} badge={node.badge ? counts[node.badge] : 0} />;
}

// ---------------------------------------------------------------- top bar

function TopBar({ onOpenMobile, onWhatsNew }: { onOpenMobile: () => void; onWhatsNew: () => void }) {
  const user = useUser();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const scope = useScope();
  const { single } = useMode();
  const addDevice = useAddDevice();
  const [searching, setSearching] = useState(false);
  // The New menu offers only what the role may create; read-only users get none.
  const may = (perm: string) => user.role !== "readonly" && can(user, perm);
  const newItems = [
    may("tickets.edit") && { label: "Ticket", icon: Ticket, onSelect: () => navigate(scope.to("/tickets?new=1")) },
    may("clients.edit") && !single && { label: "Client", icon: Building2, onSelect: () => navigate("/clients?new=1") },
    may("docs.edit") && { label: "Contact", icon: Contact, onSelect: () => navigate(scope.to("/contacts?new=1")) },
    may("credentials.edit") && { label: "Credential", icon: KeyRound, onSelect: () => navigate(scope.to("/credentials?new=1")) },
    may("docs.edit") && { label: "Knowledge base article", icon: BookOpen, onSelect: () => navigate(scope.to("/documents?new=1")) },
  ].filter(Boolean) as MenuItem[];
  const newDevice = [
    may("devices.manage") && { label: "Add a device", icon: Monitor, onSelect: addDevice },
    may("automation.edit") && { label: "Script", icon: SquareTerminal, onSelect: () => navigate(scope.to("/scripts/new")) },
  ].filter(Boolean) as MenuItem[];
  const newMenu: MenuItem[] = newItems.length && newDevice.length ? [...newItems, "separator", ...newDevice] : [...newItems, ...newDevice];
  const signOut = async () => {
    await api.post("/auth/logout");
    // Drop everything cached for this technician, so the next person to sign in on this tab never sees it.
    qc.clear();
    navigate("/login");
  };
  return (
    <header className="relative flex h-14 shrink-0 items-center gap-1.5 border-b border-ink-200 bg-white px-3 sm:gap-2 sm:px-4 print:hidden">
      <Button variant="ghost" icon={MenuIcon} aria-label="Open navigation" className="lg:hidden" onClick={onOpenMobile} />
      {!single && <ClientSwitcher />}
      <GlobalSearch mobileOpen={searching} onMobileClose={() => setSearching(false)} />
      <div className="ml-auto flex shrink-0 items-center gap-1 sm:gap-1.5">
        <Button variant="ghost" icon={Search} aria-label="Search" className="sm:hidden" onClick={() => setSearching(true)} />
        <TimerChip />
        {newMenu.length > 0 && (
          <Menu
            trigger={<Button variant="primary" icon={Plus} aria-label="New" className="max-sm:w-9 max-sm:px-0"><span className="max-sm:hidden">New</span></Button>}
            items={newMenu}
          />
        )}
        <Menu
          trigger={
            <button className="flex items-center gap-2 rounded-full hover:bg-ink-100 md:rounded-md md:py-1 md:pr-1.5 md:pl-1" aria-label="Account menu">
              <span className="flex size-8 items-center justify-center rounded-full bg-ink-800 text-xs font-semibold text-white">{initials(user.name)}</span>
              <span className="hidden text-left leading-tight md:block">
                <span className="block text-[13px] font-medium text-ink-900">{user.name}</span>
                <span className="block text-[11px] text-ink-500">{user.role_name || user.role.replace(/^./, (c) => c.toUpperCase())}</span>
              </span>
              <ChevronDown className="hidden size-4 text-ink-400 md:block" />
            </button>
          }
          items={[
            { label: "My account", icon: UserCog, onSelect: () => navigate(scope.to("/account")) },
            { label: "What's new", icon: Sparkles, onSelect: onWhatsNew },
            "separator",
            { label: "Sign out", icon: LogOut, onSelect: () => void signOut() },
          ]}
        />
      </div>
    </header>
  );
}

/** The client chip from the mockup: pick a client to scope every page, or clear it to see all clients. */
function ClientSwitcher() {
  const scope = useScope();
  const navigate = useNavigate();
  const location = useLocation();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 150);
  const { data } = useQuery({
    queryKey: ["client-switcher", dq],
    queryFn: () => api.get<List<Client>>("/clients/", { q: dq, limit: 30, sort: "name" }),
    enabled: open,
  });
  // Keep the current page when switching scope, but drop record ids that belong to the old client. Administration
  // pages hold no records of one client, and "/admin" alone is not a page, so their whole path is kept.
  const rel = location.pathname.slice(scope.base.length) || "/";
  const section = "/" + (rel.split("/")[1] ?? "");
  const keep = rel.startsWith("/netbox/") ? rel.split("/").slice(0, 4).join("/")
    : section === "/admin" ? rel.replace(/\/+$/, "")
    : section === "/clients" ? "/" : section;
  const go = (id?: number) => {
    setOpen(false);
    setQ("");
    navigate((id ? `/c/${id}` : "") + (keep === "/" ? "" : keep) || "/");
  };
  return (
    <div className="flex min-w-0 items-center gap-1">
      <Popover.Root open={open} onOpenChange={setOpen}>
        <Popover.Trigger asChild>
          <button
            className={cx(
              "flex h-9 max-w-[38vw] min-w-0 items-center gap-2 rounded-lg border px-2.5 text-sm font-medium transition-colors sm:max-w-72 sm:px-3",
              scope.clientId ? "border-brand-300 bg-brand-50 text-brand-800 hover:bg-brand-100" : "border-ink-200 bg-white text-ink-700 hover:bg-ink-50",
            )}
          >
            <Building2 className="size-4 shrink-0" />
            <span className="truncate">{scope.clientId ? (scope.client?.name ?? "…") : "All clients"}</span>
            <ChevronDown className="size-4 shrink-0 opacity-60 max-sm:hidden" />
          </button>
        </Popover.Trigger>
        <Popover.Portal>
          <Popover.Content align="start" sideOffset={6} className="animate-in z-50 w-80 rounded-xl border border-ink-200 bg-white shadow-pop">
            <div className="border-b border-ink-100 p-2">
              <input
                autoFocus
                value={q}
                onChange={(e) => setQ(e.target.value)}
                onKeyDown={(e) => e.key === "Enter" && data?.items[0] && go(data.items[0].id)}
                placeholder="Find a client…"
                className="h-8 w-full rounded-md bg-ink-50 px-2.5 text-sm placeholder:text-ink-400 focus:outline-none"
              />
            </div>
            <div className="max-h-80 overflow-y-auto p-1">
              <button onClick={() => go()} className="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-sm hover:bg-ink-100">
                <span className="flex-1 font-medium text-ink-800">All clients</span>
                {!scope.clientId && <Check className="size-4 text-brand-600" />}
              </button>
              {data?.items.map((c) => (
                <button key={c.id} onClick={() => go(c.id)} className="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-sm hover:bg-ink-100">
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-ink-900">{c.name}</span>
                    <span className="block text-[11px] text-ink-500">{c.device_count} devices · {c.open_tickets} open tickets</span>
                  </span>
                  {c.open_alerts > 0 && <Badge tone="red">{c.open_alerts}</Badge>}
                  {scope.clientId === c.id && <Check className="size-4 text-brand-600" />}
                </button>
              ))}
              {data && data.items.length === 0 && <p className="px-3 py-4 text-center text-[13px] text-ink-500">No clients match.</p>}
            </div>
          </Popover.Content>
        </Popover.Portal>
      </Popover.Root>
      {scope.clientId && (
        <Tooltip content="Show all clients">
          <button onClick={() => go()} aria-label="Clear client filter" className="flex size-8 shrink-0 items-center max-sm:hidden justify-center rounded-full bg-ink-100 text-ink-500 hover:bg-ink-200 hover:text-ink-800">
            <X className="size-4" />
          </button>
        </Tooltip>
      )}
    </div>
  );
}

type Hit = { type: string; id: number; title: string; subtitle: string | null; client_id: number | null };

const hitMeta: Record<string, { icon: LucideIcon; label: string; path: (h: Hit) => string }> = {
  client: { icon: Building2, label: "Clients", path: (h) => `/c/${h.id}` },
  device: { icon: Monitor, label: "Devices", path: (h) => `/c/${h.client_id}/devices/${h.id}` },
  ticket: { icon: Ticket, label: "Tickets", path: (h) => (h.client_id ? `/c/${h.client_id}` : "") + `/tickets/${h.id}` },
  contact: { icon: Contact, label: "Contacts", path: (h) => `/c/${h.client_id}/contacts?open=${h.id}` },
  document: { icon: BookOpen, label: "Knowledge base", path: (h) => (h.client_id ? `/c/${h.client_id}` : "") + `/documents/${h.id}` },
  credential: { icon: KeyRound, label: "Credentials", path: (h) => `/c/${h.client_id}/credentials?open=${h.id}` },
  domain: { icon: Globe, label: "Domains", path: (h) => `/c/${h.client_id}/domains?open=${h.id}` },
  script: { icon: SquareTerminal, label: "Scripts", path: (h) => `/scripts/${h.id}` },
  policy: { icon: SlidersHorizontal, label: "Policies", path: (h) => `/policies/${h.id}` },
};

/** The search box in the top bar. On phones it is a button that opens the box across the whole bar. */
function GlobalSearch({ mobileOpen, onMobileClose }: { mobileOpen: boolean; onMobileClose: () => void }) {
  const scope = useScope();
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const [open, setOpen] = useState(false);
  const dq = useDebounced(q.trim(), 200);
  const inputRef = useRef<HTMLInputElement>(null);
  const { data, isFetching } = useQuery({
    queryKey: ["search", dq],
    queryFn: () => api.get<{ results: Hit[] }>("/search", { q: dq }),
    enabled: dq.length >= 2,
  });
  // Pages and settings from the menu (the same matching as "Find in menu"), so "smtp" or "tax rates" lands somewhere.
  const visible = useVisible();
  const nav = useNav();
  const pages = useMemo(() => (q.trim().length >= 2 ? menuMatches(q, visible, nav).slice(0, 6) : []), [q, nav]); // eslint-disable-line react-hooks/exhaustive-deps
  const hits = useMemo(() => {
    const all = data?.results ?? [];
    // In client scope show that client's records first, but never hide global ones (scripts, policies).
    return scope.clientId ? all.filter((h) => h.client_id === scope.clientId || h.client_id === null || h.type === "client") : all;
  }, [data, scope.clientId]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (e.key === "/" && !/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) && !t.isContentEditable) {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  useEffect(() => { if (mobileOpen) inputRef.current?.focus(); }, [mobileOpen]);

  const goTo = (path: string) => {
    setOpen(false);
    setQ("");
    inputRef.current?.blur();
    onMobileClose();
    navigate(path);
  };
  const pick = (h: Hit) => goTo(hitMeta[h.type]?.path(h) ?? "/");
  const pickPage = (m: Match) => goTo(scope.base + (m.path === "/" ? "" : m.path) || "/");
  const groups = useMemo(() => {
    const m = new Map<string, Hit[]>();
    for (const h of hits) m.set(h.type, [...(m.get(h.type) ?? []), h]);
    return [...m.entries()];
  }, [hits]);

  return (
    <Popover.Root open={open && dq.length >= 2} onOpenChange={setOpen}>
      <div className={cx("ml-1 flex max-w-xl min-w-0 flex-1 items-center gap-2", mobileOpen ? "max-sm:absolute max-sm:inset-0 max-sm:z-20 max-sm:ml-0 max-sm:max-w-none max-sm:bg-white max-sm:px-3" : "max-sm:hidden")}>
      <Popover.Anchor asChild>
        <div className="relative min-w-0 flex-1">
          <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-400" />
          <input
            ref={inputRef}
            value={q}
            onChange={(e) => { setQ(e.target.value); setOpen(true); }}
            onFocus={() => setOpen(true)}
            onKeyDown={(e) => {
              if (e.key === "Enter") { if (pages[0]) pickPage(pages[0]); else if (hits[0]) pick(hits[0]); }
              if (e.key === "Escape") { setOpen(false); inputRef.current?.blur(); onMobileClose(); }
            }}
            placeholder={scope.client ? `Search ${scope.client.name} and settings…` : "Search clients, devices, tickets, settings…"}
            className="h-9 w-full rounded-lg border border-ink-200 bg-ink-50 pr-10 pl-9 text-sm placeholder:text-ink-400 focus:border-brand-500 focus:bg-white focus:ring-2 focus:ring-brand-500/20 focus:outline-none"
          />
          <kbd className="pointer-events-none absolute top-1/2 right-2.5 -translate-y-1/2 rounded border border-ink-200 bg-white px-1.5 text-[11px] text-ink-400 max-sm:hidden">/</kbd>
        </div>
      </Popover.Anchor>
      <Button variant="ghost" size="sm" onClick={() => { setOpen(false); setQ(""); onMobileClose(); }} className="sm:hidden">Cancel</Button>
      </div>
      <Popover.Portal>
        <Popover.Content
          align="start"
          sideOffset={6}
          onOpenAutoFocus={(e) => e.preventDefault()}
          className="animate-in z-50 max-h-[70vh] w-[var(--radix-popover-trigger-width)] min-w-80 overflow-y-auto rounded-xl border border-ink-200 bg-white p-1 shadow-pop"
        >
          {groups.length === 0 && pages.length === 0 && <p className="px-3 py-5 text-center text-[13px] text-ink-500">{isFetching ? "Searching…" : `No results for “${dq}”.`}</p>}
          {pages.length > 0 && (
            <div>
              <div className="px-2.5 pt-2 pb-1 text-[11px] font-semibold tracking-wide text-ink-400 uppercase">Pages and settings</div>
              {pages.map((m) => (
                <button key={m.path + "|" + m.label} onClick={() => pickPage(m)} className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-1.5 text-left hover:bg-ink-100">
                  {m.icon ? <m.icon className="size-4 shrink-0 text-ink-400" /> : <Search className="size-4 shrink-0 text-ink-400" />}
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm text-ink-900">{m.label}</span>
                    {m.where && <span className="block truncate text-[12px] text-ink-500">{m.where}</span>}
                  </span>
                </button>
              ))}
            </div>
          )}
          {groups.map(([type, items]) => {
            const meta = hitMeta[type];
            if (!meta) return null;
            return (
              <div key={type}>
                <div className="px-2.5 pt-2 pb-1 text-[11px] font-semibold tracking-wide text-ink-400 uppercase">{meta.label}</div>
                {items.map((h) => (
                  <button key={type + h.id} onClick={() => pick(h)} className="flex w-full items-center gap-2.5 rounded-md px-2.5 py-1.5 text-left hover:bg-ink-100">
                    <meta.icon className="size-4 shrink-0 text-ink-400" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm text-ink-900">{h.title}</span>
                      {h.subtitle && <span className="block truncate text-[12px] text-ink-500">{h.type === "ticket" ? h.subtitle.replace(/[a-z_]+$/, titleCase) : h.subtitle}</span>}
                    </span>
                  </button>
                ))}
              </div>
            );
          })}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

/** Scope banner used by list pages, as in the mockup: "Showing Bluewater Logistics only · show all". */
export function ScopeNote() {
  const scope = useScope();
  const location = useLocation();
  const { single } = useMode();
  // Unscoped pages need no note: the client switcher already says "All clients". Single company mode has one company.
  if (!scope.clientId || single) return null;
  const rel = location.pathname.slice(scope.base.length) || "/";
  return (
    // No pill padding: in a page header the note starts in line with the title above it. The icon sets it apart from
    // the facts before it ("8 devices"). Plain text, not a flex row, so a long name wraps like a sentence on a phone.
    <span className="min-w-0 text-brand-800">
      <Building2 className="mr-1 inline size-3.5 align-[-2px]" aria-hidden />
      Showing <strong className="font-semibold">{scope.client?.name ?? "this client"}</strong> only ·{" "}
      <Link to={rel} className="font-semibold whitespace-nowrap underline-offset-2 hover:underline">show all</Link>
    </span>
  );
}

export function useStatusForShell() {
  return useAuthStatus();
}
