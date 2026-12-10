// The Chocolatey package ID field of the Install package and managed package dialogs. As the technician types it
// lists matching packages from the package list (Settings) and packages found on devices; when none match (or on
// request) it searches the Chocolatey community repository. Any valid ID can still be typed by hand.
import * as Popover from "@radix-ui/react-popover";
import { useQuery } from "@tanstack/react-query";
import { BadgeCheck, Search, TriangleAlert } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { cx, Input, Spinner, useDebounced } from "@/components/ui";
import { SoftwareIcon } from "@/components/SoftwareIcon";
import { api, errorMessage } from "@/lib/api";

export type ChocoPick = { id: string; name: string };

/** A package in the list, or found on devices (seen_as: the installed program it was recognized from). */
type Known = { id: string; name: string; category: string | null; listed: boolean; devices: number; seen_as: string | null };
type Hit = { id: string; name: string; version: string; downloads: number; approved: boolean; summary: string };

type Row =
  | { kind: "known"; item: Known }
  | { kind: "hit"; item: Hit }
  | { kind: "search"; term: string };

const SHOWN = 60;

function compact(n: number): string {
  return new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(n);
}

/** Matches by ID, name, or installed name: an exact ID first, then IDs and names that start with the text, then the rest. */
function filterKnown(items: Known[], text: string): Known[] {
  const needle = text.trim().toLowerCase();
  if (!needle) return items;
  const rank = (k: Known) => {
    const id = k.id.toLowerCase();
    const name = k.name.toLowerCase();
    if (id === needle) return 0;
    if (id.startsWith(needle) || name.startsWith(needle)) return 1;
    return 2;
  };
  return items
    .filter((k) => k.id.toLowerCase().includes(needle) || k.name.toLowerCase().includes(needle) || !!k.seen_as?.toLowerCase().includes(needle))
    .map((k, i) => ({ k, i, r: rank(k) }))
    .sort((a, b) => a.r - b.r || a.i - b.i)
    .map((x) => x.k);
}

export function ChocoPackageInput({ value, onChange, onPick, clientId, autoFocus, required, placeholder = "googlechrome" }: {
  value: string;
  onChange: (id: string) => void;
  /** Called when a package is chosen from the list, with its display name. */
  onPick?: (p: ChocoPick) => void;
  /** Counts packages on this client's devices only. */
  clientId?: number;
  autoFocus?: boolean;
  required?: boolean;
  placeholder?: string;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(-1);
  const [searchAsked, setSearchAsked] = useState<string | null>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const anchorRef = useRef<HTMLDivElement>(null);
  const text = value.trim();
  const debounced = useDebounced(text, 400);

  const known = useQuery({
    queryKey: ["choco-packages", clientId ?? 0],
    queryFn: ({ signal }) => api.get<{ items: Known[] }>("/rmm/choco/packages", clientId ? { client_id: clientId } : {}, signal),
    enabled: open,
    staleTime: 5 * 60_000,
  });
  const matches = useMemo(() => filterKnown(known.data?.items ?? [], text), [known.data, text]);

  // Search the repository by itself only when nothing we know matches; otherwise when asked.
  const searchable = debounced.replace(/[^\p{L}\p{N}]/gu, "").length >= 2;
  const auto = known.isSuccess && matches.length === 0 && debounced === text;
  const term = searchable && (auto || searchAsked === debounced) ? debounced : null;
  const search = useQuery({
    queryKey: ["choco-search", term?.toLowerCase()],
    queryFn: ({ signal }) => api.get<{ items: Hit[] }>("/rmm/choco/search", { q: term! }, signal),
    enabled: open && !!term,
    staleTime: 10 * 60_000,
    retry: false,
  });

  const shownIds = new Set(matches.slice(0, SHOWN).map((k) => k.id.toLowerCase()));
  const hits = term ? (search.data?.items ?? []).filter((h) => !shownIds.has(h.id.toLowerCase())) : [];
  const rows: Row[] = [
    ...matches.slice(0, SHOWN).map((item): Row => ({ kind: "known", item })),
    ...hits.map((item): Row => ({ kind: "hit", item })),
    ...(!term && searchable && text.length >= 2 ? [{ kind: "search", term: text } as Row] : []),
  ];

  useEffect(() => setActive(-1), [text, rows.length]);
  useEffect(() => {
    if (active < 0) return;
    listRef.current?.querySelector(`[data-row="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [active]);

  const choose = (row: Row) => {
    if (row.kind === "search") {
      setSearchAsked(row.term);
      return;
    }
    onChange(row.item.id);
    onPick?.({ id: row.item.id, name: row.item.name });
    setOpen(false);
  };

  return (
    <Popover.Root open={open} onOpenChange={setOpen} modal={false}>
      <Popover.Anchor asChild>
        <div ref={anchorRef} className="relative">
          <Input
            role="combobox"
            aria-expanded={open}
            aria-autocomplete="list"
            autoComplete="off"
            spellCheck={false}
            required={required}
            autoFocus={autoFocus}
            className="font-mono"
            value={value}
            placeholder={placeholder}
            onFocus={() => setOpen(true)}
            onClick={() => setOpen(true)}
            onChange={(e) => {
              onChange(e.target.value);
              setOpen(true);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setOpen(true);
                setActive((a) => Math.min(rows.length - 1, a + 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive((a) => Math.max(-1, a - 1));
              } else if (e.key === "Enter" && open && active >= 0 && rows[active]) {
                // Only a highlighted row is chosen; otherwise Enter submits the form with the typed ID.
                e.preventDefault();
                choose(rows[active]!);
              } else if (e.key === "Escape" && open) {
                e.preventDefault();
                e.stopPropagation();
                setOpen(false);
              } else if (e.key === "Tab") {
                setOpen(false);
              }
            }}
          />
        </div>
      </Popover.Anchor>
      <Popover.Portal>
        <Popover.Content
          align="start"
          sideOffset={4}
          onOpenAutoFocus={(e) => e.preventDefault()}
          onCloseAutoFocus={(e) => e.preventDefault()}
          onInteractOutside={(e) => {
            if (anchorRef.current?.contains(e.target as Node)) e.preventDefault();
          }}
          className="animate-in z-[70] w-[max(var(--radix-popover-trigger-width),22rem)] rounded-lg border border-ink-200 bg-white shadow-pop"
        >
          <div ref={listRef} role="listbox" className="max-h-72 overflow-y-auto p-1">
            {known.isLoading ? (
              <div className="flex justify-center py-4"><Spinner className="size-4" /></div>
            ) : known.error ? (
              <p className="px-2.5 py-3 text-[13px] text-red-700">{errorMessage(known.error)}</p>
            ) : (
              <>
                {!text && <Heading>Your package list and packages on your devices</Heading>}
                {rows.map((row, i) => {
                  const firstHit = row.kind === "hit" && (i === 0 || rows[i - 1]!.kind !== "hit");
                  return (
                    <div key={row.kind === "search" ? "search" : `${row.kind}:${row.item.id}`}>
                      {firstHit && <Heading>Chocolatey community repository</Heading>}
                      <button
                        type="button"
                        role="option"
                        aria-selected={i === active}
                        data-row={i}
                        tabIndex={-1}
                        onMouseEnter={() => setActive(i)}
                        onMouseDown={(e) => e.preventDefault()}
                        onClick={() => choose(row)}
                        title={row.kind === "known" && row.item.seen_as ? `Installed as ${row.item.seen_as}` : undefined}
                        className={cx("flex w-full items-center gap-2.5 rounded-md px-2.5 py-1.5 text-left text-sm", i === active && "bg-ink-100")}
                      >
                        {row.kind === "search" ? (
                          <span className="flex items-center gap-2 text-[13px] text-brand-700">
                            <Search className="size-3.5" />Search the Chocolatey community repository for “{row.term}”
                          </span>
                        ) : (
                          <>
                            <SoftwareIcon name={row.item.name} packageId={row.item.id} />
                            <span className="min-w-0 flex-1">
                              <span className="block truncate text-ink-900">{row.item.name}</span>
                              <span className="block truncate font-mono text-[12px] text-ink-500">{row.item.id}</span>
                            </span>
                            <span className="shrink-0 text-right text-[11.5px] text-ink-500">
                              {row.kind === "known" ? (
                                row.item.devices > 0 ? `On ${row.item.devices} device${row.item.devices === 1 ? "" : "s"}` : row.item.category
                              ) : (
                                <>
                                  <span className="block">{compact(row.item.downloads)} downloads</span>
                                  {row.item.approved ? (
                                    <span className="inline-flex items-center gap-1 text-emerald-700"><BadgeCheck className="size-3" />Moderated</span>
                                  ) : (
                                    <span className="inline-flex items-center gap-1 text-amber-700"><TriangleAlert className="size-3" />Not moderated</span>
                                  )}
                                </>
                              )}
                            </span>
                          </>
                        )}
                      </button>
                    </div>
                  );
                })}
                {term && search.isFetching && (
                  <div className="flex items-center gap-2 px-2.5 py-2 text-[12.5px] text-ink-500"><Spinner className="size-3.5" />Searching the Chocolatey community repository…</div>
                )}
                {term && search.error && <p className="px-2.5 py-2 text-[12.5px] text-red-700">{errorMessage(search.error)}</p>}
                {term && search.isSuccess && !search.isFetching && hits.length === 0 && matches.length === 0 && (
                  <p className="px-2.5 py-2 text-[12.5px] text-ink-500">No package in the Chocolatey community repository matches “{term}”.</p>
                )}
                {rows.length === 0 && !term && (
                  <p className="px-2.5 py-3 text-center text-[13px] text-ink-500">{text ? "Type at least two letters to search Chocolatey." : "No packages yet."}</p>
                )}
                {matches.length > SHOWN && <p className="px-2.5 py-1.5 text-[11.5px] text-ink-500">Showing {SHOWN} of {matches.length}. Type to narrow the list.</p>}
              </>
            )}
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

function Heading({ children }: { children: React.ReactNode }) {
  return <div className="px-2.5 pt-2 pb-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{children}</div>;
}
