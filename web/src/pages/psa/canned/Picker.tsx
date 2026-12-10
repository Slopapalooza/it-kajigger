// Canned reply picker for the ticket composer: search, choose, and the filled-in text goes in at the cursor.
import * as Popover from "@radix-ui/react-popover";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { MessageSquareText, Search, Settings2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { Badge, Button, cx, Spinner, useDebounced, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { CANNED_PATH, preview, type CannedReply } from "./shared";

export function CannedReplyPicker({ ticketId, clientId, onInsert, onOpen, disabled }: {
  ticketId: number;
  clientId: number | null;
  /** Receives the reply text with its placeholders filled. */
  onInsert: (text: string) => void;
  /** Called just before the list opens, while the editor still has its selection. */
  onOpen?: () => void;
  disabled?: boolean;
}) {
  const { toast } = useFeedback();
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);
  const [inserting, setInserting] = useState<number | null>(null);
  const dq = useDebounced(q, 150);
  const listRef = useRef<HTMLDivElement>(null);
  const query = { q: dq, limit: 200, ...(clientId ? { client_id: clientId, include_global: 1 } : { global: 1 }) };
  const { data, isLoading, error } = useQuery({
    queryKey: ["list", CANNED_PATH, "picker", query],
    queryFn: ({ signal }) => api.get<List<CannedReply>>(CANNED_PATH, query, signal),
    enabled: open,
    placeholderData: keepPreviousData,
    staleTime: 15_000,
  });
  const items = data?.items ?? [];
  useEffect(() => setActive(0), [dq]);
  useEffect(() => {
    listRef.current?.querySelector<HTMLElement>(`[data-index="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [active]);

  const change = (v: boolean) => {
    if (v) {
      onOpen?.();
      setQ("");
    }
    setOpen(v);
  };

  const pick = async (r: CannedReply) => {
    setInserting(r.id);
    try {
      const res = await api.post<{ body: string; missing: string[] }>(`${CANNED_PATH}/${r.id}/render`, { ticket_id: ticketId });
      setOpen(false);
      onInsert(res.body);
      if (res.missing.length) toast(`Left blank (not on this ticket): ${res.missing.join(", ")}`, "info");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setInserting(null);
    }
  };

  let lastCategory: string | null | undefined;
  return (
    <Popover.Root open={open} onOpenChange={change}>
      <Popover.Trigger asChild>
        <Button size="sm" variant="ghost" icon={MessageSquareText} disabled={disabled} aria-label="Insert a canned reply">
          <span className="max-sm:hidden">Canned reply</span>
        </Button>
      </Popover.Trigger>
      <Popover.Portal>
        <Popover.Content
          align="end"
          sideOffset={4}
          collisionPadding={16}
          onCloseAutoFocus={(e) => e.preventDefault()}
          className="animate-in z-[70] w-[min(26rem,calc(100vw-2rem))] rounded-lg border border-ink-200 bg-white shadow-pop"
        >
          <div className="relative border-b border-ink-100 p-1.5">
            <Search className="pointer-events-none absolute top-1/2 left-3.5 size-3.5 -translate-y-1/2 text-ink-400" />
            <input
              autoFocus
              value={q}
              onChange={(e) => setQ(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "ArrowDown") { e.preventDefault(); setActive((a) => Math.min(items.length - 1, a + 1)); }
                if (e.key === "ArrowUp") { e.preventDefault(); setActive((a) => Math.max(0, a - 1)); }
                if (e.key === "Enter") { e.preventDefault(); if (items[active] && inserting === null) void pick(items[active]!); }
              }}
              placeholder="Search canned replies…"
              aria-label="Search canned replies"
              className="h-8 w-full rounded-md bg-ink-50 pr-2 pl-7 text-sm placeholder:text-ink-400 focus:outline-none"
            />
          </div>
          <div ref={listRef} className="max-h-72 overflow-y-auto p-1" role="listbox" aria-label="Canned replies">
            {error ? (
              <p className="px-2.5 py-3 text-[13px] text-red-700">{errorMessage(error)}</p>
            ) : isLoading ? (
              <div className="flex justify-center py-4"><Spinner className="size-4" /></div>
            ) : items.length === 0 ? (
              <p className="px-2.5 py-3 text-center text-[13px] text-ink-500">{dq ? "No matches." : "No canned replies yet."}</p>
            ) : (
              items.map((r, i) => {
                const heading = r.category !== lastCategory && !dq ? (r.category ?? "No category") : null;
                lastCategory = r.category;
                return (
                  <div key={r.id}>
                    {heading && <div className="px-2.5 pt-2 pb-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{heading}</div>}
                    <button
                      type="button"
                      role="option"
                      aria-selected={i === active}
                      data-index={i}
                      disabled={inserting !== null}
                      onMouseEnter={() => setActive(i)}
                      onClick={() => void pick(r)}
                      className={cx("flex w-full items-start gap-2 rounded-md px-2.5 py-1.5 text-left text-sm", i === active ? "bg-ink-100" : "")}
                    >
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center gap-1.5">
                          <span className="truncate font-medium text-ink-900">{r.name}</span>
                          {!r.shared && <Badge className="shrink-0">Mine</Badge>}
                          {r.client_id && <Badge tone="blue" className="shrink-0">{r.client_name}</Badge>}
                        </span>
                        <span className="block truncate text-[12px] text-ink-500">{preview(r.body)}</span>
                      </span>
                      {inserting === r.id && <Spinner className="mt-0.5 size-4 shrink-0" />}
                    </button>
                  </div>
                );
              })
            )}
          </div>
          <div className="flex items-center justify-between gap-2 border-t border-ink-100 px-2.5 py-1.5 text-[11.5px] text-ink-500">
            <span>Enter inserts at the cursor</span>
            <Link to="/admin/canned-replies" className="inline-flex items-center gap-1 font-medium text-brand-700 hover:underline" onClick={() => setOpen(false)}>
              <Settings2 className="size-3.5" />Manage
            </Link>
          </div>
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}
