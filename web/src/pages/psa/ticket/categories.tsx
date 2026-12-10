// Ticket categories: the suggestion list for the Category field, kept in the "tickets" setting (`categories`).
// Category stays free text on a ticket; the list only feeds the suggestions.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Plus, X } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Button, Card, ErrorNote, Input, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { CATEGORIES } from "./types";

type TicketSettings = { categories?: unknown; [k: string]: unknown };

const settingsKey = ["settings", "tickets"];

function useTicketSettings() {
  return useQuery({ queryKey: settingsKey, queryFn: () => api.get<TicketSettings>("/settings/tickets"), staleTime: 60_000 });
}

function parse(v: unknown): string[] | null {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x.trim() !== "") : null;
}

/** The configured categories, or the built-in list until an administrator saves one. */
export function useTicketCategories(): string[] {
  const { data } = useTicketSettings();
  return parse(data?.categories) ?? CATEGORIES;
}

/** A Category input with the configured categories as suggestions. */
export function CategoryInput({ id, value, onChange, placeholder }: { id: string; value: string; onChange: (v: string) => void; placeholder?: string }) {
  const categories = useTicketCategories();
  return (
    <>
      <Input value={value} list={id} maxLength={100} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} />
      <datalist id={id}>{categories.map((c) => <option key={c} value={c} />)}</datalist>
    </>
  );
}

/** Editor for Administration › Settings › Tickets. */
export function TicketCategoriesCard() {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const settings = useTicketSettings();
  const saved = parse(settings.data?.categories) ?? CATEGORIES;
  const [list, setList] = useState<string[]>(saved);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (settings.data) setList(parse(settings.data.categories) ?? CATEGORIES);
  }, [settings.data]);
  const dirty = JSON.stringify(list) !== JSON.stringify(saved);

  const add = (e: FormEvent) => {
    e.preventDefault();
    const v = draft.trim();
    if (!v) return;
    if (list.some((c) => c.toLowerCase() === v.toLowerCase())) return setError(new Error(`"${v}" is already on the list.`));
    setList([...list, v]);
    setDraft("");
    setError(null);
  };
  const move = (i: number, by: number) => {
    const next = [...list];
    const [item] = next.splice(i, 1);
    next.splice(i + by, 0, item!);
    setList(next);
  };
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      // Re-read first so a change saved elsewhere on this page (auto-close) is kept.
      const current = await api.get<TicketSettings>("/settings/tickets");
      const next = await api.put<TicketSettings>("/settings/tickets", { ...current, categories: list });
      qc.setQueryData(settingsKey, next);
      toast("Ticket categories saved");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Ticket categories" className="max-w-3xl">
      <p className="mb-3 text-[13px] text-ink-500">Suggested in the Category field of tickets. Technicians can still type another category.</p>
      {settings.error ? <ErrorNote error={settings.error} /> : (
        <div className="space-y-3">
          <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
            {list.length === 0 && <li className="px-3 py-2 text-[13px] text-ink-400">No categories. The Category field has no suggestions.</li>}
            {list.map((c, i) => (
              <li key={c} className="flex items-center gap-1 px-3 py-1.5 text-[13.5px]">
                <span className="min-w-0 flex-1 truncate text-ink-800">{c}</span>
                <Button size="sm" variant="ghost" icon={ArrowUp} aria-label={`Move ${c} up`} disabled={i === 0} onClick={() => move(i, -1)} />
                <Button size="sm" variant="ghost" icon={ArrowDown} aria-label={`Move ${c} down`} disabled={i === list.length - 1} onClick={() => move(i, 1)} />
                <Button size="sm" variant="ghost" icon={X} aria-label={`Remove ${c}`} onClick={() => setList(list.filter((_, j) => j !== i))} />
              </li>
            ))}
          </ul>
          <form onSubmit={add} className="flex gap-2">
            <Input value={draft} maxLength={100} onChange={(e) => { setDraft(e.target.value); setError(null); }} placeholder="New category" aria-label="New category" />
            <Button type="submit" icon={Plus} disabled={!draft.trim()}>Add</Button>
          </form>
          <ErrorNote error={error} />
          <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
            {dirty && <Button onClick={() => { setList(saved); setError(null); }}>Discard</Button>}
            <Button variant="primary" loading={busy} disabled={!dirty} onClick={() => void save()}>Save categories</Button>
          </div>
        </div>
      )}
    </Card>
  );
}
