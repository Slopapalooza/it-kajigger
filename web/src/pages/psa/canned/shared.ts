// Canned replies: the record shape, the placeholder catalog, and inserting text at a textarea's cursor.
import { useQuery } from "@tanstack/react-query";
import { api, type List } from "@/lib/api";

export type CannedReply = {
  id: number; name: string; body: string; category: string | null;
  client_id: number | null; client_name: string | null;
  /** The owner of a personal reply; null for a shared one. */
  user_id: number | null; owner_name: string | null; shared: boolean;
  use_count: number; last_used_at: string | null; archived_at: string | null; created_at: string; updated_at: string;
  /** Whether the signed-in technician may change it. */
  can_edit: boolean;
};

export type Placeholder = { key: string; label: string };

export const CANNED_PATH = "/canned-replies";
export const MANAGE_PERM = "canned_replies.manage";

export function usePlaceholders() {
  return useQuery({
    queryKey: ["canned-placeholders"],
    queryFn: () => api.get<List<Placeholder>>(`${CANNED_PATH}/placeholders`),
    staleTime: Infinity,
  });
}

export function useCannedCategories(enabled = true) {
  return useQuery({
    queryKey: ["list", `${CANNED_PATH}/categories`],
    queryFn: () => api.get<List<string>>(`${CANNED_PATH}/categories`),
    staleTime: 30_000,
    enabled,
  });
}

/** Groups placeholders by the part before the dot ("contact", "ticket", ...), keeping catalog order. */
export function groupPlaceholders(list: Placeholder[]): [string, Placeholder[]][] {
  const groups = new Map<string, Placeholder[]>();
  for (const p of list) {
    const g = p.key.split(".")[0]!;
    groups.set(g, [...(groups.get(g) ?? []), p]);
  }
  return [...groups];
}

/**
 * Puts text into value at the selection [start, end), and returns the new value and the caret position after it.
 * Text added at the end of something already written starts on a new paragraph.
 */
export function insertText(value: string, text: string, start: number, end: number): { value: string; caret: number } {
  let insert = text;
  if (start === value.length && value.trim() !== "" && start === end) {
    insert = (value.endsWith("\n\n") ? "" : value.endsWith("\n") ? "\n" : "\n\n") + text;
  }
  return { value: value.slice(0, start) + insert + value.slice(end), caret: start + insert.length };
}

/** Moves focus back to a textarea and places the caret, once React has rendered the new value. */
export function focusAt(el: HTMLTextAreaElement | null | undefined, caret: number) {
  if (!el) return;
  requestAnimationFrame(() => {
    el.focus();
    el.setSelectionRange(caret, caret);
  });
}

/** The text on one line, for list previews. */
export const preview = (body: string) => body.replace(/\s+/g, " ").trim();
