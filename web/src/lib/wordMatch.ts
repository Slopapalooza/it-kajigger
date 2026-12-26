// The matching of the menu searches: the sidebar's "Find in menu" and the section list of a configuration.

export const tokens = (...parts: string[]) => parts.join(" ").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
/** Every typed word starts a word of the text ("vat" finds "VAT", not "reservations"). */
export const covers = (words: string[], toks: string[]) => words.every((w) => toks.some((t) => t.startsWith(w)));

/** `also` is text that finds the entry without being its name, such as a description or another name for it. */
export type Findable = { label: string; also?: string };
export type FindableSection = Findable & { settings?: Findable[] };

/**
 * The sections that fit every typed word, best first: by their own name, by the name of a setting in them, by any other
 * text. `settings` names the ones that fit, closest first; it is empty where the section itself does.
 */
export function findSections<T extends FindableSection>(q: string, sections: T[]): { section: T; settings: string[] }[] {
  const words = tokens(q);
  if (!words.length) return [];
  const found: { section: T; settings: string[]; rank: number }[] = [];
  for (const section of sections) {
    const own = tokens(section.label);
    if (covers(words, own)) { found.push({ section, settings: [], rank: 0 }); continue; }
    // The section's name may take some of the words: "firefox homepage".
    const all = section.settings ?? [];
    const named = all.filter((s) => covers(words, [...own, ...tokens(s.label)]));
    const told = all.filter((s) => !named.includes(s) && covers(words, [...own, ...tokens(s.label, s.also ?? "")]));
    if (named.length || told.length) found.push({ section, settings: [...new Set([...named, ...told].map((s) => s.label))], rank: named.length ? 1 : 2 });
    else if (covers(words, [...own, ...tokens(section.also ?? "")])) found.push({ section, settings: [], rank: 2 });
  }
  return found.sort((a, b) => a.rank - b.rank).map(({ section, settings }) => ({ section, settings })); // stable: menu order within each rank
}
