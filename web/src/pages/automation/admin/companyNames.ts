// How the Accounting page names two companies so that they can be told apart.

type Company = { id: string; name: string };

/**
 * The labels of the company that waits for a decision and of the one the links belong to. A QuickBooks Desktop company
 * is its file, shown with its full path: the usual case is the same file by another path, which has the same name.
 */
export function companyNames(waiting: Company, linked: Company | null, desktop: boolean): { waiting: string; linked: string; sameName: boolean } {
  const sameName = !!linked && waiting.name.toLowerCase() === linked.name.toLowerCase();
  const label = (c: Company) => (desktop ? c.id : sameName ? `${c.name} (ID ${c.id})` : c.name);
  return { waiting: label(waiting), linked: linked ? label(linked) : "", sameName };
}
