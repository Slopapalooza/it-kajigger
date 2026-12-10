// Catalog categories (docs/jit-admin.md section 6): fixed by an item's kind and adapter, never typed by hand. The
// server returns `category` on every item; categoryOf is the same mapping for items being edited.

export type CatalogCategory = "applications" | "software" | "settings" | "tasks" | "diagnostics";

export const CATEGORIES: { id: CatalogCategory; label: string; hint: string }[] = [
  { id: "applications", label: "Programs", hint: "A program on the device, run as administrator. Pin its SHA-256 so rules can approve it automatically." },
  { id: "software", label: "Software installs", hint: "A package already on the device, installed quietly." },
  { id: "settings", label: "Settings changes", hint: "A fixed change to a Windows setting, with the choices you allow." },
  { id: "tasks", label: "Maintenance tasks", hint: "Fixed maintenance operations such as restarting the print spooler." },
  { id: "diagnostics", label: "Diagnostics", hint: "Collect a fixed set of diagnostics into a folder the user can read." },
];

export const CATEGORY_LABELS: Record<string, string> = Object.fromEntries(CATEGORIES.map((c) => [c.id, c.label]));

/** "app" stands for an application item (kind app, no adapter). */
export type ItemType =
  | "app" | "software.install" | "network.set_dns" | "service.restart" | "print.restart_spooler" | "print.clear_queue"
  | "network.flush_dns" | "network.renew_dhcp" | "diagnostics.collect";

export const TYPES_BY_CATEGORY: Record<CatalogCategory, ItemType[]> = {
  applications: ["app"],
  software: ["software.install"],
  settings: ["network.set_dns"],
  tasks: ["service.restart", "print.restart_spooler", "print.clear_queue", "network.flush_dns", "network.renew_dhcp"],
  diagnostics: ["diagnostics.collect"],
};

export const TYPE_LABELS: Record<ItemType, string> = {
  app: "Program",
  "software.install": "Install an approved package",
  "network.set_dns": "Set DNS servers",
  "service.restart": "Restart a service",
  "print.restart_spooler": "Restart the print spooler",
  "print.clear_queue": "Clear the print queue",
  "network.flush_dns": "Clear the DNS cache",
  "network.renew_dhcp": "Get a new network address (DHCP)",
  "diagnostics.collect": "Collect diagnostics",
};

export function categoryOf(item: { kind: string; adapter?: string | null; category?: string | null }): CatalogCategory {
  if (item.category && item.category in CATEGORY_LABELS) return item.category as CatalogCategory;
  if (item.kind === "app") return "applications";
  for (const c of CATEGORIES) if ((TYPES_BY_CATEGORY[c.id] as string[]).includes(item.adapter ?? "")) return c.id;
  return "tasks";
}

export const typeOf = (item: { kind: string; adapter?: string | null }): ItemType => (item.kind === "app" ? "app" : (item.adapter as ItemType));
