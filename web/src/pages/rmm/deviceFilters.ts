// The device list's filters: their keys and how a saved or active filter reads as text. Shared by the device grid
// and the device groups page.
import type { Policy } from "./types";

export const DEVICE_FILTER_KEYS = [
  "role", "health", "online", "approval", "os", "policy_id", "folder_id", "tag", "software", "missing_software", "patch", "group_id", "reboot_pending", "isolated",
  "maintenance", "virtual", "threats", "alerts", "patches_pending", "patches_failed", "claims",
] as const;

export const BOOLEAN_FILTERS: [string, string][] = [
  ["reboot_pending", "Restart pending"], ["isolated", "In lockdown"], ["maintenance", "In maintenance"], ["threats", "Active threats"],
  ["alerts", "Open alerts"], ["patches_pending", "Pending updates"], ["patches_failed", "Failed updates"], ["virtual", "Virtual machine"],
  ["claims", "Computer to confirm"],
];
export const TEXT_FILTERS: Record<string, string> = {
  os: "OS", software: "Has software", missing_software: "Missing software", tag: "Tag", patch: "Needs update", group_id: "Group", q: "Search",
};
export const APPROVAL_LABEL: Record<string, string> = { pending: "Pending approval", rejected: "Rejected", all: "Any approval state" };
const ROLE_LABEL: Record<string, string> = { server: "Servers", workstation: "Workstations" };
const HEALTH_LABEL: Record<string, string> = {
  "attention,unhealthy": "Has issues", unhealthy: "Unhealthy", attention: "Needs attention", healthy: "Healthy", unknown: "Health unknown",
};

export type DeviceGroup = {
  id: number; name: string; description: string | null; filters: Record<string, unknown> | null; shared: boolean;
  created_by: number | null; created_by_name: string | null; created_at: string; updated_at: string;
};

/** One filter as a short phrase, for example "Restart pending: yes" or "Policy: Servers". */
export function filterLabel(key: string, value: string, names: { policies?: Policy[]; groups?: DeviceGroup[]; folder?: (id: number) => string } = {}): string {
  const b = BOOLEAN_FILTERS.find(([k]) => k === key);
  if (b) return `${b[1]}: ${value === "true" ? "yes" : "no"}`;
  switch (key) {
    case "role": return ROLE_LABEL[value] ?? `Role: ${value}`;
    case "health": return HEALTH_LABEL[value] ?? `Health: ${value}`;
    case "online": return value === "true" ? "Online" : "Offline";
    case "approval": return APPROVAL_LABEL[value] ?? `Approval: ${value}`;
    case "policy_id": return `Policy: ${names.policies?.find((p) => String(p.id) === value)?.name ?? value}`;
    case "folder_id": return `Folder: ${names.folder?.(Number(value)) ?? value}`;
    case "group_id": return `Group: ${names.groups?.find((g) => String(g.id) === value)?.name ?? value}`;
  }
  return `${TEXT_FILTERS[key] ?? key}: ${value}`;
}

/** A saved group's filters as strings, the form the device list's URL uses. */
export function groupFilters(g: Pick<DeviceGroup, "filters">): Record<string, string> {
  return Object.fromEntries(Object.entries(g.filters ?? {}).map(([k, v]) => [k, String(v)]));
}
