// Calls that change a device or an alert, shared by the device grid, the device page, and the fleet pages.
import { api, errorMessage } from "@/lib/api";
import type { BulkResult } from "./types";

/** `warnings`: for av_enable, the device's policy turns some of the protections off again. */
export type ActionResult = { job_id: number; online: boolean; warnings?: string[] };

export const actionLabel: Record<string, string> = {
  reboot: "Restart", shutdown: "Shut down", inventory: "Refresh inventory", policy_refresh: "Refresh policy", patch_scan: "Scan for updates", patch_install: "Install approved updates",
  av_scan: "Antivirus scan", av_update: "Update definitions", av_enable: "Turn on protections", approve: "Approve", reject: "Reject", isolate: "Lockdown", release: "Release lockdown",
  maintenance: "Maintenance mode", end_maintenance: "End maintenance", move_folder: "Move to folder",
};

export function deviceAction(deviceId: number, action: string, params: Record<string, unknown> = {}) {
  return api.post<ActionResult>(`/rmm/devices/${deviceId}/actions`, { action, params });
}

export async function bulkAction(deviceIds: number[], action: string, params?: Record<string, unknown>): Promise<BulkResult> {
  const res = await api.post<BulkResult>("/rmm/devices/bulk", { device_ids: deviceIds, action, params: params ?? {} });
  return { done: res.done ?? 0, failed: res.failed ?? [], warnings: res.warnings ?? [] };
}

export function decidePatches(body: {
  action: "approve" | "reject" | "reset"; ids?: number[]; update_id?: string; kind?: string; client_id?: number;
  rule?: { global: boolean; policy_ids: number[]; note: string };
}) {
  return api.post<{ updated: number; rule_id?: number; rule_updated?: number }>("/rmm/patches/decide", body);
}

export const alertAck = (id: number) => api.post(`/rmm/alerts/${id}/ack`);
export const alertResolve = (id: number) => api.post(`/rmm/alerts/${id}/resolve`);
export const alertTicket = (id: number) => api.post<{ ticket_id: number }>(`/rmm/alerts/${id}/ticket`);

/** What the device will and will not be able to reach while locked down. Shown wherever lockdown is offered. */
export const lockdownExplanation =
  "Lockdown isolates the device from the network. It will only be able to reach IT-Kajigger and the addresses on its policy's allow list, " +
  "so you can still run scripts, scans, and remote commands. Everything else, including file shares, email, and the internet, is blocked until you release it.";

export { errorMessage };
