// Windows updates that fail on a device: what the server reports (server/internal/rmm/update_failures.go) and the words for it.
// The causes come from the server with their texts; only the repairs and how sure a cause is are worded here.
import type { Tone } from "@/components/ui";

export type RepairKey = "reset_update_files" | "repair_system_files" | "free_disk_space" | "restart";

export type UpdateRepair = {
  id: number; update_id: string; title: string; repair: RepairKey; source: "manual" | "policy"; by?: string;
  status: "running" | "restarting" | "success" | "failed"; error?: string;
  job_id: number | null; install_job_id: number | null; created_at: string; finished_at: string | null;
};

export type FailureCause = { key: string; title: string; confidence: "found" | "likely" | "unknown"; detail?: string; next: string; repairs: RepairKey[] };

export type FailingUpdate = {
  id: number; update_id: string; kb?: string; title: string; status: string; error?: string;
  /** Windows' error code, 0xC19001E1. */
  code?: string;
  failed_at: string | null; times: number; retry_after: string | null;
  cause: FailureCause;
  evidence: {
    free_bytes?: number; reboot_pending?: boolean; setup_result?: string; hold?: string; note?: string;
    /** The Windows Update service was disabled right before the failure, and how often in the 7 days up to it, as far as the event log goes back. */
    service_off?: { at: string; times: number };
    setupdiag?: { rule: string; failure?: string; details?: string; advice?: string };
    blocking_apps?: string[]; blocking_drivers?: string[]; log?: string[];
  };
  /** The last 30 days, newest first. */
  repairs: UpdateRepair[];
  repairs_did_not_help: boolean;
};

export type UpdateFailures = {
  items: FailingUpdate[];
  /** Why no repair can start now, or "". */
  repair_blocked: string;
  active_repair: UpdateRepair | null;
};

export const confidenceLabel: Record<FailingUpdate["cause"]["confidence"], string> = {
  found: "Found on the device", likely: "Likely, from the error code", unknown: "Unknown",
};
export const confidenceTone: Record<FailingUpdate["cause"]["confidence"], Tone> = { found: "blue", likely: "yellow", unknown: "gray" };

export const REPAIRS: RepairKey[] = ["restart", "reset_update_files", "repair_system_files", "free_disk_space"];

export const repairLabel: Record<RepairKey, string> = {
  restart: "Restart", reset_update_files: "Reset update files", repair_system_files: "Repair system files", free_disk_space: "Free up disk space",
};

/** What a repair does to the device, for its confirmation. */
export const repairHelp: Record<RepairKey, string> = {
  restart: "The device restarts, and anyone signed in loses unsaved work.",
  reset_update_files:
    "Windows Update stops for a moment, and its files are set aside so that Windows downloads the updates again. The list of past updates in Windows' settings starts over. The device doesn't restart.",
  repair_system_files: "Windows checks its own files and replaces damaged ones, with DISM and System File Checker. This can take an hour. The device doesn't restart.",
  free_disk_space:
    "Deletes Windows' temporary files that are older than a week, and Windows components that updates have replaced. They can't be restored. Installed updates can still be uninstalled. The device doesn't restart.",
};

/** What happened with a repair, as the history lists it. */
export function repairOutcome(r: UpdateRepair): string {
  switch (r.status) {
    case "running": return "Running";
    case "restarting": return "Waiting for the device to restart";
    case "success": return "Done";
    default: return r.error ? `Failed: ${r.error}` : "Failed";
  }
}

/** Whether the update is tried again after a repair: only what is approved. */
export const mayInstall = (u: { status: string }) => u.status === "approved" || u.status === "failed";

/** A cause in one text: what it is, what the device found, and what to do. */
export const causeText = (c: FailureCause) => [c.title, c.detail, c.next].filter(Boolean).join(" ");

/** The line above a cause: "Failed 3 times" with the code. */
export function failureSummary(u: { times: number; code?: string }): string {
  const times = u.times > 1 ? `Failed ${u.times} times` : "Failed once";
  return u.code ? `${times}, error ${u.code}` : `${times}, without an error code`;
}
