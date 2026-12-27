// Ghost Shell (docs/ghost-shell.md): types and calls shared by the workspace page, its panels, and the device page.
import { useQuery } from "@tanstack/react-query";
import { api, ApiError } from "@/lib/api";

export type Panel = "events" | "services" | "printers" | "processes" | "registry" | "files";
export const PANELS: Panel[] = ["events", "services", "printers", "processes", "registry", "files"];
export const PANEL_LABEL: Record<Panel, string> = { events: "Events", services: "Services", printers: "Printers", processes: "Processes", registry: "Registry", files: "Files" };

export type GhostPolicy = {
  enabled: boolean;
  read: Panel[];
  write: Panel[];
  terminal: "system" | "off";
  require_code: boolean;
  notice: "tray" | "none";
  hours: number;
};

export type GhostTicket = { id: number; number: number; subject: string; status: string; this_device: boolean | null };

export type Workspace = {
  id: number;
  device_id: number;
  device_name: string;
  client_id: number;
  client_name: string;
  os: string | null;
  last_user: string | null;
  role: string;
  user_id: number;
  technician: string;
  ticket_id: number | null;
  ticket_number: number | null;
  ticket_subject: string | null;
  purpose: string | null;
  read: Panel[];
  write: Panel[];
  terminal: "system" | null;
  state: "requested" | "ready" | "reconnecting" | "closed" | "failed";
  error: string | null;
  generation: number;
  expires_at: string;
  seconds_left: number;
  created_at: string;
  ready_at: string | null;
  closed_at: string | null;
  close_reason: string | null;
  closed_by_name: string | null;
  online: boolean;
  /** The device's agent can start a terminal with the signed-in user's context (agent 0.1.17 and later). */
  user_context: boolean;
  /** The device's agent has the Files panel (agent 0.1.32 and later). Missing from servers older than this UI. */
  files_supported?: boolean; files_tree_supported?: boolean;
  /** It can measure disk space, empty temporary folders, and remove user profiles (agent 0.1.48 and later). */
  files_scan_supported?: boolean;
  /** It can make a new folder (after agent 0.1.49). New files need nothing more than the Files panel. */
  files_create_supported?: boolean;
  is_mine?: boolean;
};

export type Eligibility = {
  available: boolean;
  code: string;
  reason: string;
  totp_enabled: boolean;
  policy_name: string;
  /** Missing from servers older than this UI. */
  policy_id?: number;
  policy: GhostPolicy;
  switches: { host_tools: boolean; terminal: boolean };
  open: Workspace | null;
  tickets: GhostTicket[];
  device: { id: number; name: string; client_id: number; os: string; last_user: string | null; role: string };
};

export type CallStatus = "ok" | "stale" | "refused" | "failed" | "running" | "outcome_unknown" | "not_found";
export type CallResult<T = any> = { status: CallStatus; error: string | null; result: T | null; op_id: string | null };

export type Operation = {
  op_id: string;
  operation: string;
  summary: string;
  status: "pending" | "running" | "ok" | "stale" | "refused" | "failed" | "outcome_unknown";
  error: string | null;
  result: any;
  expect: any;
  created_at: string;
  finished_at: string | null;
  technician: string | null;
  /** Registry changes: what the change replaced can be put back (agent protocol 11.2). */
  can_undo?: boolean;
};

export function useEligibility(deviceId: number, enabled = true) {
  return useQuery({
    queryKey: ["ghost-eligibility", deviceId],
    queryFn: () => api.get<Eligibility>(`/rmm/devices/${deviceId}/ghost`),
    enabled: enabled && Number.isFinite(deviceId),
    refetchInterval: 30_000,
  });
}

export function ghostCall<T = any>(workspaceId: number, operation: string, params?: unknown, expect?: unknown) {
  return api.post<CallResult<T>>(`/rmm/ghost/${workspaceId}/call`, { operation, params, expect });
}

/** A read through the workspace: errors when the device refuses or fails it. */
export function useGhostRead<T>(workspaceId: number, operation: string, params?: unknown, opts: { enabled?: boolean; refetchInterval?: number | false; staleTime?: number } = {}) {
  return useQuery({
    queryKey: ["ghost", workspaceId, operation, params ?? null],
    queryFn: async () => {
      const res = await ghostCall<T>(workspaceId, operation, params);
      if (res.status !== "ok") throw new ApiError(409, res.error ?? `The device answered ${res.status}`, res.status);
      return res.result as T;
    },
    enabled: opts.enabled ?? true,
    refetchInterval: opts.refetchInterval,
    staleTime: opts.staleTime,
    retry: false,
  });
}

export const statusLabel: Record<string, string> = {
  ok: "Done",
  stale: "Not changed",
  refused: "Refused",
  failed: "Failed",
  running: "Running",
  pending: "Waiting",
  outcome_unknown: "Outcome unknown",
  not_found: "Never reached the device",
};

export const statusTone: Record<string, "green" | "yellow" | "red" | "gray" | "blue"> = {
  ok: "green",
  stale: "gray",
  refused: "red",
  failed: "red",
  running: "blue",
  pending: "blue",
  outcome_unknown: "yellow",
  not_found: "gray",
};

export function fmtLeft(seconds: number): string {
  if (seconds <= 0) return "expired";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return h > 0 ? `${h} h ${m} m left` : `${m} m left`;
}
