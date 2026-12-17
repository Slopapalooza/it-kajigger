// Shapes of policies and the parts of a policy `config` the editor works with (see docs/api/rmm.md).
import { useQuery } from "@tanstack/react-query";
import { api, type List } from "@/lib/api";
import type { Schedule } from "../ScheduleEditor";
import type { Obj } from "./inherit";

export type DeviceClass = "all" | "windows_workstation" | "windows_server" | "linux" | "macos";

export const DEVICE_CLASSES: { value: DeviceClass; label: string; plural: string }[] = [
  { value: "all", label: "All devices", plural: "All devices" },
  { value: "windows_workstation", label: "Windows workstation", plural: "Windows workstations" },
  { value: "windows_server", label: "Windows server", plural: "Windows servers" },
  { value: "linux", label: "Linux", plural: "Linux devices" },
  { value: "macos", label: "macOS", plural: "macOS devices" },
];
/** What adding the signing certificate to a device means; the code signing page and the policy editor use the same words. */
export const TRUST_SIGNING_SENTENCE = "The agent adds the certificate to the device's trusted root store, and removes it again when the agent is uninstalled.";

export const classLabel = (c: string) => DEVICE_CLASSES.find((x) => x.value === c)?.label ?? c;
export const classPlural = (c: string) => DEVICE_CLASSES.find((x) => x.value === c)?.plural ?? c;

export type PolicyRow = {
  id: number; name: string; description: string | null; device_class: DeviceClass; parent_id: number | null; parent_name: string | null;
  enabled: boolean; version: number; updated_at: string; children: number;
  /** Devices the policy applies to, the folder levels that list it, and whether the global level lists it. */
  devices: number; assignments: number; global: boolean;
};

/** A folder level that lists a policy (GET /rmm/policies/{id}). */
export type PolicyAssignment = { folder_id: number; kind: "global" | "client" | "folder"; client_id: number | null; folder_name: string; position: number; level_policies: number };

export type PolicyDetail = {
  id: number; name: string; description: string | null; device_class: DeviceClass; parent_id: number | null; parent_name: string | null;
  enabled: boolean; version: number; updated_at: string; assignments?: PolicyAssignment[];
  config: Obj; effective: Obj; parent_effective?: Obj; inherited_sections: string[] | null;
};

export function usePolicies(enabled = true) {
  return useQuery({ queryKey: ["list", "/rmm/policies"], queryFn: () => api.get<List<PolicyRow>>("/rmm/policies"), enabled, staleTime: 10_000 });
}

/** Ids of a policy and everything that inherits from it, directly or not. */
export function descendantIds(rows: PolicyRow[], id: number): Set<number> {
  const out = new Set<number>([id]);
  let grew = true;
  while (grew) {
    grew = false;
    for (const r of rows) {
      if (r.parent_id !== null && out.has(r.parent_id) && !out.has(r.id)) {
        out.add(r.id);
        grew = true;
      }
    }
  }
  return out;
}

export type Severity = "none" | "minor" | "moderate" | "major" | "critical";
export const SEVERITIES: { value: Severity; label: string }[] = [
  { value: "none", label: "None (record only)" }, { value: "minor", label: "Minor" }, { value: "moderate", label: "Moderate" },
  { value: "major", label: "Major" }, { value: "critical", label: "Critical" },
];

export type ConditionType = "cpu" | "memory" | "disk_free" | "offline" | "reboot_pending" | "uptime" | "av_health" | "patch_failed" | "service" | "process" | "event_log"
  | "script" | "custom_field";

export type Condition = {
  id: string; name: string; type: ConditionType; params: Record<string, unknown>; severity: Severity;
  auto_reset?: boolean; notify?: boolean; create_ticket?: boolean; run_script_id?: number; disabled?: boolean;
};

export type ScheduledScript = {
  id: string; name: string; script_id: number; schedule: Schedule; run_as?: string; variables?: Record<string, string>; disabled?: boolean;
};

/** Chocolatey package ids: letters, digits, dot, dash, underscore (the server enforces the same rule). */
export const PACKAGE_ID = /^[A-Za-z0-9._-]{1,100}$/;

export type ManagedPackage ={ id: string; package: string; name?: string; action: "install" | "uninstall"; version?: string; disabled?: boolean };

/** A library file the policy keeps on its devices (`files` in the config). */
export type PolicyFile = { id: string; file_id: number; disabled?: boolean };
