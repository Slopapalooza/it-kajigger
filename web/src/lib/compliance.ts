// Compliance: whether each device meets the security requirements (server/internal/compliance, docs/api/rmm.md).
import { useQuery } from "@tanstack/react-query";
import type { Tone } from "@/components/ui";
import { keptText } from "./antivirusFacts";
import { api } from "./api";
import { fmtDateTime } from "./format";

export type CheckId = "encryption" | "firewall" | "antivirus" | "updates" | "windows" | "configurations";
export type CheckState = "pass" | "fail" | "unknown" | "excepted" | "not_applicable";
/** A check and what a device must have to pass it. `counted`: whether it decides if a device complies. */
export type ComplianceCheck = { id: CheckId; label: string; requirement: string; counted: boolean };
/** What a check found. `as_of` is when the device was last online, for an answer from then, and `then` what was wrong at that time. */
export type CheckResult = { state: CheckState; detail: string; fix?: string; as_of?: string; then?: string; excused?: ExcusedFailure[] };
/** A failing part of a configuration that a technician excused by itself (it was acknowledged on the Configurations tab). */
export type ExcusedFailure = { configuration_id: number; configuration_name: string; part: string; detail: string; reason: string; created_by_name: string | null; created_at: string };
export type ComplianceException = { reason: string; until: string | null; created_by_name: string | null; created_at: string | null };
export type ComplianceSettings = {
  checks: Record<string, boolean>; encryption_for: "laptops" | "workstations" | "all"; update_days: number; signature_days: number; stale_days: number;
};
export type ComplianceSummary = {
  devices: { total: number; pass: number; fail: number; unknown: number };
  checks: (ComplianceCheck & Partial<Record<CheckState, number>>)[]; settings: ComplianceSettings;
};
export type ComplianceDevice = {
  device_id: number; device_name: string; client_id: number; client_name: string; device_type: string; role: string; os_name: string | null;
  online: boolean; last_seen_at: string | null; state: "pass" | "fail" | "unknown";
  checks: Record<string, CheckResult>; exceptions: Record<string, ComplianceException> | null;
  /** Exceptions whose last day is over. */
  ended_exceptions?: Record<string, ComplianceException> | null;
};
export type DeviceCompliance = {
  /** False for a device the checks are not for (not approved, or not Windows). */
  checked: boolean; state: "pass" | "fail" | "unknown" | null;
  checks: (ComplianceCheck & CheckResult & { exception: ComplianceException | null; ended_exception?: ComplianceException | null })[];
};

export const CHECK_STATE: Record<CheckState, { label: string; tone: Tone }> = {
  fail: { label: "Not compliant", tone: "red" },
  unknown: { label: "Not known", tone: "gray" },
  excepted: { label: "Excused", tone: "blue" },
  pass: { label: "Compliant", tone: "green" },
  not_applicable: { label: "Does not apply", tone: "gray" },
};

/** What a check found, in words. The server's `detail` has the business time zone, as in reports. */
export const checkDetail = (r: CheckResult): string => (r.as_of ? keptText(fmtDateTime(r.as_of), r.then ?? "") : r.detail);

/** The device page's tab where a failed check is looked into and fixed, with the tab's name. */
export const CHECK_TAB: Partial<Record<CheckId, { id: string; label: string }>> = {
  encryption: { id: "encryption", label: "Encryption" }, firewall: { id: "configurations", label: "Configurations" }, antivirus: { id: "antivirus", label: "Antivirus" },
  updates: { id: "patches", label: "Patching" }, configurations: { id: "configurations", label: "Configurations" },
};

/** What an administrator's settings ask for beyond a check's plain requirement. */
export function requirementDetail(id: CheckId, s: ComplianceSettings): string {
  if (id === "encryption") return { laptops: "Laptops and tablets", workstations: "Laptops, tablets, and desktops", all: "Every device, servers too" }[s.encryption_for];
  if (id === "updates") return `Missing for ${s.update_days} days at most`;
  if (id === "antivirus") return `Definitions ${s.signature_days} days old at most`;
  return "";
}

export const deviceComplianceKey = (id: number) => ["rmm-device-compliance", id];
export function useDeviceCompliance(id: number, enabled = true) {
  return useQuery({ queryKey: deviceComplianceKey(id), queryFn: () => api.get<DeviceCompliance>(`/rmm/devices/${id}/compliance`), refetchInterval: 60_000, enabled });
}
