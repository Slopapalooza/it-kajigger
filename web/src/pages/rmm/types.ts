// Row shapes returned by the RMM API (docs/api/rmm.md). Only the fields the pages use are typed.
import type { AvPreferences, PolicyLock } from "@/lib/antivirus";
import type { ReportState } from "@/lib/antivirusFacts";
import type { FailureCause } from "./updateFailures";

export type Volume = { name: string; label?: string | null; fs?: string | null; total: number; free: number };

/** A volume a technician took out of disk space monitoring on one device. */
export type VolumeExclusion = { volume: string; label: string | null; reason: string; excluded_at: string; excluded_by_name: string | null };

/** Whether two names are the same volume, the way the server matches them: ignoring case and a trailing separator. */
export function sameVolume(a: string, b: string): boolean {
  const key = (s: string) => (s.trim().replace(/[\\/]+$/, "") || s.trim()).toLowerCase();
  return key(a) === key(b);
}

export type Metrics = {
  cpu_percent?: number; mem_total?: number; mem_used?: number; uptime_seconds?: number; volumes?: Volume[] | null;
  net_rx_bps?: number; net_tx_bps?: number; logged_in_users?: string[] | null; last_user?: string | null; reboot_pending?: boolean;
  /** Seconds since anyone last used the device. Missing when nobody is signed in, when it is not known, and before agent 0.1.49. */
  idle_seconds?: number | null;
};

export type DeviceType = "laptop" | "desktop" | "tablet" | "server" | "vm";

/** How a device's last search for one kind of update went: `absent` (third-party only) means it has no Chocolatey. */
export type PatchScan = { state: "complete" | "incomplete" | "absent"; error?: string | null };
export type PatchSummary = {
  /** The last searches that asked every source, for Windows and for third-party updates. */
  last_scan_at?: string | null; software_scan_at?: string | null;
  /** The latest search. Agents up to 0.1.43 do not say how it went. */
  scans?: { os?: PatchScan | null; software?: PatchScan | null } | null;
  last_install_at?: string | null; pending?: number; approved?: number; failed?: number; rejected?: number;
};

export type Device = {
  id: number; client_id: number; client_name: string; hostname: string; display_name: string | null; description: string | null;
  role: "workstation" | "server";
  /** What the device is, for its icon: a technician's choice (type_override), else device_type_detected. Servers before
   * 0.1.16 leave these out. */
  device_type?: DeviceType; device_type_detected?: DeviceType; type_override?: DeviceType | null;
  os_family: string | null; os_name: string | null; os_version: string | null; os_build: string | null; arch: string | null;
  domain: string | null; manufacturer: string | null; model: string | null; serial: string | null; is_virtual: boolean; cpu_model: string | null;
  cpu_cores: number | null; ram_bytes: number | null; last_user: string | null; public_ip: string | null; local_ips: string[] | null;
  agent_version: string | null; last_boot_at: string | null; last_seen_at: string | null; online: boolean; approval: "approved" | "pending" | "rejected";
  folder_id: number | null; reboot_pending: boolean; health: string; maintenance_until: string | null; maintenance_reason: string | null;
  in_maintenance: boolean; isolation_desired: boolean; isolation_actual: boolean; isolation_reason: string | null; metrics: Metrics | null;
  patch_summary: PatchSummary | null; netbox_object_type: string | null; netbox_object_id: number | null; tags: string[] | null; created_at: string;
  open_alerts: number; active_threats: number; av_realtime: boolean | null; av_product: string | null;
  /** ITKJ Remote on this device; null until the agent has reported. */
  remote?: RemoteState | null;
  /** True when a remote control session can be started right now. */
  remote_ready?: boolean;
  /** Computers that enrolled as this device without proving it and wait for a decision (`claims` on the device detail). */
  claims_waiting?: number;
  /** Volumes not monitored on this device (see `volume_exclusions` on the device detail); null when none. */
  unmonitored_volumes?: string[] | null;
};

export type RemoteAccess = "unattended" | "prompt" | "prompt_if_signed_in";

export type RemoteState = {
  policy_enabled?: boolean | null; access?: RemoteAccess | null; installed?: boolean | null; version?: string | null; id?: string | null;
  service?: "running" | "stopped" | "missing" | null; configured?: boolean | null; error?: string | null; reported_at?: string | null;
};

export type AvStatus = {
  am_service_enabled?: boolean; antivirus_enabled?: boolean; antispyware_enabled?: boolean; realtime_enabled?: boolean;
  behavior_monitor_enabled?: boolean; ioav_enabled?: boolean; nis_enabled?: boolean; tamper_protected?: boolean; running_mode?: string;
  engine_version?: string; product_version?: string; signature_version?: string; signature_updated_at?: string | null;
  signature_age_days?: number | null; quick_scan_at?: string | null; full_scan_at?: string | null;
};

export type OtherAv = { name: string; enabled?: boolean; up_to_date?: boolean };

export type SystemInventory = {
  bios?: { vendor?: string; version?: string; date?: string } | null;
  disks?: { model?: string; size?: number; media_type?: string; serial?: string; health?: string }[] | null;
  nics?: { name?: string; description?: string; mac?: string; ips?: string[] | null; gateway?: string; dns?: string[] | null; dhcp?: boolean; speed_bps?: number }[] | null;
  gpus?: { name?: string; driver_version?: string }[] | null;
  bitlocker?: { volume?: string; protection_status?: string }[] | null;
  tpm?: { present?: boolean; version?: string } | null;
  secure_boot?: boolean | null;
};

export type DeviceDetail = Device & {
  machine_id: string | null; mac_addresses: string[] | null; timezone: string | null; last_inventory_at: string | null; notes: string | null;
  av: {
    product?: string | null; status?: AvStatus | null; other_products?: OtherAv[] | null; asr_rules?: { id: string; action: "block" | "audit" | "warn" | "off" }[] | null;
    asr_exclusions?: { id: string; paths: string[] }[] | null; preferences?: AvPreferences | null; policy_locks?: PolicyLock[] | null;
    /** Why there is no status although Microsoft Defender is installed: it did not answer. */
    status_error?: string | null;
  } | null;
  /** When the device last reported its antivirus, and whether that is too long ago to say how it is protected now. */
  av_reported_at?: string | null; av_report_overdue?: boolean; av_report_state?: ReportState;
  /** When the device was last online, if what is known about its antivirus is from then. */
  av_last_online_at?: string | null;
  /** Another antivirus product the report cannot name, and when it was last seen. */
  av_known_product?: string | null; av_known_product_at?: string | null;
  inventory: { system?: SystemInventory | null } | null;
  isolation_changed_at: string | null; isolation_changed_by_name: string | null; software_count: number; patches_pending: number;
  patches_approved: number; patches_failed: number; jobs_active: number; open_tickets: number; connected: boolean; safe_mode?: boolean;
  connected_since?: string | null; effective_policy?: { id: number | null; name: string; policies: number; agent_version: number } | null;
  /** "Client › Folder › Subfolder". */ folder_path?: string; netbox_url?: string | null;
  agent_update?: import("./agentUpdates").DeviceAgentUpdate | null; policy_overrides?: Record<string, any> | null;
  volume_exclusions?: VolumeExclusion[] | null; claims?: DeviceClaim[] | null;
  /** Whether a configuration rotates the device's local administrator password (servers before stage 3 leave it out). */
  admin_password?: import("@/lib/configurations").AdminPasswordSummary | null;
};

/** One thing a waiting computer said about itself, beside what the server knows about the device. */
export type ClaimFact = {
  field: "hostname" | "serial" | "model" | "os" | "domain" | "address"; known: string; claimed: string; match: "same" | "different" | "unknown";
};
/** A computer whose agent enrolled as this device without proving that it holds the device's key. */
export type DeviceClaim = {
  id: number; hostname: string; address: string; agent_version: string; created_at: string; last_seen_at: string; connected: boolean;
  /** It proved a key the device had until then. */ held_key_until: string | null;
  /** Its host name is another one, so it can become a device of its own. */ can_separate: boolean;
  /** It says that it is in lockdown; null while it is not connected. */ isolated: boolean | null;
  facts: ClaimFact[] | null;
};

export type Alert = {
  id: number; device_id: number | null; device_name: string | null; device_online: boolean | null; client_id: number | null; client_name: string | null;
  kind: string; severity: string; title: string; message: string | null; status: "open" | "acknowledged" | "resolved"; ticket_id: number | null;
  ticket_number: number | null; triggered_at: string; acknowledged_at: string | null; acknowledged_by_name: string | null; resolved_at: string | null;
  /** volume: the volume a low disk space alert is about. other_device: the new device that may be the computer of a device whose lockdown was lost. */
  data?: { backup_monitor_id?: number; volume?: string; updates?: FailedUpdate[]; other_device_id?: number; other_device_name?: string } | null;
};

export type DevicePatch = {
  id: number; device_id: number; device_name: string; device_online: boolean; client_id: number; client_name: string; update_id: string;
  kind: "os" | "software"; kb: string | null; title: string; severity: string; category: string | null; current_version: string | null;
  /** The severity the update counts as (UNRATED_COUNTS_AS); `severity` is Microsoft's. */
  rated_severity: string;
  /** Windows Update offers the update only on request (a preview, say). Agents older than the flag never set it. */
  optional?: boolean;
  new_version: string | null; size_bytes: number | null; released_at: string | null; status: string; decided_by: string | null;
  reboot_required: boolean; error: string | null; detected_at: string | null; installed_at: string | null;
  /** Windows updates that fail: Windows' error code, and what it means (updateFailures.ts). */
  failure_code?: string | null;
  cause?: FailureCause;
  /** How many installs failed in a row (failedTriesNote). Servers before 0.1.16 leave it out. */
  failed_tries?: number;
  /** When the last install failed, and the earliest time an install window tries it again (null: the next one). Servers
   * before 0.1.25 leave them out. */
  last_failed_at?: string | null;
  retry_after?: string | null;
  /** A pending update that waits out its deferral: when it approves itself (autoApproveNote). Servers before 0.1.18 leave it out. */
  auto_approve_at?: string | null;
};

export type UpdateRow = {
  kind: "os" | "software"; update_id: string; kb: string | null; title: string; severity: string; category: string | null; optional?: boolean; new_version: string | null;
  /** The severity the update counts as (UNRATED_COUNTS_AS); `severity` is Microsoft's. */
  rated_severity: string;
  released_at: string | null; devices: number; pending: number; approved: number; rejected: number; installed: number; failed: number;
  /** Third-party updates: the program's own icon, as the devices that need the update report it. */
  icon_hash?: string | null;
  /** Pending devices where the update approves itself when its deferral ends, and the first and last of those dates
   * (waitingNote). Servers before 0.1.18 leave them out. */
  waiting?: number; auto_approve_from?: string | null; auto_approve_until?: string | null;
};

export type Threat = {
  id: number; device_id: number; device_name: string; device_online: boolean; isolation_actual: boolean; client_id: number; client_name: string;
  threat_key: string; name: string; severity: string; category: string | null; status: string; resources: string[] | null;
  process_name: string | null; user_name: string | null; action: string | null; detected_at: string | null; resolved_at: string | null;
};

export type AvRow = {
  id: number; client_id: number; client_name: string; device_name: string; online: boolean; role: string; health: string;
  isolation_actual: boolean; isolation_desired: boolean; product: string | null; status: AvStatus | null; other_products: OtherAv[] | null;
  preferences: AvPreferences | null; policy_locks: PolicyLock[] | null; active_threats: number; total_threats: number;
  /** Whether the device's policy manages Microsoft Defender. */
  defender_managed: boolean;
  /** As in DeviceDetail. */
  status_error?: string | null; av_reported_at?: string | null; av_report_overdue?: boolean; av_report_state?: ReportState;
  av_last_online_at?: string | null; av_known_product?: string | null; av_known_product_at?: string | null;
};

export type Activity = {
  id: number; ts: string; kind: string; severity: string; message: string; device_id: number | null; device_name: string | null;
  client_id: number | null; client_name: string | null; user_name: string | null;
  /** Event details; alert events carry alert_id. */
  data?: Record<string, unknown> | null;
};

export type Policy = { id: number; name: string; device_class: string; enabled: boolean };

export type BulkResult = { done: number; failed: { device_id: number; error: string }[] | null; warnings?: { device_id: number; warning: string }[] | null };

export const deviceName = (d: { display_name?: string | null; hostname: string }) => d.display_name || d.hostname;

export function deviceClass(d: { role: string; os_family: string | null }): string {
  if (d.os_family === "linux") return "linux";
  if (d.os_family === "macos" || d.os_family === "darwin") return "macos";
  return d.role === "server" ? "windows_server" : "windows_workstation";
}

/** Percent used of the fullest monitored volume, or null when no monitored volumes are reported. */
export function worstDisk(m: Metrics | null | undefined, unmonitored?: string[] | null): number | null {
  const vols = (m?.volumes ?? []).filter((v) => v.total > 0 && !unmonitored?.some((u) => sameVolume(u, v.name)));
  if (!vols.length) return null;
  return Math.max(...vols.map((v) => ((v.total - v.free) / v.total) * 100));
}

export function memPercent(m: Metrics | null | undefined): number | null {
  if (!m?.mem_total) return null;
  return ((m.mem_used ?? 0) / m.mem_total) * 100;
}

/** A failed update as a Patch failed alert lists it. Severity is as a policy rates it (third-party updates are unspecified). */
export type FailedUpdate = { id: number; kind: "os" | "software"; update_id: string; kb?: string; title: string; severity: string; error?: string };
