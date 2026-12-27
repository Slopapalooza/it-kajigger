// The device's effective policy (GET /rmm/devices/{id}/policy), shared by the tabs that show where a setting comes from.
import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";

/** One policy on the device's folder path, or the device's own overrides (kind "overrides"). */
export type PolicyLayer = {
  kind: "global" | "client" | "folder" | "overrides"; folder_id?: number; folder_name?: string; policy_id?: number; policy_name?: string;
  position: number; applied: boolean; reason?: "disabled" | "other_class" | "replaced";
};

export type DevicePolicy = {
  /** The strongest policy that applies (null when none does). */
  policy_id: number | null;
  policy_name: string;
  /** Every policy on the device's folder path, strongest first, applied or not; overrides first when the device has any. */
  layers: PolicyLayer[];
  /** Setting path ("patching.defer_days", "conditions[cpu-high]") to the index of the layer that supplied it. */
  sources: Record<string, number>;
  /** The merged config: the policy chain with this device's overrides on top. */
  config: Record<string, any>;
  /** The policy chain alone. */
  policy_config: Record<string, any> | null;
  /** This device's own overrides. */
  overrides: Record<string, any> | null;
  /** Protections the policy keeps off while it manages Defender, and the value it sets. */
  antivirus_turns_off?: Record<string, string>;
  /** Sections with server-side defaults, filled in. */
  resolved?: {
    ghost?: { enabled: boolean; read: string[]; write: string[]; terminal: "system" | "off"; require_code: boolean; notice: "tray" | "none"; hours: number; nightly_scan?: boolean; nightly_scan_time?: string };
    desktop_preview?: { enabled: boolean; interval_minutes: number; notify_user: boolean; keep: number };
  };
};

export const devicePolicyKey = (deviceId: number) => ["rmm-device-policy", deviceId];

export const useDevicePolicy = (deviceId: number, enabled = true) =>
  useQuery({ queryKey: devicePolicyKey(deviceId), queryFn: () => api.get<DevicePolicy>(`/rmm/devices/${deviceId}/policy`), enabled });

/** The layer that supplied a setting or anything under it (the strongest one), or undefined when nothing sets it. */
export function sourceOf(p: DevicePolicy | undefined, keys: string | string[]): PolicyLayer | undefined {
  if (!p?.sources) return undefined;
  const list = Array.isArray(keys) ? keys : [keys];
  let best = -1;
  for (const [path, i] of Object.entries(p.sources)) {
    if (list.some((k) => path === k || path.startsWith(k + ".") || path.startsWith(k + "["))) {
      if (best < 0 || i < best) best = i;
    }
  }
  return best >= 0 ? p.layers[best] : undefined;
}

/** Every layer that supplied something under these keys, strongest first (a merged list can come from several). */
export function sourcesOf(p: DevicePolicy | undefined, keys: string | string[]): PolicyLayer[] {
  if (!p?.sources) return [];
  const list = Array.isArray(keys) ? keys : [keys];
  const idx = new Set<number>();
  for (const [path, i] of Object.entries(p.sources)) {
    if (list.some((k) => path === k || path.startsWith(k + ".") || path.startsWith(k + "["))) idx.add(i);
  }
  return [...idx].sort((a, b) => a - b).map((i) => p.layers[i]).filter(Boolean);
}

/**
 * The policy behind a section of the device's settings, for links: the strongest policy that sets something in it,
 * else the device's strongest policy. Null when no policy applies.
 */
export function sectionPolicy(p: DevicePolicy | undefined, keys: string | string[]): { id: number; name: string } | null {
  if (!p) return null;
  const list = Array.isArray(keys) ? keys : [keys];
  let best = -1;
  for (const [path, i] of Object.entries(p.sources ?? {})) {
    const l = p.layers[i];
    if (l?.kind === "overrides" || !l?.policy_id) continue;
    if (list.some((k) => path === k || path.startsWith(k + ".") || path.startsWith(k + "["))) {
      if (best < 0 || i < best) best = i;
    }
  }
  if (best >= 0) return { id: p.layers[best].policy_id!, name: p.layers[best].policy_name ?? "" };
  return p.policy_id ? { id: p.policy_id, name: p.policy_name } : null;
}

/** Link to one section of a policy in the policy editor. */
export const policySection = (policyId: number, section: string) => `/policies/${policyId}?section=${section}`;
