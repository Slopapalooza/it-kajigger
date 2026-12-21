// A configuration on one device, through the device's policy overrides (`configurations` merged by `id`, like policies):
// add it for that device alone, or switch off the items its policies list.
import { api } from "@/lib/api";
import { uuid } from "@/lib/library";
import type { PolicyConfiguration } from "@/lib/configurations";
import type { DevicePolicy } from "@/pages/rmm/device/policy";

type Overrides = Record<string, any>;

async function current(deviceId: number) {
  const p = await api.get<DevicePolicy>(`/rmm/devices/${deviceId}/policy`);
  return { overrides: structuredClone(p.overrides ?? {}) as Overrides, effective: (p.policy_config?.configurations ?? []) as PolicyConfiguration[] };
}

function save(deviceId: number, overrides: Overrides, list: PolicyConfiguration[]) {
  const next = { ...overrides };
  if (list.length) next.configurations = list;
  else delete next.configurations;
  return api.patch(`/rmm/devices/${deviceId}`, { policy_overrides: next });
}

/**
 * Applies a configuration to one device: switches back on what an override switched off, or adds it as the device's
 * own. Returns false when the device's policies already apply it and nothing was changed.
 */
export async function applyOnDevice(deviceId: number, configurationId: number): Promise<boolean> {
  const { overrides, effective } = await current(deviceId);
  const own = ((overrides.configurations ?? []) as PolicyConfiguration[]).filter((x) => x.configuration_id === configurationId);
  const rest = ((overrides.configurations ?? []) as PolicyConfiguration[]).filter((x) => x.configuration_id !== configurationId);
  const switchedOff = own.filter((x) => x.disabled);
  if (switchedOff.length) {
    // Dropping the "off" items lets the policies' items apply again; an own item stays on.
    await save(deviceId, overrides, [...rest, ...own.filter((x) => !x.disabled)]);
    return true;
  }
  if (own.length || effective.some((x) => x.configuration_id === configurationId && !x.disabled)) return false;
  await save(deviceId, overrides, [...rest, { id: uuid(), configuration_id: configurationId }]);
  return true;
}

/** Stops a configuration on one device: removes the device's own item and switches off the items its policies list. */
export async function removeOnDevice(deviceId: number, configurationId: number): Promise<void> {
  const { overrides, effective } = await current(deviceId);
  const rest = ((overrides.configurations ?? []) as PolicyConfiguration[]).filter((x) => x.configuration_id !== configurationId);
  const off = effective.filter((x) => x.configuration_id === configurationId).map((x) => ({ id: x.id, configuration_id: configurationId, disabled: true }));
  await save(deviceId, overrides, [...rest, ...off]);
}
