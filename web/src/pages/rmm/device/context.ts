// What the device page hands to its tabs: the device record and the operations that need page-level UI (confirm, job drawer, dialogs).
import { createContext, useContext, type ReactNode } from "react";
import type { ActionResult } from "../actions";
import type { DeviceDetail } from "../types";

export type Ask = { title: string; message?: ReactNode; confirmLabel?: string; danger?: boolean };

export type DeviceOps = {
  device: DeviceDetail;
  /** Runs a device action. Confirms first when `ask` is given, opens the job drawer when the action returns a job, and reports errors. */
  act: (action: string, params?: Record<string, unknown>, opts?: { ask?: Ask; done?: string }) => Promise<ActionResult | null>;
  openJob: (jobId: number) => void;
  /** Refetch the device and every list on the page. */
  refresh: () => void;
  goToTab: (tab: string, extra?: Record<string, string>) => void;
  engageLockdown: () => void;
  releaseLockdown: () => void;
  startMaintenance: () => void;
  endMaintenance: () => void;
  deleteDevice: () => void;
  runScript: () => void;
};

export const DeviceContext = createContext<DeviceOps | null>(null);

export function useDevice(): DeviceOps {
  const ctx = useContext(DeviceContext);
  if (!ctx) throw new Error("useDevice must be used inside the device page");
  return ctx;
}
