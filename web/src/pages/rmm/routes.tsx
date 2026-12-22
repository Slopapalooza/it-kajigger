import { Navigate, Route } from "react-router";
import Activity from "./Activity";
import Alerts from "./Alerts";
import Antivirus from "./Antivirus";
import Backups from "@/pages/backups";
import BitLocker from "./BitLocker";
import Compliance from "./Compliance";
import BackupSettings from "@/pages/backups/Settings";
import DeviceGroups from "./DeviceGroups";
import DevicePage from "./DevicePage";
import GhostWorkspace from "./ghost/GhostWorkspace";
import GhostWorkspaces from "./ghost/GhostWorkspaces";
import Devices from "./Devices";
import Jobs from "./Jobs";
import Patching from "./Patching";
import GuestLinks from "./GuestLinks";
import RemoteSessions from "./RemoteSessions";
import SoftwareInventory from "./SoftwareInventory";

/** Routes for this area, mounted both at "/" (all clients) and "/c/:clientId" (one client). Paths are relative. */
export function rmmRoutes() {
  return (
    <>
      <Route path="devices" element={<Devices />} />
      <Route path="device-groups" element={<DeviceGroups />} />
      <Route path="devices/:id" element={<DevicePage />} />
      <Route path="devices/:id/ghost" element={<GhostWorkspace />} />
      <Route path="ghost-workspaces" element={<GhostWorkspaces />} />
      <Route path="alerts" element={<Alerts />} />
      <Route path="patching" element={<Patching />} />
      <Route path="antivirus" element={<Antivirus />} />
      <Route path="bitlocker" element={<BitLocker />} />
      <Route path="compliance" element={<Compliance />} />
      {/* The page was "BitLocker keys" at /recovery-keys before 0.1.15. */}
      <Route path="recovery-keys" element={<Navigate to="../bitlocker" replace />} />
      <Route path="backups" element={<Backups />} />
      <Route path="admin/backups" element={<BackupSettings />} />
      <Route path="software-inventory" element={<SoftwareInventory />} />
      <Route path="remote-sessions" element={<RemoteSessions />} />
      <Route path="guest-links" element={<GuestLinks />} />
      <Route path="activity" element={<Activity />} />
      <Route path="jobs" element={<Jobs />} />
    </>
  );
}
