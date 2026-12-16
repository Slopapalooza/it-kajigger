// Demo fixtures: a device's software as one row per app, and apps installed twice (server/internal/rmm/software_apps.go).
// Some devices still list the old 7-Zip installer's entry next to the 7zip package's program, as devices that had
// 7-Zip installed by hand before the package often do.

import { devices } from "./base";
import { softwareByDevice } from "./rmm";
import { day, DemoError, find, get, hoursAgo, list, minutesAgo, on, unavailable, type Ctx } from "../server";

const OLD_SEVEN_ZIP = { name: "7-Zip 19.00 (x64 edition)", version: "19.00.00.0" };
const hasOldSevenZip = (id: number) => id % 4 === 1 && (softwareByDevice.get(id) ?? []).some((s) => s.package_id === "7zip");

// The old entry is in the inventory like any program, so Software inventory lists it too.
for (const d of devices) {
  if (!hasOldSevenZip(d.id)) continue;
  const rows = softwareByDevice.get(d.id)!;
  rows.push({ ...OLD_SEVEN_ZIP, publisher: "Igor Pavlov", install_date: day(-900), source: "registry", package_id: null, size_bytes: 4_900_000, icon_hash: null });
  rows.sort((a, b) => a.name.localeCompare(b.name));
}

const isOld = (s: { name: string; version: string | null }) => s.name === OLD_SEVEN_ZIP.name && s.version === OLD_SEVEN_ZIP.version;

function appRows(id: number) {
  const old = hasOldSevenZip(id);
  return softwareByDevice.get(id)!.filter((s) => !isOld(s)).map((s) => {
    const managed = s.source === "choco";
    const duplicates = s.package_id === "7zip" && old ? [OLD_SEVEN_ZIP] : [];
    return {
      ...s, managed, package_version: managed ? s.version : null, includes: s.package_id === "7zip" ? ["7zip.install"] : [],
      duplicates, also: [], replace: duplicates.length ? { package: "7zip", remove: duplicates, force: true } : null,
    };
  });
}

function duplicates(c: Ctx) {
  const clientId = c.query.get("client_id");
  const devs = devices.filter((d) => hasOldSevenZip(d.id) && (!clientId || String(d.client_id) === clientId)).map((d) => {
    const keep = softwareByDevice.get(d.id)!.find((s) => s.package_id === "7zip")!;
    return {
      device_id: d.id, name: d.display_name || d.hostname, client_id: d.client_id, client_name: d.client_name, online: d.online,
      keep: { name: keep.name, version: keep.version }, managed: true, replace: { package: "7zip", remove: [OLD_SEVEN_ZIP], force: true },
    };
  }).sort((a, b) => a.name.localeCompare(b.name));
  const items = devs.length ? [{ package: "7zip", name: "7-Zip", icon_hash: null, devices: devs }] : [];
  return { items, total: items.length };
}

// Failed installs: a policy's Zoom install turned away by the community repository on a few workstations, one device
// where another product's copy of Chocolatey stopped Chocolatey's installer, and a Replace with Chocolatey that removed
// WinSCP and then could not install the package, because two of Chocolatey's packages on the device were out of step.
const TOO_MANY = "Chocolatey's community repository turned the download away: too many downloads from this network in a short time (HTTP 429).";
const OTHER_CHOCO = "Chocolatey could not be installed: its installer found another product's copy of Chocolatey on this device (C:\\Program Files\\Fieldkit\\bin\\choco.exe) and stopped. Update this device's agent: from 0.1.36 it installs IT-Kajigger's own Chocolatey beside the other copy.";
const OUT_OF_STEP = "Chocolatey's packages on this device are out of step: notepadplusplus 8.8.9 requires notepadplusplus.install 8.8.9, but notepadplusplus.install 8.9.7 is installed, and Chocolatey installs nothing until that is fixed. Updating notepadplusplus usually fixes it; then try again.";
type DemoFailure = {
  device_id: number; device_name: string; client_id: number; client_name: string; online: boolean; action: string; package: string; version: null;
  name: string; reason: string; failed_at: string; job_id: number; source: string; removed: string[] | null; fix_package: string | null;
};
const failures: DemoFailure[] = (() => {
  const noZoom = devices.filter((d) => !(softwareByDevice.get(d.id) ?? []).some((s) => s.package_id === "zoom") && (softwareByDevice.get(d.id) ?? []).some((s) => s.package_id === "googlechrome"));
  const rows = noZoom.slice(0, 3).map((d, i) => ({ d, pkg: "zoom", name: "Zoom Workplace", reason: TOO_MANY, at: hoursAgo(1 + i) }));
  const other = devices.find((d) => !noZoom.slice(0, 3).includes(d) && !(softwareByDevice.get(d.id) ?? []).some((s) => s.package_id === "vlc") && d.role !== "server");
  if (other) rows.push({ d: other, pkg: "vlc", name: "VLC media player", reason: OTHER_CHOCO, at: minutesAgo(40) });
  const out: DemoFailure[] = rows.map((r, i) => ({
    device_id: r.d.id, device_name: r.d.display_name || r.d.hostname, client_id: r.d.client_id, client_name: r.d.client_name, online: r.d.online,
    action: "install", package: r.pkg, version: null, name: r.name, reason: r.reason, failed_at: r.at, job_id: 7100 + i, source: "policy", removed: null, fix_package: null,
  }));
  const replaced = devices.find((d) => d.role === "server" && d.online && (softwareByDevice.get(d.id) ?? []).some((s) => s.package_id === "notepadplusplus"))
    ?? devices.find((d) => d.role === "server" && d.online);
  if (replaced) {
    out.push({
      device_id: replaced.id, device_name: replaced.display_name || replaced.hostname, client_id: replaced.client_id, client_name: replaced.client_name, online: replaced.online,
      action: "replace", package: "winscp", version: null, name: "WinSCP", reason: OUT_OF_STEP, failed_at: hoursAgo(2), job_id: 7110, source: "manual",
      removed: ["WinSCP 5.11.1"], fix_package: "notepadplusplus",
    });
  }
  return out;
})();

function failureList(c: Ctx) {
  const clientId = c.query.get("client_id");
  const deviceId = c.query.get("device_id");
  const items = failures.filter((f) => (!clientId || String(f.client_id) === clientId) && (!deviceId || String(f.device_id) === deviceId))
    .sort((a, b) => a.name.localeCompare(b.name) || a.device_name.localeCompare(b.device_name));
  return { items, total: items.length };
}

/** Registered before the RMM fixtures, so these answer first. */
export function register() {
  get("/rmm/devices/:id/software", (c) => list(appRows(find(devices, c.params.id!, "device").id), c, { search: ["name", "publisher", "package_id"] }));
  get("/rmm/software/duplicates", duplicates);
  get("/rmm/software/failures", failureList);
  on("POST", "/rmm/devices/:id/software/failures/clear", (c) => {
    const i = failures.findIndex((f) => String(f.device_id) === c.params.id && f.job_id === Number((c.body as { job_id?: number } | null)?.job_id));
    if (i < 0) throw new DemoError(404, "failed software job not found", "not_found");
    failures.splice(i, 1);
    return { ok: true };
  });
  on("POST", "/rmm/devices/:id/software/replace", () => { throw unavailable("Replacing software"); });
}
