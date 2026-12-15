// Demo fixtures: a device's software as one row per app, and apps installed twice (server/internal/rmm/software_apps.go).
// Some devices still list the old 7-Zip installer's entry next to the 7zip package's program, as devices that had
// 7-Zip installed by hand before the package often do.

import { devices } from "./base";
import { softwareByDevice } from "./rmm";
import { day, find, get, list, on, unavailable, type Ctx } from "../server";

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

/** Registered before the RMM fixtures, so these answer first. */
export function register() {
  get("/rmm/devices/:id/software", (c) => list(appRows(find(devices, c.params.id!, "device").id), c, { search: ["name", "publisher", "package_id"] }));
  get("/rmm/software/duplicates", duplicates);
  on("POST", "/rmm/devices/:id/software/replace", () => { throw unavailable("Replacing software"); });
}
