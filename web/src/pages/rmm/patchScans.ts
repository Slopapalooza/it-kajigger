// How much a device's list of updates says: when it last asked every source, and what kept it from doing so. A short
// list is good news only when the search behind it was complete. No imports of values, so node --test can load it.
import type { PatchSummary } from "./types";

/** How many days a full search for Windows updates counts (KnownDays in server/internal/patching). */
export const UPDATES_KNOWN_DAYS = 30;

/** Whether "no update is missing" is known: the device completed a search for Windows updates recently. */
export function updatesKnown(s: PatchSummary | null | undefined, now = Date.now()): boolean {
  const at = Date.parse(s?.last_scan_at ?? "");
  return Number.isFinite(at) && now - at <= UPDATES_KNOWN_DAYS * 86_400_000;
}

export type ScanNotice = { kind: "os" | "software"; text: string; reason: string | null; /** The last full search. */ since: string | null };

const sentence = (s: string | null | undefined) => (s?.trim() ? `${s.trim().replace(/\.+$/, "")}.` : null);

/** What to say above a device's updates when the list may be old or incomplete. `openSoftware` is how many third-party
 * updates are listed as not installed: a device without Chocolatey is worth a note only when there are any. While
 * `chocoProblem` is set, the page has a banner of its own about it (ChocoProblem.tsx), so a third-party search that was
 * not complete gets no second one. */
export function scanNotices(s: PatchSummary | null | undefined, openSoftware: number, chocoProblem: string | null = null, now = Date.now()): ScanNotice[] {
  const out: ScanNotice[] = [];
  const os = s?.scans?.os, software = s?.scans?.software;
  const osSince = s?.last_scan_at ?? null, softwareSince = s?.software_scan_at ?? null;
  if (os && os.state !== "complete") {
    out.push({ kind: "os", text: "The last search for Windows updates was not complete. Newer updates may be missing from this list.", reason: sentence(os.error), since: osSince });
  } else if (osSince && !updatesKnown(s, now)) {
    out.push({ kind: "os", text: `This device has not searched for Windows updates in ${UPDATES_KNOWN_DAYS} days. Newer updates may be missing from this list.`, reason: null, since: osSince });
  }
  if (software?.state === "absent") {
    if (openSoftware > 0) {
      out.push({ kind: "software", text: "Third-party updates are no longer checked on this device. The ones listed are from an earlier search.", reason: sentence(software.error), since: softwareSince });
    }
  } else if (software && software.state !== "complete" && !chocoProblem) {
    out.push({ kind: "software", text: "The last search for third-party updates was not complete. Some may be missing from this list, and the ones listed may be from an earlier search.", reason: sentence(software.error), since: softwareSince });
  }
  return out;
}
