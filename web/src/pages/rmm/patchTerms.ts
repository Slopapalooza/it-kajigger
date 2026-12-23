// The words for patching, in one place: the device's Patching tab, the Patching page (all clients or one), its
// Auto approve and Blocked rules, and the policy sections (Windows updates, Third-party updates, Software deployment).
// Import these instead of retyping a label. Code values (status, kind, category and decision keys) stay as the server
// and agent send them; only what people read is here.
import type { Tone } from "@/components/ui";

// ---- What is being updated -------------------------------------------------------------------------------------

export type UpdateKind = "os" | "software";

/** The two kinds of update: Windows Update's own, and Chocolatey package upgrades. Tab, section, and filter names. */
export const updateKindLabel: Record<UpdateKind, string> = { os: "Windows updates", software: "Third-party updates" };
/** The same, one word, for a badge on a row that can be either. */
export const updateKindShort: Record<UpdateKind, string> = { os: "Windows", software: "Third-party" };
export const updateKindTone: Record<UpdateKind, Tone> = { os: "gray", software: "blue" };

// ---- Status of an update on a device ---------------------------------------------------------------------------

/** Every place lists statuses in this order: the order an update moves through them, then the dead ends. */
export const PATCH_STATUSES = ["pending", "approved", "installed", "failed", "rejected"] as const;
export type PatchStatus = (typeof PATCH_STATUSES)[number];

export const patchStatusLabel: Record<string, string> = { pending: "Pending", approved: "Approved", installed: "Installed", failed: "Failed", rejected: "Rejected" };
export const patchStatusTone: Record<string, Tone> = { pending: "yellow", approved: "blue", installed: "green", failed: "red", rejected: "gray" };

/** How many installs of an update may fail in a row while the install windows still try it every time; after that
 * it waits 2 days, then 4, then a week between tries (everyWindowTries and failedRetrySQL in
 * server/internal/rmm/patch_failures.go). */
export const EVERY_WINDOW_TRIES = 3;

/** For a Status column's "?" tip. */
export const PATCH_STATUS_HELP =
  "Pending: not approved yet. One that shows an Auto-approves date waits out its deferral and approves itself then; one without waits for a technician. " +
  "Approved: installs in the next install window, or when a technician installs it " +
  "where the policy doesn't manage Windows updates. " +
  `Rejected: never installs. Failed: the last install did not succeed. The install windows keep trying it without a new approval: ` +
  `every window for its first ${EVERY_WINDOW_TRIES} failures in a row, then after 2 days, 4 days, and then once a week. ` +
  "Approve it again to try it in the next window without the wait, or reject it to stop the tries.";

/** Under a failed update's reason: how often it failed, when last, and when the install windows try it again. Null
 * for any other status. Servers before 0.1.25 leave out the dates. */
export function failedTriesNote(p: { status: string; failed_tries?: number; last_failed_at?: string | null; retry_after?: string | null }): string | null {
  if (p.status !== "failed" || p.failed_tries === undefined) return null;
  const n = p.failed_tries;
  const when = p.last_failed_at ? shortWhen(p.last_failed_at, true) : "";
  const failed = n <= 1 ? (when ? `Failed ${when}` : "Failed once") : `Failed ${n} times in a row${when ? `, last ${when}` : ""}`;
  const next = p.retry_after && Date.parse(p.retry_after) > Date.now()
    ? `Tries again in the first install window after ${shortWhen(p.retry_after, true)}`
    : "Tries again in the next install window";
  return `${failed}. ${next}.${n >= EVERY_WINDOW_TRIES ? " Reject it to stop trying." : ""}`;
}

/** "Dec 18", or with the time "Dec 18, 2:05 PM"; the year only when it is not this year. Its spaces do not break, so a
 * note that wraps keeps the date on one line. */
function shortWhen(v: string, withTime: boolean): string {
  const d = new Date(v);
  if (isNaN(d.getTime())) return "";
  const opts: Intl.DateTimeFormatOptions = { month: "short", day: "numeric" };
  if (d.getFullYear() !== new Date().getFullYear()) opts.year = "numeric";
  if (withTime) Object.assign(opts, { hour: "numeric", minute: "2-digit" });
  return d.toLocaleString(undefined, opts).replace(/\s/g, "\u00a0");
}

/** Under a pending update's status: when it approves itself, as its deferral ends. Null when it waits for a
 * technician instead, and on servers before 0.1.18, which leave the date out. */
export function autoApproveNote(p: { status: string; auto_approve_at?: string | null }): string | null {
  if (p.status !== "pending" || !p.auto_approve_at) return null;
  return `Auto-approves ${shortWhen(p.auto_approve_at, true)}`;
}

/** The note's tip: why the update waits, and what happens then. */
export function autoApproveTip(p: { released_at: string | null; auto_approve_at?: string | null }): string {
  const days = p.released_at && p.auto_approve_at ? Math.round((Date.parse(p.auto_approve_at) - Date.parse(p.released_at)) / 86_400_000) : NaN;
  const wait = Number.isFinite(days) && days > 0
    ? `Its policy or an Auto approve rule waits ${days === 1 ? "1 day" : `${days} days`} after an update's release (${shortWhen(p.released_at!, false)}) before approving it.`
    : "Its policy or an Auto approve rule waits a number of days after an update's release before approving it.";
  return `${wait} Then it installs in the next install window. Approve it now to install it sooner.`;
}

/** Under an update's status counts on the Patching page: when it approves itself on the devices where it is pending.
 * Null when every pending device waits for a technician. */
export function waitingNote(u: { pending: number; waiting?: number; auto_approve_from?: string | null; auto_approve_until?: string | null }): string | null {
  if (!u.waiting || !u.auto_approve_from) return null;
  const from = shortWhen(u.auto_approve_from, false);
  const until = shortWhen(u.auto_approve_until || u.auto_approve_from, false);
  const when = from === until ? from : `${from} – ${until}`;
  if (u.waiting >= u.pending) return `Auto-approves ${when}`;
  return `${u.waiting} of ${u.pending} pending ${u.waiting === 1 ? "auto-approves" : "auto-approve"} ${when}`;
}

/** Who decided an update, under its status: a technician's name, "policy", or "rule" (an Auto approve or Blocked rule). */
export function decidedBy(status: string, by: string | null | undefined): string | null {
  if (!by || status === "pending" || status === "installed") return null;
  // A failed update was approved first; "Failed, by policy" would read as if the policy made it fail.
  const pre = status === "failed" ? "approved " : "";
  if (by === "policy") return `${pre}by policy`;
  if (by === "rule") return status === "rejected" ? "by a Blocked rule" : `${pre}by an Auto approve rule`;
  return `${pre}by ${by}`;
}

// ---- Severity --------------------------------------------------------------------------------------------------

/** Microsoft's severity ratings, highest first. Third-party updates have none (always unspecified). */
export const PATCH_SEVERITIES = [
  { key: "critical", label: "Critical" },
  { key: "important", label: "Important" },
  { key: "moderate", label: "Moderate" },
  { key: "low", label: "Low" },
  { key: "unspecified", label: "Unspecified" },
] as const;

export const patchSeverityLabel: Record<string, string> = Object.fromEntries(PATCH_SEVERITIES.map((s) => [s.key, s.label]));
export const patchSeverityTone: Record<string, Tone> = { critical: "red", important: "yellow", moderate: "blue", low: "gray", unspecified: "gray" };

export const UNSPECIFIED_HELP = "Updates Microsoft gave no severity rating, which includes most updates that are not security updates.";
/** How an unrated update in the two rated categories counts, wherever severity decides. */
export const UNRATED_COUNTS_AS = "An unrated security update counts as Important, an unrated critical update as Critical.";
export const SEVERITY_HELP = `The rating Microsoft gives a Windows update. ${UNRATED_COUNTS_AS} Unspecified means no rating, which includes most updates that are not security updates.`;

// ---- Windows Update category -----------------------------------------------------------------------------------

/**
 * Windows Update categories. `key` is how a policy's patching.approvals and a rule name the category
 * (server/internal/rmm/patch_categories.go); `agent` is what the agent reports on an update. `label` names the
 * category (a policy row, a rule, a filter); `one` names a single update of it (under an update's title).
 */
export const PATCH_CATEGORIES = [
  { key: "security", agent: "security", label: "Security updates", one: "Security update", help: "Fixes for security problems, rated by severity. Unrated ones, which include most monthly cumulative updates, count as Important." },
  { key: "critical_updates", agent: "critical", label: "Critical updates", one: "Critical update", help: "Fixes for critical problems that are not security fixes." },
  { key: "rollups", agent: "rollup", label: "Update rollups", one: "Update rollup", help: "Rollups of earlier fixes, and the monthly Malicious Software Removal Tool." },
  { key: "updates", agent: "update", label: "Updates", one: "Update", help: "Fixes that are neither security nor critical fixes." },
  { key: "service_packs", agent: "service_pack", label: "Service packs", one: "Service pack", help: "Collections of fixes for an older product, installed as one package." },
  { key: "feature_packs", agent: "feature_pack", label: "Feature packs", one: "Feature pack", help: "New features released outside a Windows version upgrade." },
  { key: "upgrades", agent: "upgrade", label: "Upgrades", one: "Upgrade", help: "Windows version upgrades, such as the yearly feature update." },
  { key: "drivers", agent: "driver", label: "Drivers", one: "Driver", help: "Hardware drivers offered through Windows Update." },
  { key: "definitions", agent: "definition", label: "Definition updates", one: "Definition update", help: "Defender security intelligence and similar definition packages. They are never deferred." },
  { key: "tools", agent: "tool", label: "Tools", one: "Tool", help: "Utilities Microsoft offers through Windows Update to help with a task." },
] as const;

/** A category as a policy or rule names it ("rollups" -> "Update rollups"). */
export const patchCategoryName: Record<string, string> = Object.fromEntries(PATCH_CATEGORIES.map((c) => [c.key, c.label]));

const agentCategoryName: Record<string, string> = { ...Object.fromEntries(PATCH_CATEGORIES.map((c) => [c.agent, c.one])), other: "Other" };

/** The category key for what a device reported: the agent's short key ("rollup") or Windows Update's own name
 * ("Update Rollups"), matched as the server does (patchCategory in server/internal/rmm/patch_categories.go). */
function categoryKey(reported: string): string | null {
  const c = reported.toLowerCase().replaceAll("_", " ").trim();
  const order: [string, string][] = [
    ["driver", "drivers"], ["definition", "definitions"], ["feature pack", "feature_packs"], ["upgrade", "upgrades"], ["security", "security"],
    ["critical", "critical_updates"], ["rollup", "rollups"], ["service pack", "service_packs"], ["tool", "tools"],
  ];
  for (const [part, key] of order) if (c.includes(part)) return key;
  return c === "update" || c === "updates" ? "updates" : null;
}

/** The category the agent reported for one update ("rollup" or "Update Rollups" -> "Update rollup"). Null for
 * third-party updates, whose category ("software") only repeats their kind. */
export function patchCategoryLabel(category: string | null | undefined): string | null {
  if (!category || category === "software") return null;
  if (agentCategoryName[category]) return agentCategoryName[category]!;
  const key = categoryKey(category);
  return PATCH_CATEGORIES.find((c) => c.key === key)?.one ?? category;
}

export const CATEGORY_HELP = "The classification Windows Update gives the update.";

// ---- Optional and preview --------------------------------------------------------------------------------------

export const OPTIONAL_LABEL = "Optional and preview updates";
/** The badge or note on one such update. */
export const OPTIONAL_ONE = "Optional";
export const OPTIONAL_HELP = "Updates Windows Update offers only on request, such as the preview of next month's cumulative update.";

// ---- Deciding --------------------------------------------------------------------------------------------------

/** A policy's choice for a category or severity. Manual leaves the update Pending for a technician. */
export const approvalChoiceLabel: Record<string, string> = {
  approve: "Approve", manual: "Manual", reject: "Reject", severity: "Follow severity", category: "Follow category",
};
export const APPROVAL_CHOICE_HELP =
  "Approve installs the update in the next install window. Manual leaves it Pending until a technician approves it. Reject never installs it.";

/** The two kinds of approval rule, by the Patching tab that lists them. */
export const ruleTabLabel: Record<"approve" | "reject", string> = { approve: "Auto approve", reject: "Blocked" };
/** All of them together. */
export const APPROVAL_RULES = "Approval rules";

/** Which decision wins, for the one "?" tip on the Auto approve and Blocked tabs and wherever a policy mentions rules. */
export const RULE_ORDER_HELP =
  "A rule for one update decides first: the one nearest the device's policy wins (its policy, then parent policies, then global), and at the same " +
  "place Blocked beats Auto approve. Severity and category rules come next, then the policy's own settings. A technician's rejection always stands.";

/** What a technician's actions are called, on a device and on the Patching page. */
export const patchActionLabel = {
  approve: "Approve",
  approveAgain: "Approve again",
  reject: "Reject",
  reset: "Reset to pending",
  installNow: "Install now",
  installApproved: "Install approved updates",
  scan: "Scan for updates",
} as const;

// ---- Timing ----------------------------------------------------------------------------------------------------

export const INSTALL_WINDOW = "Install window";
export const DEFERRAL = "Deferral";
/** How the server defers (decidePatch in server/internal/rmm/patches.go): only what a policy or a broad Auto approve rule
 * approves waits; a technician's approval never does. */
export const DEFERRAL_HELP =
  "Updates the policy approves wait this many days after their release, so problems others run into surface first. " +
  "Definition updates and updates a technician approves are never deferred; an Auto approve rule can set its own deferral.";
export const RESTART_REQUIRED = "Restart required";

// ---- Third-party software ----------------------------------------------------------------------------------------

export const PACKAGE_ID = "Chocolatey package ID";
/** Where the agent found an installed title. */
export const softwareSourceLabel: Record<string, string> = { registry: "Installed program", choco: "Chocolatey", appx: "Store app" };
export const SOFTWARE_SOURCE_HELP = "Where the agent found it: the Windows list of installed programs, Chocolatey, or the Microsoft Store. Only Chocolatey packages can be updated or uninstalled from here.";
