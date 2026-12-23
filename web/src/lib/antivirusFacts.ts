// What a device's antivirus report says about its protection, without React, so `node --test` can run the tests
// (antivirusFacts.test.mjs). Plain syntax only: Node strips the types when it loads this file.

/**
 * What a device's antivirus report says by its age. "waiting": it is overdue, but the device is offline or has only just
 * connected. "overdue": the device should have reported. "other_product" and "agent_outdated": agents up to 0.1.43 send no
 * report while Defender is off; another product is known, or nothing is.
 */
export type ReportState = "current" | "waiting" | "overdue" | "other_product" | "agent_outdated";

/** The parts of an antivirus row that decide its state. */
export type ReportRow = {
  /** null when Microsoft Defender gave no status. */
  status: unknown; status_error?: string | null; other_products: { enabled?: boolean }[] | null; active_threats: number;
  /** The next report should have arrived long ago: what the device reported then may no longer be so. */
  av_report_overdue?: boolean;
  /** The other antivirus product the server knows of where the report cannot name it. */
  av_known_product?: string | null;
};

/** Whether Defender gave no answer while no other product is active. */
export const defenderSilent = (statusError: string | null | undefined, others: { enabled?: boolean }[] | null | undefined): boolean =>
  !!statusError && !(others ?? []).some((o) => o.enabled !== false);

/**
 * A row's state, given whether anything is wrong with it. A report that is overdue never reads as protected. "other" is a
 * device with another product that nothing says is on.
 */
export function protectionState(r: ReportRow, hasProblems: boolean): "protected" | "problem" | "unknown" | "other" {
  if (r.active_threats > 0) return "problem";
  if (r.av_known_product) return "other";
  if (r.av_report_overdue) return "unknown";
  if (!r.status && !defenderSilent(r.status_error, r.other_products)) return "unknown";
  return hasProblems ? "problem" : "protected";
}

/**
 * What to know before the server moves, on the card of a device that is to be locked down: without DNS it follows only
 * some changes of the server's address. Null when the policy allows DNS, or is not loaded yet.
 */
export const lockdownHint = (lockedDown: boolean, allowDns: boolean | undefined): string | null =>
  lockedDown && allowDns === false ? "Its policy blocks DNS: release the device before this server's address changes." : null;

/**
 * Why an overdue report leaves the state open: what to say about it, given when it arrived ("" when there is none, or one
 * from before the server noted the time).
 */
export function overdueText(state: ReportState | undefined, reportedAt: string): string {
  if (state === "agent_outdated") return "Antivirus not known: update the agent to see this";
  return reportedAt ? `No antivirus report since ${reportedAt}` : "No current antivirus report";
}
