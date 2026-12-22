// What a device's antivirus report says about its protection, without React, so `node --test` can run the tests
// (antivirusFacts.test.mjs). Plain syntax only: Node strips the types when it loads this file.

/** The parts of an antivirus row that decide its state. */
export type ReportRow = {
  /** null when Microsoft Defender gave no status. */
  status: unknown; status_error?: string | null; other_products: { enabled?: boolean }[] | null; active_threats: number;
  /** The next report should have arrived long ago: what the device reported then may no longer be so. */
  av_report_overdue?: boolean;
};

/** Whether Defender gave no answer while no other product is active. */
export const defenderSilent = (statusError: string | null | undefined, others: { enabled?: boolean }[] | null | undefined): boolean =>
  !!statusError && !(others ?? []).some((o) => o.enabled !== false);

/** A row's state, given whether anything is wrong with it. A report that is overdue never reads as protected. */
export function protectionState(r: ReportRow, hasProblems: boolean): "protected" | "problem" | "unknown" {
  if (r.active_threats > 0) return "problem";
  if (r.av_report_overdue) return "unknown";
  if (!r.status && !defenderSilent(r.status_error, r.other_products)) return "unknown";
  return hasProblems ? "problem" : "protected";
}
