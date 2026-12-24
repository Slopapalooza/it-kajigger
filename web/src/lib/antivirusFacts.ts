// What a device's antivirus report says about its protection, without React, so `node --test` can run the tests
// (antivirusFacts.test.mjs). Plain syntax only: Node strips the types when it loads this file.

/**
 * What a device's antivirus report says by its age. "waiting": it is overdue, but the device is offline or has only just
 * connected. "overdue": the device should have reported. "kept": the device was away, and its report still counted when it
 * was last online. "other_product" and "agent_outdated": agents up to 0.1.43 send no report while Defender is off; another
 * product is known, or nothing is.
 */
export type ReportState = "current" | "kept" | "waiting" | "overdue" | "other_product" | "agent_outdated";

/** The parts of Microsoft Defender's status that decide whether it protects the device. */
export type DefenderStatus = {
  antivirus_enabled?: boolean | null; am_service_enabled?: boolean | null; realtime_enabled?: boolean | null; tamper_protected?: boolean | null;
  running_mode?: string | null; signature_age_days?: number | null;
};

/** The parts of an antivirus row that decide its state. */
export type ReportRow = {
  /** null when Microsoft Defender gave no status. */
  status: DefenderStatus | null; status_error?: string | null; active_threats: number;
  other_products: { name: string; enabled?: boolean; up_to_date?: boolean }[] | null;
  /** The device's policy manages Defender. */
  defender_managed?: boolean;
  /** The next report should have arrived long ago: what the device reported then may no longer be so. */
  av_report_overdue?: boolean;
  /** The other antivirus product the server knows of where the report cannot name it. */
  av_known_product?: string | null;
};

/** Whether Defender only watches beside another antivirus. */
export const passive = (status: DefenderStatus) => /passive|edr block/i.test(status.running_mode ?? "");

/**
 * Whether to show Microsoft Defender's settings and actions (protections, scans, attack surface reduction rules) for
 * a device: its policy manages Defender, or Defender is a working antivirus there (real-time protection on, not in
 * passive mode), with or without another product installed. Devices protected only by another product see that
 * product instead. Other antivirus and EDR products get their own checks here as they are supported.
 */
export function showDefender(status: DefenderStatus | null | undefined, managedByPolicy: boolean): boolean {
  if (managedByPolicy) return true;
  if (!status || passive(status)) return false;
  return status.antivirus_enabled !== false && status.realtime_enabled === true;
}

/** Shown when the agent reports that Microsoft Defender is installed but gives no answer, and nothing else is active. */
export const DEFENDER_SILENT = "Microsoft Defender does not answer";

/** Problems with the antivirus products other than Defender, for devices that do not use Defender. */
export function otherProductProblems(others: { name: string; enabled?: boolean; up_to_date?: boolean }[] | null | undefined): string[] {
  const list = others ?? [];
  if (!list.some((o) => o.enabled !== false)) return ["No active antivirus"];
  // A disabled product beside an enabled one is usually a leftover; only the working ones matter.
  return list.filter((o) => o.enabled !== false && o.up_to_date === false).map((o) => `${o.name} is out of date`);
}

/** Whether Defender gave no answer while no other product is active. */
export const defenderSilent = (statusError: string | null | undefined, others: { enabled?: boolean }[] | null | undefined): boolean =>
  !!statusError && !(others ?? []).some((o) => o.enabled !== false);

/** Whether Defender's status says that it is on or off. */
const defenderTold = (s: DefenderStatus | null): boolean =>
  !!s && (s.realtime_enabled != null || s.antivirus_enabled === false || passive(s) || /^\s*not running/i.test(s.running_mode ?? ""));

/**
 * A row's state, given whether anything is wrong with it. A report that is overdue never reads as protected. "other" is a
 * device with another product that nothing says is on.
 */
export function protectionState(r: ReportRow, hasProblems: boolean): "protected" | "problem" | "unknown" | "other" {
  if (r.active_threats > 0) return "problem";
  if (r.av_known_product) return "other";
  if (r.av_report_overdue) return "unknown";
  if (!defenderTold(r.status) && !r.status_error && !r.other_products?.length) return "unknown";
  return hasProblems ? "problem" : "protected";
}

/**
 * Why no antivirus is on, in the words of the compliance check (antivirusReported in server/internal/compliance); null when
 * one is on, or when the report does not say.
 */
function nothingOn(r: ReportRow): string | null {
  const s = r.status;
  const others = r.other_products ?? [];
  if (others.some((o) => o.enabled !== false)) return null;
  if (!s) {
    if (r.status_error) return `${DEFENDER_SILENT}, and no other antivirus is on`;
    return others.length ? `${others[0]!.name.trim()} is off, and Microsoft Defender reports no status` : null;
  }
  const how = /^\s*not running/i.test(s.running_mode ?? "") ? "not running" : s.antivirus_enabled === false ? "off" : passive(s) ? "in passive mode" : null;
  if (how) return `Microsoft Defender is ${how}, and no other antivirus is on`;
  return s.realtime_enabled === false ? "Real-time protection is off" : null;
}

/**
 * What is wrong with a device's protection, most serious first; empty when everything is fine. `old` is why its report no
 * longer counts, or null. While another product is on, Windows turns Defender off, whatever a policy sets for it.
 */
export function protectionProblems(r: ReportRow, old: string | null): string[] {
  const s = r.status;
  const others = r.other_products ?? [];
  const out: string[] = [];
  if (r.active_threats > 0) out.push(`${r.active_threats} active ${r.active_threats === 1 ? "threat" : "threats"}`);
  if (r.av_known_product) return out;
  if (old) return [...out, old];
  const none = nothingOn(r);
  if (none) out.push(none);
  if (!s || !showDefender(s, !!r.defender_managed && !others.some((o) => o.enabled !== false))) {
    if (none) return out;
    return [...out, ...(!s && !others.length ? ["No status reported"] : otherProductProblems(others))];
  }
  if (s.am_service_enabled === false) out.push("Antimalware service is stopped");
  if ((s.signature_age_days ?? 0) > 7) out.push(`Microsoft Defender's definitions are ${Math.round(s.signature_age_days ?? 0)} days old`);
  if (s.tamper_protected === false) out.push("Tamper protection is off");
  return out;
}

/** The answer from when a device was last online: what was wrong then, or "" (KeptAnswer in server/internal/antivirus, for reports). */
export const keptText = (lastOnline: string, problem: string): string =>
  problem ? `When last online, ${lastOnline}: ${problem}` : `Protected when last online, ${lastOnline}`;

/**
 * The answer of a device that is away, given what was wrong then and when it was last online ("" when what the row says is not
 * from then); null when there is none, or when the row does not say how the device is protected.
 */
export function keptAnswer(r: ReportRow, problems: string[], lastOnline: string): string | null {
  const state = protectionState(r, problems.length > 0);
  if (!lastOnline || (state !== "protected" && state !== "problem")) return null;
  return keptText(lastOnline, state === "problem" ? problems.join(" · ") : "");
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
