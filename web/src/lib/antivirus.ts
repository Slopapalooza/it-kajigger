// Microsoft Defender protections that can be found off, and the vocabulary of the av_enable job that turns them back
// on (docs/agent-protocol.md section 3). Shared by the antivirus pages and the job drawer.
import { overdueText, type ReportState } from "./antivirusFacts";
import { fmtDateTime } from "./format";

/** Protections the agent can turn on, in the agent's order. */
export const AV_FEATURES = [
  { id: "realtime_protection", label: "Real-time protection", short: "Real-time", hint: "Scans files as they are opened" },
  { id: "behavior_monitoring", label: "Behavior monitoring", short: "Behavior", hint: "Watches programs for suspicious behavior" },
  { id: "ioav_protection", label: "Download and attachment scanning", short: "Downloads", hint: "Scans downloaded files and email attachments" },
  { id: "cloud_protection", label: "Cloud-delivered protection", short: "Cloud", hint: "Checks new files with Microsoft's cloud" },
  { id: "pua_protection", label: "Potentially unwanted app blocking", short: "PUA", hint: "Blocks adware and unwanted bundled software" },
  { id: "network_protection", label: "Network protection", short: "Network", hint: "Blocks connections to malicious sites" },
] as const;

export type AvFeature = (typeof AV_FEATURES)[number]["id"];

export const avFeatureLabel = (id: string): string =>
  AV_FEATURES.find((f) => f.id === id)?.label ?? ({ tamper_protection: "Tamper protection", network_inspection: "Network inspection" } as Record<string, string>)[id] ?? id;

/** Microsoft: tamper protection cannot be configured with PowerShell during normal operation. */
export const TAMPER_GUIDANCE =
  "Windows does not let scripts turn tamper protection on. Turn it on in the Windows Security app on the device " +
  "(Virus & threat protection settings, as a local administrator), in an Intune antivirus policy (devices onboarded to " +
  "Defender for Endpoint), or for the whole tenant in the Microsoft Defender portal (Settings, Endpoints, Advanced features).";

export const NETWORK_INSPECTION_GUIDANCE =
  "Network inspection has no setting of its own. It normally runs again once real-time protection is on.";

export type AvPreferences = { cloud_protection?: string | null; pua_protection?: string | null; network_protection?: string | null };
export type PolicyLock = { feature: string; source: "group_policy" | "mdm"; setting: string };
export type AvStatusLike = {
  realtime_enabled?: boolean; behavior_monitor_enabled?: boolean; ioav_enabled?: boolean; antivirus_enabled?: boolean; running_mode?: string;
};

export type ProtectionState = {
  id: AvFeature; label: string; short: string; hint: string;
  /** null when the device did not report it. */
  on: boolean | null;
  /** The state's wording when it is not plainly on or off ("Audit only"). */
  offLabel?: string;
  /** A machine policy (Group Policy, Intune) that keeps it off. */
  lock?: PolicyLock;
};

const threeState = (v: string | null | undefined) => (v ? v === "enabled" : null);

/** Every protection the agent can turn on, with its state from the antivirus inventory. */
export function protectionStates(status: AvStatusLike | null | undefined, prefs: AvPreferences | null | undefined, locks: PolicyLock[] | null | undefined): ProtectionState[] {
  const on: Record<AvFeature, boolean | null> = {
    realtime_protection: status?.realtime_enabled ?? null,
    behavior_monitoring: status?.behavior_monitor_enabled ?? null,
    ioav_protection: status?.ioav_enabled ?? null,
    cloud_protection: prefs?.cloud_protection ? prefs.cloud_protection !== "disabled" : null,
    pua_protection: threeState(prefs?.pua_protection),
    network_protection: threeState(prefs?.network_protection),
  };
  const audit = (v: string | null | undefined) => (v === "audit" ? "Audit only" : undefined);
  const offLabel: Partial<Record<AvFeature, string | undefined>> = {
    pua_protection: audit(prefs?.pua_protection),
    network_protection: audit(prefs?.network_protection),
  };
  return AV_FEATURES.map((f) => ({ ...f, on: on[f.id], offLabel: offLabel[f.id], lock: (locks ?? []).find((l) => l.feature === f.id) }));
}

/** Why turning protections on cannot help right now (Defender is not the active antivirus), or null. */
export function defenderInactive(status: AvStatusLike | null | undefined, others: { name: string; enabled?: boolean }[] | null | undefined): string | null {
  if (!status) return null;
  const mode = (status.running_mode ?? "").toLowerCase();
  const active = (others ?? []).filter((o) => o.enabled !== false).map((o) => o.name);
  const names = active.length ? active.join(", ") : "another antivirus product";
  if (mode.includes("passive") || mode.includes("edr block")) {
    return `Microsoft Defender Antivirus is in ${status.running_mode} because ${names} is the primary antivirus, so its protections do not run whatever their settings say.`;
  }
  if (status.antivirus_enabled === false) {
    return active.length
      ? `Windows turned Microsoft Defender Antivirus off because ${names} is registered as the antivirus. It comes back on by itself when that product is removed.`
      : "Microsoft Defender Antivirus is turned off on this device, so its protections cannot be turned on one by one.";
  }
  return null;
}

export const lockSource = (l: PolicyLock) => (l.source === "mdm" ? "Intune or another MDM" : "Group Policy");

/** One protection in an av_enable job result. */
export type AvEnableFeatureResult = {
  feature: string; result: "turned_on" | "already_on" | "still_off" | "not_supported"; cause?: string; reason?: string; warning?: string;
};

export const avEnableResultLabel: Record<AvEnableFeatureResult["result"], string> = {
  turned_on: "Turned on", already_on: "Already on", still_off: "Still off", not_supported: "Not possible here",
};

const passive = (status: AvStatusLike) => /passive|edr block/i.test(status.running_mode ?? "");

/**
 * Whether to show Microsoft Defender's settings and actions (protections, scans, attack surface reduction rules) for
 * a device: its policy manages Defender, or Defender is a working antivirus there (real-time protection on, not in
 * passive mode), with or without another product installed. Devices protected only by another product see that
 * product instead. Other antivirus and EDR products get their own checks here as they are supported.
 */
export function showDefender(status: AvStatusLike | null | undefined, managedByPolicy: boolean): boolean {
  if (managedByPolicy) return true;
  if (!status || passive(status)) return false;
  return status.antivirus_enabled !== false && status.realtime_enabled === true;
}

/** Whether the agent's av_enable job can bring Defender back (it is not turned off by Windows or in passive mode). */
export function defenderCanTurnOn(status: AvStatusLike | null | undefined): boolean {
  return !!status && !passive(status) && status.antivirus_enabled !== false;
}

/** Shown when the agent reports that Microsoft Defender is installed but gives no answer, and nothing else is active. */
export const DEFENDER_SILENT = "Microsoft Defender does not answer";

/** What the server says about the age of a device's antivirus report (AvRow and DeviceDetail). */
export type AvReportAge = {
  av_reported_at?: string | null; av_report_overdue?: boolean; av_report_state?: ReportState;
  av_known_product?: string | null; av_known_product_at?: string | null;
};

/**
 * Why the stored antivirus state no longer counts, or null when it does or another product is known. The server marks a
 * report overdue when the next one should have arrived long ago; what the device reported then may no longer be so.
 */
export function overdueReport(r: AvReportAge): string | null {
  if (!r.av_report_overdue || r.av_known_product) return null;
  return overdueText(r.av_report_state, r.av_reported_at ? fmtDateTime(r.av_reported_at) : "");
}

/** When a known product was last seen, to follow its name. */
export const knownProductSeen = (r: AvReportAge): string => r.av_known_product_at ? `last seen ${fmtDateTime(r.av_known_product_at)}` : "from an earlier report";

/** Why the server knows a product but not whether it is on. */
export const knownProductNote = (r: AvReportAge): string => r.av_report_overdue
  ? "This version of the agent does not report while another product keeps Microsoft Defender off. Update the agent to see the product's state."
  : "Windows Server does not list antivirus products. This one is in the installed software; whether it is on is not known.";

/** Problems with the antivirus products other than Defender, for devices that do not use Defender. */
export function otherProductProblems(others: { name: string; enabled?: boolean; up_to_date?: boolean }[] | null | undefined): string[] {
  const list = others ?? [];
  if (!list.some((o) => o.enabled !== false)) return ["No active antivirus"];
  // A disabled product beside an enabled one is usually a leftover; only the working ones matter.
  return list.filter((o) => o.enabled !== false && o.up_to_date === false).map((o) => `${o.name} is out of date`);
}
