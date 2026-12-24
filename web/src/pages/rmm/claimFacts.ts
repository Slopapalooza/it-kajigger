// What a waiting computer says about itself, in words. No imports that need a bundler: claimFacts.test.mjs runs it as it is.
import type { ClaimFact, DeviceClaim } from "./types";

export const CLAIM_FIELD_LABEL: Record<ClaimFact["field"], string> = {
  hostname: "Host name", serial: "Serial number", model: "Model", os: "Windows", domain: "Domain", address: "Internet address",
};
export const CLAIM_MATCH_LABEL: Record<ClaimFact["match"], string> = { same: "Same", different: "Different", unknown: "Not known" };

/** What usually lies behind it. The device's own agent being connected is the one sign the waiting computer cannot make up. */
export function claimReason(device: { connected: boolean }, claims: Pick<DeviceClaim, "held_key_until">[]): string {
  if (device.connected) {
    return "This device's own agent is connected right now, so this is probably another computer or another program. Find out what it is before you accept it.";
  }
  if (claims.length > 1) return "At most one of them is this device: check which one before you accept it.";
  if (claims[0]?.held_key_until) return "It holds a key this device had before. That is normal after the computer was restored from a backup.";
  return "That is normal after the agent was installed again or Windows was reset.";
}

type Locked = { isolation_desired: boolean };
type Waiting = Pick<DeviceClaim, "isolated">;

/** What to know about lockdown before deciding: the device's lockdown does not reach a computer that waits. Null when neither is in one. */
export function claimLockdown(device: Locked, claim: Waiting): string | null {
  if (!device.isolation_desired) {
    return claim.isolated ? "The waiting computer says that it is in lockdown, and this device is not." : null;
  }
  if (claim.isolated) return "This device is in lockdown, and the waiting computer says that it is too.";
  if (claim.isolated === false) return "This device is in lockdown, but the waiting computer is not: it can use the network until you accept it.";
  return "This device is in lockdown. Whether the waiting computer is will show when it connects.";
}

/** What each decision does about lockdown, for its confirmation; empty when neither is in one. */
export function claimLockdownEffect(device: Locked & { name: string }, claim: Waiting & { hostname: string }): Record<"accept" | "reject" | "separate", string> {
  if (device.isolation_desired) {
    return {
      accept: " The device's lockdown applies to this computer from then on.",
      reject: claim.isolated ? " It stays in lockdown until the agent is uninstalled there."
        : ` The lockdown of ${device.name} does not apply to it, so make sure that nobody uses it if it is the same computer.`,
      separate: claim.isolated ? " It stays in lockdown until you release it on its own page."
        : ` ${device.name} stays in lockdown, and ${claim.hostname} is not in one: lock it down on its own page if it needs that.`,
    };
  }
  if (!claim.isolated) return { accept: "", reject: "", separate: "" };
  return {
    accept: " Its lockdown ends, because this device is not in one.",
    reject: " It stays in lockdown until the agent is uninstalled there.",
    separate: " It stays in lockdown until you release it on its own page.",
  };
}

/** What accepting leaves as it is, for its confirmation: the server keeps the password, since this may be the same Windows. Empty without one. */
export function claimPassword(stored: { has_password: boolean; managed: boolean } | null | undefined): string {
  if (!stored?.has_password) return "";
  return ` The stored local administrator password is that of the computer before${stored.managed ? " until this one rotates it" : ""}.`;
}

/** The rows to show: what differs first, then what is the same, then what one side does not know. */
export function claimRows(facts: ClaimFact[] | null | undefined): ClaimFact[] {
  const rank = { different: 0, same: 1, unknown: 2 };
  return [...(facts ?? [])].sort((a, b) => rank[a.match] - rank[b.match]);
}
