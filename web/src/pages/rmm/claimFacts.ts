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

/** The rows to show: what differs first, then what is the same, then what one side does not know. */
export function claimRows(facts: ClaimFact[] | null | undefined): ClaimFact[] {
  const rank = { different: 0, same: 1, unknown: 2 };
  return [...(facts ?? [])].sort((a, b) => rank[a.match] - rank[b.match]);
}
