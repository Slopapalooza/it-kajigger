// What the page says once a decision on a request was recorded, in words that need no React (tested by
// decisionFacts.test.mjs).
import type { DecideResult } from "./api";

export type DecisionMessage = { text: string; error?: boolean };

/**
 * The message after `POST /jit/requests/{id}/decide` answered 200. `native` is whether the approval was for a Windows
 * prompt. The server answers 200 with `grant_state: "refused"` when it recorded an approval but would not act on it, on
 * every route, so that is read before anything that says "Approved".
 */
export function decisionMessage(kind: "approve" | "deny" | "needs_info", native: boolean, res: DecideResult | null | undefined): DecisionMessage {
  if (kind === "deny") return { text: "Denied. The user sees your note." };
  if (kind === "needs_info") return { text: "Sent to the user." };
  if (res?.grant_state === "refused") {
    return { text: `The approval is recorded, but the server refused to issue the grant${res.grant_refusal ? `: ${res.grant_refusal}` : "."}`, error: true };
  }
  if (!native) return { text: "Approved once." };
  return {
    text: res?.continuation === "auto"
      ? "Approved. The work starts on the device without a second Yes."
      : "Approved. The user chooses Yes on the prompt to continue; if it closed, they start the program again.",
  };
}
