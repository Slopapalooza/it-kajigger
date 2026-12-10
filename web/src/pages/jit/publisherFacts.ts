// What a native prompt's publisher line says, in words that need no React (tested by publisherFacts.test.mjs).

/**
 * The publisher line's state, from `observation.publisher_verified` and `publisher`:
 * - `verified`: Windows showed a verified publisher, and its name was read;
 * - `unverified`: Windows showed no verified publisher (false), or the record says verified but carries no name;
 * - `not_checked`: the observer did not read the prompt's verified-publisher marker (null, delegation item 88).
 * Only `verified` spares the technician the no-verified-publisher acknowledgment; the server requires it for the other two.
 */
export type PublisherState = "verified" | "unverified" | "not_checked";

export function publisherState(o: { publisher_verified?: boolean | null; publisher?: string | null }): PublisherState {
  if (o.publisher_verified === true) return o.publisher ? "verified" : "unverified";
  if (o.publisher_verified === false) return "unverified";
  return "not_checked";
}

/** The acknowledgment text for `acknowledge_no_verified_publisher`, per state (section 8; delegation item 88). */
export const NO_VERIFIED_PUBLISHER_TEXT: Record<Exclude<PublisherState, "verified">, string> = {
  unverified: "Windows shows no verified publisher, so the name is only a file name. Nothing on this prompt proves which file Windows will start.",
  not_checked: "Admin Access could not read whether Windows showed a verified publisher, so the name is only a file name. Nothing on this prompt proves which file Windows will start.",
};

/** The sentence for a publisher marker that was not read, as the approval dialog's line and the evidence card show it. */
export const PUBLISHER_NOT_CHECKED = "Admin Access could not read whether Windows showed a verified publisher.";

/** The evidence card's problem note on the Publisher row, or null when the publisher is verified. */
export function publisherProblem(state: PublisherState): string | null {
  if (state === "verified") return null;
  return state === "not_checked"
    ? "Admin Access could not read whether Windows showed a verified publisher, so the name is only a file name."
    : "No verified publisher: the name is only a file name.";
}
