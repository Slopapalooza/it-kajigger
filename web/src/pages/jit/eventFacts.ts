// Event details in words that need no React (tested by eventFacts.test.mjs).

/**
 * `process_name` in an event's details is the name Windows' process-start notice reported (the
 * native_first_process_unseen warning, contract item 92 and section 11.5). The broker never checks it against
 * anything, so it is never shown as the program that ran: always with this label.
 */
export const REPORTED_PROCESS_NAME_LABEL = "Program name reported by Windows (not checked)";

/** The reported process name, cleaned for display (the server caps it at 260 characters), or null when absent. */
export function reportedProcessName(data: Record<string, unknown> | null | undefined): string | null {
  const v = data?.process_name;
  if (typeof v !== "string") return null;
  const s = v.trim().slice(0, 260);
  return s || null;
}

/** Adds the labeled reported name to an event's sentence, or returns the sentence unchanged when there is none. */
export function withReportedProcessName(text: string, data: Record<string, unknown> | null | undefined): string {
  const name = reportedProcessName(data);
  if (!name) return text;
  return `${text}${/[.!?]$/.test(text) ? "" : "."} ${REPORTED_PROCESS_NAME_LABEL}: ${name}`;
}

/**
 * The sign-in sentence of a native_first_process_unseen warning, from its details' `sign_in` (contract item 80):
 * `seen`, or `not_ruled_out` when a watch gap meant the broker could not rule a sign-in out. Any other value, or none,
 * gives no sentence about the sign-in.
 */
export const UNSEEN_SIGN_IN: Readonly<Record<string, string>> = {
  seen: "The temporary account signed in, but its first program was never seen.",
  not_ruled_out: "Admin Access could not rule out a sign-in by the temporary account, and no first program was seen.",
};

export function unseenSignInSentence(data: Record<string, unknown> | null | undefined): string | null {
  const v = data?.sign_in;
  return typeof v === "string" && Object.hasOwn(UNSEEN_SIGN_IN, v) ? UNSEEN_SIGN_IN[v]! : null;
}

/**
 * The warning's sentence: the sign-in sentence when its details say which, then that nothing was compared; without
 * it, `label` (which says nothing about the sign-in).
 */
export function unseenWarningText(label: string, data: Record<string, unknown> | null | undefined): string {
  const s = unseenSignInSentence(data);
  return s ? `${s} It was not compared with the file Admin Access checked.` : label;
}

type EventBodyLike = { lease_id?: unknown; data?: unknown } | null | undefined;

const plainObject = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;

/**
 * The details an event's sentence reads. A broker event (`body.data` with its `category`) keeps what the broker sent in
 * `body.data.data`, beside its category, severity and message; those details are read over the outer fields. Every
 * other event's details are `body.data` as they are.
 */
export function eventDetails(body: EventBodyLike): Record<string, unknown> {
  const d = plainObject(body?.data) ?? {};
  const inner = typeof d.category === "string" ? plainObject(d.data) : null;
  return inner ? { ...d, ...inner } : d;
}
