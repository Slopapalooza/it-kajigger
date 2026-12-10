// Whether a native prompt's details were read, without React, so `node --test` can run its tests (detailsFacts.test.mjs).
// Plain syntax only: Node strips the types when it loads this file.
//
// The prompt shows its location and command line, and the observer reads its kind, only once "Show more details" is
// open. When the details were not read, saying "the prompt showed none" would tell the approver there was nothing to
// see (assessment ND-M1, lab VM 165): it says "not read" instead.

/** The class reason for a prompt whose details were not read (class unidentified; delegation item 107, WS8 af31665). */
export const DETAILS_NOT_READ = "details_not_read";

type ObservationLike = { details_opened?: unknown; path?: unknown; arguments?: unknown } | null | undefined;

/**
 * Whether the prompt's details were not read. The class reason details_not_read says so; otherwise the observer's
 * `details_opened` does, unless the prompt showed a location or a command line anyway (the details were already open).
 * A missing or unreadable `details_opened` counts as not opened: "not read" is the weaker claim.
 */
export function detailsUnread(o: ObservationLike, classReason?: unknown): boolean {
  if (classReason === DETAILS_NOT_READ) return true;
  if (!o) return true;
  if (o.details_opened === true) return false;
  const pathShown = typeof o.path === "string" && o.path !== "";
  const argsShown = o.arguments !== null && o.arguments !== undefined;
  return !pathShown && !argsShown;
}

export const NOT_READ_LOCATION = "Not read: the prompt's details were not opened, so its location is unknown.";
export const NOT_READ_COMMAND_LINE = "Not read: the prompt's details were not opened, so its command line is unknown. It may have one.";
export const NOT_READ_KIND = "Not read: the prompt's details were not opened. It may be COM elevation or a Windows Installer package, not a program.";

/**
 * How far an unidentified approval reaches (contract sections 8 and 11.6): its digest holds nothing read from the
 * prompt. Word for word the server's unidentifiedReuse, which it also sends in eval_result.notices.
 */
export const UNIDENTIFIED_REUSE = "Any other Windows prompt on this device that Admin Access cannot read either, for this user in the same sign-in, can use this approval until it expires: nothing was read from this prompt to tell them apart.";

/**
 * The reach of a details_not_read approval (delegation item 107, section 11.6): its digest keeps the name and publisher
 * that were read. Word for word the contract's sentence, which the server sends in eval_result.notices.
 */
export const DETAILS_NOT_READ_REUSE = "Any other Windows prompt on this device that shows this name and publisher, and whose details Admin Access does not read either, for this user in the same sign-in, can use this approval until it expires.";

/** What every unidentified prompt leaves unknown (item 107, section 8). Word for word the contract's notice. */
export const UNIDENTIFIED_UNKNOWNS = "Admin Access does not know what kind of prompt this is (it may elevate a COM object or run an installer), which file Windows will start, or its command line. No blocklist or scan ran, and the program Windows starts cannot be compared with anything read from this prompt.";

/** How far an unidentified approval reaches, by its class reason. */
export const unidentifiedReuse = (classReason: unknown) => (classReason === DETAILS_NOT_READ ? DETAILS_NOT_READ_REUSE : UNIDENTIFIED_REUSE);

/**
 * The one acknowledgment of an unidentified prompt, whatever its class reason (item 107): that nothing identifies the
 * program, how far the approval reaches, and what is unknown. The server enforces it as acknowledge_unidentified.
 */
export const unidentifiedAcknowledgment = (classReason: unknown) =>
  `I understand that nothing identifies this program. ${unidentifiedReuse(classReason)} ${UNIDENTIFIED_UNKNOWNS} I approve it anyway.`;
