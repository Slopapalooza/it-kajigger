// Facts about a native lease that do not need React, so `node --test` can run their tests (leaseFacts.test.mjs) without
// a test framework. Type-only imports and plain syntax only: Node strips the types when it loads this file.
import type { LeaseFields } from "./api";

/** What the page knows about the request behind a native lease. Any of it may be missing: the lease list has none. */
export type LeaseContext = {
  /** The prompt's kind (`native.observation.kind`). */
  promptKind?: string | null;
  /** Whether the broker held a file for the prompt (the request carries that file's evidence). */
  fileHeld?: boolean | null;
  /** Whether a `native.first_process_unseen` event that names no lease is recorded for the request. */
  unseenEvent?: boolean | null;
  /** The leases (`lease_uid`, the event's `lease_id`) that recorded `native.first_process_unseen` events name. */
  unseenLeases?: readonly string[] | null;
  /** Whether a NOT_COMPARED_EVENT that names no lease is recorded for the request. */
  notComparedEvent?: boolean | null;
  /** The leases that recorded NOT_COMPARED_EVENT events name. */
  notComparedLeases?: readonly string[] | null;
};

/**
 * The broker's warning that a native lease's first process will not be compared, because no file was held (assessment
 * ND-L1). The server stores the broker category native_first_process_not_compared under this kind (WS1 29bbe30).
 */
export const NOT_COMPARED_EVENT = "native.first_process_not_compared";

/**
 * Why nothing was compared for a native lease (ND-L1, DNR-N5): the prompt was not for a program file (its kind was read
 * and is not `program`), no file was held (or the broker's warning names the lease), or the page cannot tell which.
 */
export type NothingComparedReason = "not_program" | "no_file" | "unknown";

/** The lease view's flag, worded by its reason; `unknown` claims no cause. */
export const NOTHING_COMPARED_TEXT: Record<NothingComparedReason, string> = {
  not_program:
    "Nothing was compared: this prompt was not for a program file, so there was no program to compare with the one Windows started. A different program would raise no alert and would not pause UAC prompts on the device.",
  no_file:
    "Nothing was compared: Admin Access held no file for this prompt, so the first program Windows started could not be compared with anything. A different program would raise no alert and would not pause UAC prompts on the device.",
  unknown: "Nothing was compared for this admin session, so a different program would raise no alert and would not pause UAC prompts on the device.",
};

const plainObject = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;

/**
 * The lease an event names (WS1 29bbe30): the body's top-level `lease_id`, the lease the server matched on this device.
 * Without it, a broker event's own details (`body.data.data.lease_id`), which the server could not match. Nothing is
 * read from `body.data.lease_id`: a broker event never has it there.
 */
export function eventLeaseId(body: { lease_id?: unknown; data?: unknown } | null | undefined): string | null {
  if (typeof body?.lease_id === "string" && body.lease_id) return body.lease_id;
  const id = plainObject(plainObject(body?.data)?.data)?.lease_id;
  return typeof id === "string" && id ? id : null;
}

type EventLike = { kind?: unknown; body?: { lease_id?: unknown; data?: unknown } | null } | null | undefined;

/** What the lease lines need to know about a request: its prompt's kind, whether a file was held, and its warnings. */
export function leaseContextFrom(r: { native?: { observation?: { kind?: string | null } | null } | null; evidence?: unknown; events?: readonly EventLike[] | null }): LeaseContext {
  const events = Array.isArray(r.events) ? r.events : [];
  // The lease each warning names: the body's lease_id, else the broker's own details (WS1 29bbe30).
  const leaseIds = (kind: string) => events.filter((e) => e?.kind === kind).map((e) => eventLeaseId(e?.body));
  const named = (ids: unknown[]) => ids.filter((id): id is string => typeof id === "string" && !!id);
  const nameless = (ids: unknown[]) => ids.some((id) => typeof id !== "string" || !id);
  const unseen = leaseIds("native.first_process_unseen");
  const notCompared = leaseIds(NOT_COMPARED_EVENT);
  return {
    promptKind: r.native?.observation?.kind ?? null,
    fileHeld: r.native ? !!r.evidence : null,
    unseenEvent: nameless(unseen),
    unseenLeases: named(unseen),
    notComparedEvent: nameless(notCompared),
    notComparedLeases: named(notCompared),
  };
}

/**
 * Whether to flag that nothing was compared (ND-L1). The lease's own `nothing_compared` decides when the server sends
 * it (WS1 29bbe30). Without it, the page infers: a native lease whose request held no file, or one the broker's warning
 * names. A lease on another route is never flagged; without the request's facts nothing is claimed.
 */
export function nothingCompared(lease: LeaseFactsInput, ctx: LeaseContext = {}): boolean {
  return nothingComparedReason(lease, ctx) !== null;
}

/**
 * Whether nothing was compared, and why (DNR-N5), or null when the flag does not apply. The lease's nothing_compared
 * decides whether; the reason comes from the request's facts: a kind that was read and is not `program` (an unknown
 * kind is a prompt whose details were not read, so it is not called "not a program"), else no file held or the
 * broker's warning naming the lease, else `unknown` (for example a lease view without its request's facts).
 */
export function nothingComparedReason(lease: LeaseFactsInput, ctx: LeaseContext = {}): NothingComparedReason | null {
  if (lease.route && lease.route !== "native_uac") return null;
  const kind = ctx.promptKind;
  const notProgram = typeof kind === "string" && kind !== "" && kind !== "program" && kind !== "unknown";
  const named = !!lease.lease_uid && !!ctx.notComparedLeases?.includes(lease.lease_uid);
  const noFile = ctx.fileHeld === false || named || ctx.notComparedEvent === true;
  if (lease.nothing_compared === false) return null;
  if (lease.nothing_compared !== true && !notProgram && !noFile) return null;
  if (notProgram) return "not_program";
  return noFile ? "no_file" : "unknown";
}

/** A lease as these facts read it: its exchange, workload, access and disposal, and the lease's id as the device's events name it. */
export type LeaseFactsInput = LeaseFields & { lease_uid?: string | null };

/**
 * Whether to say the first process was not seen (N11). Contract item 80 (docs/jit-admin.md section 11.5): the broker
 * raises native_first_process_unseen only for a `program` prompt whose file it held, when no process of the account
 * was ever seen and the account's sign-in was seen or could not be ruled out. Never for `installer_package`,
 * `com_class`, or another kind, where `no_process` is normal: those leases keep the "completion unknown" wording.
 * A recorded event decides on its own, with or without `authenticated_at`: one that names this lease always, one that
 * names no lease for a lease with no first process. Without the event, the kind and the held file decide after a seen
 * sign-in; without either, nothing is claimed.
 */
export function firstProcessUnseen(lease: LeaseFactsInput, ctx: LeaseContext = {}): boolean {
  const x = lease.exchange;
  const w = lease.workload;
  if (lease.lease_uid && ctx.unseenLeases?.includes(lease.lease_uid)) return true;
  if (ctx.unseenEvent === true && !w?.first_process) return true;
  // Without the event: only after a seen sign-in, and only while no first process is known.
  if (!x?.authenticated_at || w?.first_process) return false;
  // Something of the account is running, so a process was seen (and is compared as a mismatch if it is not the file).
  if (w?.state === "running") return false;
  return ctx.promptKind === "program" && ctx.fileHeld === true;
}

/**
 * The "Work ended" words for a lease whose first process was not seen and that the device ended (`terminated`, for
 * example when a watch gap closed it, item 90): ended by the device, never "completion unknown". Null otherwise.
 */
export function unseenWorkEndedText(lease: LeaseFactsInput, ctx: LeaseContext = {}): string | null {
  if (lease.workload?.state !== "terminated" || lease.workload.first_process || !firstProcessUnseen(lease, ctx)) return null;
  return "Ended by the device: it ended the admin session and every program of the account.";
}

/**
 * The words for a first process whose `matches` is null: no file was held, or (item 80) the process ended before the
 * broker could identify it. Without the request's facts the page says only that it was not compared.
 */
export function unmatchedFirstProcessText(ctx: LeaseContext = {}): string {
  if (ctx.fileHeld === true) return "It ended before Admin Access could identify it, so it was not compared with the file Admin Access checked.";
  if (ctx.fileHeld === false) return "Admin Access checked no file, so there was nothing to compare it with.";
  return "It was not compared with a file Admin Access checked.";
}
