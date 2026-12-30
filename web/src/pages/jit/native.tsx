// Routes, decisions and attempts, leases, and the native route (Windows' own elevation prompt) on the portal.
// Everything the prompt showed and every path or command line is untrusted text: it goes through PlainText (hidden and
// bidi characters made visible), is labeled with its source, and is never rendered as HTML. What the product claims
// follows docs/jit-admin.md section 9: an approval releases a credential to Windows; it does not choose the program.
import { AlertTriangle, CheckCircle2, CircleDashed, CircleHelp, LockKeyhole, MinusCircle, XCircle } from "lucide-react";
import type { ReactNode } from "react";
import { Badge, Card, cx, Tooltip, type Tone } from "@/components/ui";
import { fmtDateTime } from "@/lib/format";
import type { Evidence, RequestAttempt, RequestDetail, TraceEntry } from "./api";
import type {
  AttemptState, ClassReason, DecisionState, DisposalState, EvidenceClass, ExchangeState, NativeRequest, NextAction, Observation, PromptKind, Route,
  RouteState, WorkloadState,
} from "./contract";
import { DETAILS_NOT_READ, detailsUnread, NOT_READ_COMMAND_LINE, NOT_READ_KIND, NOT_READ_LOCATION, UNIDENTIFIED_UNKNOWNS, unidentifiedAcknowledgment, unidentifiedReuse } from "./detailsFacts";
export { DETAILS_NOT_READ_REUSE, UNIDENTIFIED_REUSE, UNIDENTIFIED_UNKNOWNS, unidentifiedAcknowledgment, unidentifiedReuse } from "./detailsFacts";
import { firstProcessUnseen, NOTHING_COMPARED_TEXT, nothingComparedReason, unmatchedFirstProcessText, unseenWorkEndedText, type LeaseContext, type LeaseFactsInput } from "./leaseFacts";
import { NO_VERIFIED_PUBLISHER_TEXT, PUBLISHER_NOT_CHECKED, publisherProblem, publisherState } from "./publisherFacts";
import { EvidenceRow, HOLD_REASONS, NO_RECORD_TEXT, NoRecordBadge, PlainText, reasonLabel, sentence, When } from "./shared";

// ---------------------------------------------------------------- labels

export const ROUTE_LABELS: Record<Route, string> = {
  fixed_task: "Catalog task",
  managed_launch: "Program started by Admin Access",
  native_uac: "UAC prompt",
  technician_login: "Technician sign-in",
};
export const routeLabel = (r: string | null | undefined) => (r ? ROUTE_LABELS[r as Route] ?? sentence(r) : "");

export function RouteBadge({ route }: { route: string | null | undefined }) {
  if (!route) return null;
  return <Badge tone={route === "native_uac" ? "purple" : "gray"}>{routeLabel(route)}</Badge>;
}

export const ROUTE_STATES: Record<RouteState, { label: string; tone: Tone; help: string }> = {
  certified: { label: "Supported", tone: "green", help: "The server sends work for it." },
  handoff: { label: "Admin Access app only", tone: "yellow", help: "The UAC prompt sends the user to the Admin Access app; no credential is given to Windows." },
  unsupported: { label: "Not supported", tone: "red", help: "It cannot be used on this device as it is; the server refuses work for it." },
  off: { label: "Off", tone: "gray", help: "Turned off by policy or a build override." },
};

export function RouteStateBadge({ state }: { state: string | null | undefined }) {
  const s = state ? ROUTE_STATES[state as RouteState] : undefined;
  return <Badge tone={s?.tone ?? "gray"}>{s?.label ?? (state ? sentence(state) : "Not reported")}</Badge>;
}

/**
 * The native route is offered on Windows releases where the acceptance tests have not run yet (the maintainer's decision
 * of 2026-12-30). Anything but true says so: a report that leaves it out was not tested either.
 */
export const notAcceptanceTested = (route: string, r: { state?: string; acceptance_tested?: boolean | null } | null | undefined) =>
  route === "native_uac" && r?.state === "certified" && r.acceptance_tested !== true;
export const NOT_ACCEPTANCE_TESTED = "UAC prompt requests are not acceptance tested on this Windows version yet. If Admin Access does not recognize the prompt, the request is refused unless the client's settings send it to a technician.";

export function NotAcceptanceTestedBadge() {
  return (
    <Tooltip content={NOT_ACCEPTANCE_TESTED}>
      <span tabIndex={0}><Badge tone="yellow">Not acceptance tested yet</Badge></span>
    </Tooltip>
  );
}

/** Why a method (route) is not supported (section 12.1). */
export const ROUTE_REASONS: Record<string, string> = {
  not_installed: "Off in the device's RMM policy, or not set up on the device yet",
  os_build: "This Windows version is not supported",
  product_type: "Windows Server or a domain controller",
  admin_protection: "Administrator protection is on",
  join: "Joined to Entra ID only, or how it is joined could not be read",
  uac_setting: "UAC is off, denies requests, or does not use the secure desktop",
  credential_providers: "Another program's sign-in add-on is installed, and the settings for UAC prompts do not allow that",
  credential_providers_unverified: "Another program's sign-in add-on is not validly signed, or users can change it",
  credential_provider_filters: "Another program controls which sign-in options Windows shows (a credential provider filter)",
  logon_rights: "Temporary accounts cannot sign in locally, or smart cards are required",
  enforcement: "A protection this method needs is not available",
  policy: "Turned off in the device's RMM policy",
  override: "Turned off for this Windows build",
  handoff: "Set to send users to the Admin Access app instead",
  report_invalid: "The device's report could not be read",
  update_required: "Admin Access on the device needs an update",
};
export const routeReason = (r: string | null | undefined) => (r ? ROUTE_REASONS[r] ?? sentence(r) : "");

/** Why automatic rules cannot approve on a route (`automatic.reason`): its own reasons, else the route's reason. */
export const AUTOMATIC_REASONS: Record<string, string> = {
  native_auto_rules_off: "Automatic rules do not apply to UAC prompts",
  not_applicable: "A technician always approves sign-in",
};
export const automaticReason = (r: string | null | undefined) => (r ? AUTOMATIC_REASONS[r] ?? routeReason(r) : "");

export const DECISION_STATES: Record<DecisionState, { label: string; tone: Tone }> = {
  redeemable: { label: "Approved, not used yet", tone: "blue" },
  reserved: { label: "Being used", tone: "purple" },
  spent: { label: "Used", tone: "gray" },
  expired: { label: "Expired unused", tone: "gray" },
  revoked: { label: "Taken back", tone: "red" },
};

export const ATTEMPT_STATES: Record<AttemptState, { label: string; tone: Tone }> = {
  observed: { label: "Prompt seen", tone: "gray" },
  verified: { label: "Prompt checked", tone: "blue" },
  waiting: { label: "Waiting for a decision", tone: "yellow" },
  ready: { label: "Approved, waiting for Yes", tone: "blue" },
  released: { label: "Credential given to Windows", tone: "purple" },
  canceled: { label: "Ended", tone: "gray" },
  stale: { label: "Replaced by a newer try", tone: "gray" },
  expired: { label: "Expired", tone: "gray" },
};

export const NEXT_ACTIONS: Record<NextAction, string> = {
  none: "Nothing: the request is finished.",
  wait: "Wait. The request is with IT.",
  confirm: "Confirm on the device that they want to go ahead.",
  run_now: "Choose Run now in Admin Access on the device.",
  restart_program: "Start the program again, choose More choices, then Request access from IT.",
  end_access: "End the admin session in Admin Access when the work is done.",
  contact_it: "Contact IT.",
};

/**
 * The native route's classes (rerun ruling of 2026-12-08, section 2): a native prompt is `displayed` or `unidentified`.
 * `identified` is never used on this route, so it has no label here: a native record that carries it is invalid.
 */
export const EVIDENCE_CLASSES: Record<Exclude<EvidenceClass, "identified">, { label: string; tone: Tone; help: string }> = {
  displayed: {
    label: "Name only, not verified", tone: "yellow",
    help: "Windows showed the program's name and publisher. The location and command line come from the program that asked for administrator rights, so which file Windows starts is not known.",
  },
  unidentified: { label: "Unknown program", tone: "red", help: "Nothing usable was read from the prompt, so nothing says which program it is for." },
};
const INVALID_CLASS = { label: "Invalid record", tone: "red" as Tone, help: "The record says identified, which UAC prompt requests never use. It cannot be approved." };

/** A UAC prompt request's identity (evidence class). Never "Identified": that value marks an invalid record. */
export function EvidenceClassBadge({ value }: { value: string | null | undefined }) {
  if (!value) return null;
  const c = value === "identified" ? INVALID_CLASS : EVIDENCE_CLASSES[value as keyof typeof EVIDENCE_CLASSES];
  return <Badge tone={c?.tone ?? "gray"}>{c?.label ?? sentence(value)}</Badge>;
}

export const PROMPT_KINDS: Record<PromptKind, string> = {
  program: "A program",
  installer_package: "A Windows Installer package (its work runs in the Windows Installer service, which does not end with the admin session)",
  com_class: "COM elevation (which program gets administrator rights is unknown)",
  packaged_app: "A packaged app",
  unknown: "Could not tell",
};

/**
 * A native prompt's class reason (native.class_reason, a strict enum since contract update f4fc148): the first check
 * that failed, or location_from_requester when every check passed (rerun ruling of 2026-12-08).
 */
export const CLASS_REASONS: Record<ClassReason, string> = {
  location_from_requester: "The file at the location on the prompt passed every check. The program that asked supplied that location, so nothing shows that Windows will start that file.",
  path_not_shown: "The prompt did not show the program's location, or reading it is not supported on this configuration.",
  path_unparsed: "The location the prompt showed could not be read as one file path, so Admin Access checked no file.",
  file_unreadable: "Admin Access could not open the file the prompt named, or could not confirm that the path names the same file for the user.",
  location_user_writable: "The user can change the file or a folder above it.",
  publisher_inconsistent: "The publisher Windows showed does not match the file's signature.",
  command_line_incomplete: "The command line was shortened, hidden, or could not be read in full.",
  not_a_program: "The prompt is for an installer package, not a program.",
  not_a_file: "The prompt is not for a program file.",
  layout_unknown: "The prompt's layout is not one Admin Access knows, so nothing read from it is used.",
  details_not_read: "Admin Access could not open or read the prompt's details, so the kind of prompt, the program's location, and the command line are unknown.",
};
export const classReason = (r: string | null | undefined) => (r ? CLASS_REASONS[r as ClassReason] ?? sentence(r) : "");

/**
 * D6's trusted-owner allowance: `protected` holds only because the file's owner, an administrator, may change the
 * file or a folder above it. A native prompt then counts as location_user_writable, so it is never called plainly
 * "protected" (WS4 review D2).
 */
export const OWNER_ALLOWANCE_TEXT = "Protected only because its owner is an administrator: that owner, not only Windows and the Administrators group, can change the file or a folder above it.";
const OWNER_ALLOWANCE_REASON = "The file's location is protected only because its owner is an administrator, which is not enough here.";

/** The class reason in words, worded from the evidence where location_user_writable rests on the owner allowance. */
export const classReasonFor = (r: string | null | undefined, loc?: Evidence["location"]) =>
  r === "location_user_writable" && loc?.protected && loc.owner_allowance === true ? OWNER_ALLOWANCE_REASON : classReason(r);

/**
 * Which check the named file failed when the broker did open it (docs/jit-admin.md section 8, security review round 2,
 * N2, the security review of WS4, F4 and F5, and the rerun ruling of 2026-12-08). Other reasons mean no file was opened;
 * location_from_requester has its own line in nativeApproval.
 */
const DISPLAYED_WITH_FILE: Partial<Record<ClassReason, string>> = {
  command_line_incomplete: "Admin Access checked this file, but not all of its command line was read, so only what the prompt showed counts.",
  file_unreadable: "Admin Access checked a file at this path, but could not confirm that the path names the same file for the user, so Windows may start a different file.",
  path_not_shown: "Admin Access checked the file at the path the prompt showed, but reading the path is not supported on this configuration, so only what the prompt showed counts.",
  location_user_writable: "Admin Access checked this file, but the user can change it or a folder above it, so only what the prompt showed counts.",
  publisher_inconsistent: "The file at that location is not the program Windows will start: its signature does not agree with the publisher Windows showed.",
  not_a_program: "Admin Access checked this package. Windows Installer runs it in its own service; the options on its command line are not covered.",
};

/** location_from_requester needs a protected location that does not rest on the trusted-owner allowance (D28, H23). */
export const locationQualifies = (loc: Evidence["location"]) => !!loc && loc.protected && loc.owner_allowance !== true;

/**
 * Automatic rules on the native route: off for good while the prompt is the only source of the program's identity
 * (gate condition C1 after the rerun ruling of 2026-12-08). The prompt's location line is whatever the requesting
 * program supplied (rerun R2), and a program's command line chooses its work (rerun R1). The server reads auto_rules as
 * off for this route whatever a device reports, so the web does not read the device value for it either.
 */
export const NATIVE_AUTOMATIC = {
  available: false,
  reason:
    "Automatic rules do not apply to UAC prompts. The location and command line on the prompt are supplied by the program that asked for administrator rights, " +
    "and a program's command line decides what it does, so nothing read from a prompt approves it without a person. A technician approves every prompt.",
};

/** The ways of asking for administrator rights (docs/jit-capability-matrix.md, surfaces). */
export const SURFACE_LABELS: Record<string, string> = {
  context_menu: "Right-click menu in Explorer",
  session_ui: "The Admin Access app",
  catalog: "Catalog apps and tasks",
  manifest_elevation: "Programs that need elevation, and Run as administrator",
  windows_installer: "Windows Installer packages",
  script_host: "Script hosts",
  self_updater: "Applications that update themselves",
  com_elevation: "COM elevation, Settings, and Control Panel",
  packaged_app: "Packaged apps",
  task_or_service: "Scheduled tasks and services",
  remote_desktop: "Remote desktop sessions",
  remote_support: "Remote support tools",
};
export const surfaceLabel = (s: string) => SURFACE_LABELS[s] ?? sentence(s);

/** Shown in the rule editor when a rule covers the native route (docs/jit-admin.md section 8, rerun ruling). */
export const NATIVE_RULE_NOTE = "Automatic rules do not approve UAC prompts; each one goes to a technician.";

/** Trace details the server writes for the native route, in words. */
export const TRACE_DETAILS: Record<string, string> = {
  native_auto_rules_off: "A rule would have approved this, but automatic rules do not apply to UAC prompts, so a technician decides.",
};

// ---------------------------------------------------------------- the command line

/** A command line: the display text, with markers for anything cut or hidden. */
export function ArgumentsText({ a, showExact, unread }: { a: Observation["arguments"]; showExact?: boolean; unread?: boolean }) {
  // Not read is not "none" (ND-M1): only a prompt whose details were read can be said to show no command line.
  if (a === null || a === undefined) {
    return unread
      ? <span className="font-medium text-amber-900">{NOT_READ_COMMAND_LINE}</span>
      : <span className="text-ink-500">The prompt showed none (not the same as an empty command line)</span>;
  }
  // The displayed text with its markers, then (security role only) the exact text under its own label, as the
  // Evidence card shows them: the markers describe the displayed text, never the exact one.
  const exact = showExact && typeof a.exact === "string" && a.exact !== "" && a.exact !== a.display ? a.exact : null;
  return (
    <span className="block">
      {a.display ? <PlainText value={a.display} mono command /> : <span className="text-ink-500">(empty)</span>}
      {(a.truncated || a.redacted > 0) && (
        <span className="mt-1 flex flex-wrap gap-1">
          {a.truncated && <Badge tone="yellow"><AlertTriangle className="size-3" aria-hidden />Shortened: {a.exact_length} characters in full</Badge>}
          {a.redacted > 0 && <Badge tone="yellow"><AlertTriangle className="size-3" aria-hidden />{a.redacted} part{a.redacted === 1 ? "" : "s"} hidden (looked like secrets)</Badge>}
        </span>
      )}
      {!showExact && (a.truncated || a.redacted > 0) && (
        <span className="block text-[12px] text-ink-500">The full command line is visible to admin access security only (it may hold secrets).</span>
      )}
      {exact && (
        <span className="mt-1 block rounded border border-violet-200 bg-violet-50 px-2 py-1">
          <span className="block text-[11.5px] font-semibold text-violet-800">Exact command line (visible to admin access security only; may contain secrets)</span>
          <PlainText value={exact} mono exact />
        </span>
      )}
    </span>
  );
}

// ---------------------------------------------------------------- evidence by source

const shown = (v: string | null | undefined) => (v ? <PlainText value={v} /> : <span className="text-ink-500">Not shown</span>);

/** The three sources of a native request's facts (rerun ruling of 2026-12-08, section 2). */
export const NATIVE_SOURCES = {
  windows: "Windows",
  shown: "Shown by Windows",
  supplied: "From the program that asked",
  checked: "Checked by Admin Access",
} as const;

/** What a UAC prompt request's identity means, in one visible sentence (never only in a tip). */
export function identityMeaning(n: Pick<NativeRequest, "evidence_class" | "class_reason">): string {
  if (n.evidence_class === "identified") return INVALID_CLASS.help;
  if (n.evidence_class === "unidentified") {
    return n.class_reason === "details_not_read"
      ? "Admin Access could not read the prompt's details, so the kind of prompt, the program's location, and its command line are unknown."
      : "Nothing usable was read from the prompt, so nothing says which program it is for.";
  }
  return "Windows showed the name and publisher. The location and command line come from the program that asked, so which file Windows starts is not known.";
}

/** How far an approval of this prompt reaches (sections 8 and 11.6), in the words the approve dialog uses. */
export function approvalReach(n: Pick<NativeRequest, "evidence_class" | "class_reason">): string {
  return n.evidence_class === "unidentified" ? unidentifiedReuse(n.class_reason)
    : "Any prompt that shows this name, publisher, location, and command line can use this approval until it expires.";
}

/**
 * The UAC prompt as an approver needs it: the program's identity and what it means, what Windows showed, what the
 * program that asked supplied, what Admin Access checked, and how far an approval reaches. Every source is labeled; a
 * name Windows only showed never reads as verified. The rest (prompt window, origin, who asked) is NativePromptDetails.
 */
export function NativePromptCard({ r, canSeeExact, reachUntil }: { r: RequestDetail; canSeeExact: boolean; reachUntil?: string | null }) {
  const n = r.native;
  if (!n) return null;
  const o = n.observation;
  const loc = r.evidence?.location;
  const unread = detailsUnread(o, n.class_reason);
  const pub = publisherState(o);
  const passed = n.class_reason === "location_from_requester" && locationQualifies(loc);
  return (
    <Card title="UAC prompt" help="Approving gives a temporary administrator's credential to Windows' own UAC prompt. Windows then starts the program; Admin Access does not choose or confine it.">
      <div className="-mt-1 mb-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]">
        <EvidenceClassBadge value={n.evidence_class} />
        <span className={n.evidence_class === "displayed" ? "text-ink-700" : "font-medium text-red-700"}>{identityMeaning(n)}</span>
      </div>
      {!n.class_reason && <p className="mb-1 text-[12.5px] font-medium text-red-700">The record does not say what the checks found, so it cannot be approved.</p>}
      <dl>
        {/* The program name and publisher lines are the design's wording (docs/jit-admin.md section 8): keep them word for word. */}
        <EvidenceRow label="Program name">{shown(o.program_name)}</EvidenceRow>
        <EvidenceRow label="Publisher" problem={publisherProblem(pub)}>
          {pub === "verified"
            ? <><PlainText value={o.publisher} /><span className="ml-2 text-[12px] text-ink-500">(verified)</span></>
            : pub === "not_checked"
              ? <>Not checked{o.publisher ? <span className="ml-2 text-[12px] text-ink-500">(Windows showed <PlainText value={o.publisher} />; whether it was verified was not read)</span> : null}</>
              : <>No verified publisher{o.publisher ? <span className="ml-2 text-[12px] text-ink-500">(Windows showed <PlainText value={o.publisher} /> as unverified)</span> : null}</>}
        </EvidenceRow>
        {(o.kind !== "program" || unread) && (
          <EvidenceRow label="Kind of prompt" problem={o.kind === "com_class" ? "COM elevation cannot be approved from a UAC prompt. Use Technician Mode or a catalog task." : null}>
            {unread && o.kind === "unknown" ? <span className="font-medium text-amber-900">{NOT_READ_KIND}</span> : PROMPT_KINDS[o.kind] ?? sentence(o.kind)}
          </EvidenceRow>
        )}
        <EvidenceRow label={<>Location <span className="text-ink-400">(from the program that asked)</span></>}>
          {o.path ? <PlainText value={o.path} mono path /> : unread ? <span className="font-medium text-amber-900">{NOT_READ_LOCATION}</span> : <span className="text-ink-500">The prompt showed no location.</span>}
        </EvidenceRow>
        <EvidenceRow label={<>Command line <span className="text-ink-400">(from the program that asked)</span></>}>
          <ArgumentsText a={o.arguments} showExact={canSeeExact} unread={unread} />
        </EvidenceRow>
        <EvidenceRow label="Checked by Admin Access">
          {r.evidence ? (
            <>
              <p className={passed ? "text-ink-800" : "text-amber-900"}>
                {passed
                  ? "The file at that location passed every check. If Windows starts a different file, Admin Access finds out only after it has started, then ends it and raises an alert."
                  : classReasonFor(n.class_reason, loc)}
              </p>
              <div className="mt-1"><FileChecks evidence={r.evidence} trace={r.trace} /></div>
            </>
          ) : (
            <span className="text-amber-900">Nothing: Admin Access opened no file, so the blocklist and the scan did not run.{n.class_reason && n.class_reason !== "details_not_read" ? ` ${classReason(n.class_reason)}` : ""}</span>
          )}
        </EvidenceRow>
        {/* What is unknown about an unidentified prompt, word for word from detailsFacts (section 8, item 107). */}
        {n.evidence_class === "unidentified" && <EvidenceRow label="Not known"><span className="text-red-700">{UNIDENTIFIED_UNKNOWNS}</span></EvidenceRow>}
        <EvidenceRow label="An approval covers">
          {approvalReach(n)}
          {reachUntil && <Badge tone="yellow" className="ml-2">Until {fmtDateTime(reachUntil)}</Badge>}
        </EvidenceRow>
      </dl>
    </Card>
  );
}

/**
 * The rest of a UAC prompt request, for Technical details: when and how the prompt was read, the origin, the prompt
 * window Admin Access verified, the location's protection, and what nobody knows.
 */
export function NativePromptDetails({ r }: { r: RequestDetail }) {
  const n = r.native;
  if (!n) return null;
  const o = n.observation;
  const h = n.host;
  const loc = r.evidence?.location;
  const unread = detailsUnread(o, n.class_reason);
  return (
    <dl>
      <EvidenceRow label="Read from the prompt">
        <When ts={o.read_at} />
        {o.details_opened && <div className="text-[12px] text-ink-500">After Admin Access opened the prompt's "Show more details" (keyboard focus moved to that link).</div>}
      </EvidenceRow>
      {n.class_reason && <EvidenceRow label="Why only this much is known">{classReasonFor(n.class_reason, loc)}</EvidenceRow>}
      <EvidenceRow label="Origin (shown by Windows)">{shown(o.origin)}</EvidenceRow>
      {o.clsid && <EvidenceRow label="Class ID"><PlainText value={o.clsid} mono /></EvidenceRow>}
      <EvidenceRow label="Prompt window" problem={h.verified ? null : "The prompt window was not verified as Windows' own (consent.exe): no credential may be given to it."}>
        {h.verified ? <span className="inline-flex items-center gap-1 text-emerald-700"><CheckCircle2 className="size-3.5" aria-hidden />Windows' own consent.exe, verified</span> : <span className="text-red-700">Not verified</span>}
        <div className="text-[12px] text-ink-500">
          <PlainText value={h.image} mono path /> · process {h.pid} · session {h.session_id}{h.signer ? <> · signed by <PlainText value={h.signer} /></> : null}
          {h.parent_service ? <> · started by the <PlainText value={h.parent_service} /> service</> : null}
        </div>
      </EvidenceRow>
      {loc && (
        <EvidenceRow label="Location protection" problem={!loc.protected ? "The user can change the file or a folder above it." : loc.owner_allowance ? "Not enough here: it counts as a location the user can change." : null}>
          {!loc.protected ? "Not protected" : loc.owner_allowance ? OWNER_ALLOWANCE_TEXT : "Protected: only Windows and administrators can change the file and the folders above it."}
          {loc.reasons?.length ? <div className="text-[12px] text-ink-500">{loc.reasons.map(sentence).join(", ")}</div> : null}
        </EvidenceRow>
      )}
      {r.evidence && (
        <EvidenceRow label="The file Admin Access checked">
          Admin Access holds it open, so it cannot be changed or deleted, until the sign-in steps end. If Windows starts a different file, Admin Access finds out only after that file has started; it then ends it and raises an alert.
        </EvidenceRow>
      )}
      {unread && !r.evidence && (
        <EvidenceRow label="Not compared">
          The program Windows starts will not be compared with any file: a different program raises no alert and does not pause UAC prompts on the device.
        </EvidenceRow>
      )}
      <EvidenceRow label="Which program asked">
        Unknown: Windows does not say which process asked for administrator rights. The requester is {n.requester_basis === "session_user" ? "the user signed in to the prompt's Windows session" : <PlainText value={n.requester_basis} />}.
      </EvidenceRow>
      <EvidenceRow label="What Windows starts">
        Which file Windows starts, its working folder, and any file named in the command line are the requesting program's choice. Approval does not guarantee which program runs.
      </EvidenceRow>
      <EvidenceRow label="The user">
        {n.sent_by_user ? "Chose Yes on the prompt to send this request." : "The request was sent without the user choosing Yes on the prompt."} Their session waits at the prompt while IT decides.
      </EvidenceRow>
    </dl>
  );
}

// ---------------------------------------------------------------- approval wording (section 8)

/** One sentence of the approve dialog, labeled with where its facts come from. */
export type ApprovalLine = {
  /** Shown as a label before the text; none for what the approval does. */
  source?: string;
  text: ReactNode;
  /** The file's checks (FileChecks) follow the text, then `after`. */
  checks?: boolean;
  after?: string;
};

/**
 * The acknowledgments the server requires before a native approval. acknowledge_unidentified is in the contract; the
 * other two were adopted for WS1 and the contract (rerun ruling of 2026-12-08, section 3).
 */
export type AcknowledgmentField = "acknowledge_unidentified" | "acknowledge_no_verified_publisher" | "acknowledge_publisher_inconsistent";
export type Acknowledgment = { field: AcknowledgmentField; text: string };

export const ACKNOWLEDGMENTS: Record<AcknowledgmentField, string> = {
  acknowledge_unidentified: unidentifiedAcknowledgment(null),
  // For a publisher_verified of false; a null (not checked, delegation item 88) uses NO_VERIFIED_PUBLISHER_TEXT.not_checked.
  acknowledge_no_verified_publisher: NO_VERIFIED_PUBLISHER_TEXT.unverified,
  acknowledge_publisher_inconsistent: "The location on this prompt does not name the program Windows will start.",
};

export type NativeApproval = {
  /** Sentences the approver reads, in order. */
  lines: ApprovalLine[];
  /** Each must be ticked before approving; the approval sends each as true. */
  acks: Acknowledgment[];
  /** Why approval is impossible here, or null. */
  blocked: string | null;
};

const ack = (field: AcknowledgmentField): Acknowledgment => ({ field, text: ACKNOWLEDGMENTS[field] });

/** Markers for a command line the broker shortened or partly hid. */
function CutMarkers({ a }: { a: NonNullable<Observation["arguments"]> }) {
  if (!a.truncated && a.redacted <= 0) return null;
  return (
    <span className="text-amber-800">
      {a.truncated && ` [shortened: ${a.exact_length} characters in full]`}
      {a.redacted > 0 && ` [${a.redacted} part${a.redacted === 1 ? "" : "s"} hidden]`}
    </span>
  );
}

/**
 * The second opening line: the name and publisher Windows showed for the program it will start. With namePublisher
 * (details_not_read, whose approval reaches "this name and publisher", item 107) the publisher Windows showed is named
 * even when its verified marker was not read or was not set, followed by what is known about that marker.
 */
function shownLine(o: Observation, namePublisher = false): ReactNode {
  const pub = publisherState(o);
  const verified = pub === "verified";
  if (namePublisher && !verified && o.publisher) {
    return (
      <>
        Windows shows, for the program it will start:{" "}
        {o.program_name ? <PlainText value={o.program_name} /> : "no name"}, <PlainText value={o.publisher} />
        {o.publisher.endsWith(".") ? "" : "."}
        {" "}{pub === "not_checked" ? PUBLISHER_NOT_CHECKED : "Windows did not show this publisher as verified."}
      </>
    );
  }
  return pub === "not_checked" ? (
    // Delegation item 88: the marker was not read, so the line says neither "verified" nor "no verified publisher".
    <>
      Windows shows, for the program it will start: {o.program_name ? <PlainText value={o.program_name} /> : "no name"}.
      {" "}{PUBLISHER_NOT_CHECKED}
    </>
  ) : (
    <>
      Windows shows, for the program it will start:{" "}
      {o.program_name ? <PlainText value={o.program_name} /> : "no name"},{" "}
      {verified ? <PlainText value={o.publisher} /> : "no verified publisher"}
      {verified && o.publisher!.endsWith(".") ? "" : "."}
    </>
  );
}

/** The third opening line: the location and command line, as the requesting program supplied them. */
function suppliedLine(o: Observation, unread: boolean): ReactNode {
  if (!o.path) return unread ? "Not read: the prompt's details were not opened, so its location and command line are unknown." : "The prompt showed no location.";
  const a = o.arguments;
  return (
    <>
      The program that asked for administrator rights supplied this location and command line:{" "}
      <PlainText value={o.path} mono path />
      {a && a.display ? <>{" "}<PlainText value={a.display} mono command /></> : null}
      {a && <CutMarkers a={a} />}
      . Windows may start a different file.
    </>
  );
}

/**
 * What the approve dialog says for a native request (docs/jit-admin.md section 8 as the rerun ruling of 2026-12-08
 * words it). Every displayed prompt opens with three lines, each labeled by its source: what Windows will do, what
 * Windows showed, and what the requesting program supplied. Then the class reason's line, then the reuse line.
 * settings are the effective values for the request's client; autoContinue is the server's `continuation_if_approved`
 * being `auto` (the approval sends that value back, so the grant never says more than this).
 */
export function nativeApproval(
  n: NativeRequest,
  evidence: Evidence | null | undefined,
  settings: { native_displayed?: string; native_unidentified?: string } | undefined,
  autoContinue: boolean,
): NativeApproval {
  const o = n.observation;
  const unread = detailsUnread(o, n.class_reason);
  const lines: ApprovalLine[] = [];
  const acks: Acknowledgment[] = [];
  let blocked: string | null = null;
  if (o.kind === "com_class") blocked = "COM elevation cannot be approved from a UAC prompt: which program gets administrator rights is unknown. Use Technician Mode or a catalog task.";
  // The native route never uses identified, and class_reason is never null on it: either makes the record invalid.
  if (n.evidence_class === "identified") blocked ??= "This record says identified, which UAC prompt requests never use, so it is invalid. Deny it and ask the user to try again.";
  if (!n.class_reason) blocked ??= "The record does not say what the checks found, so it is invalid. Deny it and ask the user to try again.";
  lines.push({ source: NATIVE_SOURCES.windows, text: "Windows will start the program in the user's prompt as a temporary administrator." });

  if (n.evidence_class === "unidentified") {
    // Section 8 (item 107): details_not_read shows what Windows showed (line 2), every other unidentified prompt
    // nothing read from it. Then how far the approval reaches, and what is unknown: each item on its own line here, and
    // all of it under the one acknowledgment (acknowledge_unidentified), which the server enforces.
    const notRead = n.class_reason === DETAILS_NOT_READ;
    if (notRead) {
      lines.push({ source: NATIVE_SOURCES.shown, text: shownLine(o, true) });
      lines.push({ text: "Admin Access could not open or read this prompt's details, so nothing identifies the program." });
    } else {
      lines.push({ text: "Nothing usable was read from the prompt, so nothing identifies the program." });
    }
    lines.push({ text: unidentifiedReuse(n.class_reason) });
    lines.push({ source: "Not known", text: "The kind of prompt: it may elevate a COM object, where the program that receives it is unknown, or run a Windows Installer package, whose work runs outside this lease." });
    lines.push({ source: "Not known", text: "Which file Windows will start, and its command line. A program's command line decides what it does." });
    lines.push({ source: "Not checked", text: "No file was opened, so the blocklist and the scan did not run." });
    lines.push({ source: "Not compared", text: "The program Windows starts cannot be compared with anything read from this prompt, so a different program raises no alert and no route hold." });
    acks.push({ field: "acknowledge_unidentified", text: unidentifiedAcknowledgment(n.class_reason) });
    if ((settings?.native_unidentified ?? "deny") !== "technician") {
      blocked ??= notRead
        ? "This client's settings deny prompts whose details were not read. The user can ask from the desktop instead, where the file is examined."
        : "This client's settings deny prompts nothing could be read from.";
    }
  } else {
    const pub = publisherState(o);
    lines.push({ source: NATIVE_SOURCES.shown, text: shownLine(o) });
    lines.push({ source: NATIVE_SOURCES.supplied, text: suppliedLine(o, unread) });
    // ND-M2: a kind not read may be COM elevation, which this route refuses when it is read.
    if (unread && o.kind === "unknown") lines.push({ source: "Not read", text: NOT_READ_KIND });

    // location_from_requester says the named file's location qualifies (D28, H23). Evidence that says otherwise is read
    // as location_user_writable: the weaker wording, never the stronger one. Without evidence the record is invalid.
    let reason: ClassReason | null = n.class_reason;
    if (reason === "location_from_requester" && !evidence) blocked ??= "The record says the file at the prompt's location passed every check, but its evidence is missing. Reload the request; if this stays, deny it.";
    if (reason === "location_from_requester" && evidence && !locationQualifies(evidence.location)) reason = "location_user_writable";
    const sig = evidence?.signature;
    // Section 8 (D28, N6): when the file has a trusted publisher whose certificate revocation is not confirmed good
    // (absent counts as not confirmed).
    const revocationLine = sig && sig.state === "trusted" && sig.revocation !== "good"
      ? "The device could not confirm that the publisher's certificate is not revoked." : null;
    if (evidence && reason === "location_from_requester") {
      lines.push({
        source: NATIVE_SOURCES.checked,
        text: "Admin Access checked the file at that location:",
        checks: true,
        after: "If Windows starts a different file, Admin Access finds out only after that file has started. It then ends it and raises an alert.",
      });
    } else if (evidence) {
      lines.push({
        source: NATIVE_SOURCES.checked,
        text: reason === "location_user_writable" && evidence.location?.protected && evidence.location.owner_allowance === true
          ? "Admin Access checked this file, but its location is protected only because its owner is an administrator, so only what the prompt showed counts."
          : (reason && DISPLAYED_WITH_FILE[reason]) ?? `Admin Access checked this file, but only what the prompt showed counts. ${classReason(reason)}`.trim(),
        checks: true,
      });
    } else {
      lines.push({
        source: NATIVE_SOURCES.checked,
        text: `Admin Access could not examine its file, so the blocklist and the scan did not run.${reason ? ` ${classReason(reason)}` : ""}`,
      });
    }
    if (revocationLine) lines.push({ source: NATIVE_SOURCES.checked, text: revocationLine });
    lines.push({ text: "Any prompt that shows this name, publisher, location, and command line can use this approval until it expires." });

    // Section 3 of the ruling: two acknowledgments the server enforces, as for unidentified.
    // Required for false and for null alike (delegation item 88); only the sentence differs.
    if (pub !== "verified") acks.push({ field: "acknowledge_no_verified_publisher", text: NO_VERIFIED_PUBLISHER_TEXT[pub] });
    if (reason === "publisher_inconsistent") acks.push(ack("acknowledge_publisher_inconsistent"));
    // Section 7.2: deny passes only a prompt whose named file passed every check. Hygiene, not protection.
    if ((settings?.native_displayed ?? "technician") !== "technician" && reason !== "location_from_requester") {
      blocked ??= "This client's settings deny prompts unless the file at the prompt's location passed every check.";
    }
    if (o.kind === "installer_package" && !(evidence && reason === "not_a_program")) lines.push({ text: "The package's work runs in the Windows Installer service, which does not end with the admin session." });
  }
  if (autoContinue) lines.push({ text: "The user already chose Yes, so the work starts as soon as you approve." });
  else lines.push({ text: "After you approve, the user chooses Yes on the prompt again; if it closed, they start the program again." });
  lines.push({ text: "The work runs as a temporary administrator, not as the user: anything it saves in that account's profile is deleted afterward." });
  return { lines, acks, blocked };
}

const SCAN_WORDS: Record<string, string> = { no_detection: "Nothing found", detected: "Detected", unavailable: "Unavailable", timeout: "Timed out", error: "Failed" };
const SIGNATURE_WORDS: Record<string, string> = { trusted: "Trusted", untrusted_root: "Untrusted root", unsigned: "Unsigned", invalid: "Invalid", error: "Could not be checked" };
const REVOCATION_WORDS: Record<string, string> = { good: "not revoked", revoked: "certificate revoked", offline: "revocation not confirmed (offline)", not_checked: "revocation not checked" };

/** The file's checks for the approve dialog, when the broker opened the prompt's file (section 8). */
export function FileChecks({ evidence, trace }: { evidence: Evidence | null | undefined; trace?: TraceEntry[] | null }) {
  if (!evidence) return null;
  const hardDeny = trace?.find((t) => t.step === "hard_deny");
  const sig = evidence.signature;
  const bad = (on: boolean) => (on ? "text-red-700" : "text-ink-800");
  return (
    <dl className="grid grid-cols-[7rem_1fr] gap-x-3 gap-y-0.5 rounded-md bg-ink-50 px-3 py-2 text-[12.5px]">
      <dt className="text-ink-500">SHA-256</dt>
      <dd className="min-w-0 font-mono break-all">{evidence.sha256 ? <PlainText value={evidence.sha256} mono /> : "Not measured"}</dd>
      <dt className="text-ink-500">Signature</dt>
      <dd className={bad(sig?.state !== "trusted")}>
        {sig ? SIGNATURE_WORDS[sig.state] ?? sentence(sig.state) : "Not reported"}{sig?.subject ? <>, <PlainText value={sig.subject} /></> : null}
        {sig && sig.state === "trusted" && (
          <span className={sig.revocation === "good" ? "text-ink-600" : "text-amber-800"}>
            {"; "}{sig.revocation ? REVOCATION_WORDS[sig.revocation] ?? sentence(sig.revocation) : "revocation not reported"}
          </span>
        )}
      </dd>
      <dt className="text-ink-500">Blocklist</dt>
      <dd className={bad(!!hardDeny && hardDeny.result !== "no_match" && hardDeny.result !== "pass")}>{!hardDeny ? "Not in the trace" : hardDeny.result === "no_match" || hardDeny.result === "pass" ? "Not on the blocklist" : sentence(hardDeny.result)}</dd>
      <dt className="text-ink-500">Scan</dt>
      <dd className={bad(evidence.scan?.result !== "no_detection")}>{evidence.scan ? SCAN_WORDS[evidence.scan.result] ?? sentence(evidence.scan.result) : "Not reported"}</dd>
    </dl>
  );
}

// ---------------------------------------------------------------- decisions and attempts

export function DecisionStateBadge({ state }: { state: string | null | undefined }) {
  if (!state) return null;
  const s = DECISION_STATES[state as DecisionState];
  return <Badge tone={s?.tone ?? "gray"}>{s?.label ?? sentence(state)}</Badge>;
}

/**
 * The user's next step as a technician reads it. A native approval is used by a prompt, never by Run now (contract
 * 11.6): with a prompt open the server says wait, and once it closed restart_program. Both wait on the user, not on IT.
 */
export function nextStepText(r: RequestDetail): ReactNode {
  const a = r.next_action!;
  const approved = r.state === "approved";
  const until = r.redeem_until ? <> It can be used until {fmtDateTime(r.redeem_until)}.</> : null;
  if (a === "restart_program") {
    return <>Approved. Waiting for the user to start the program again and choose More choices, then Request access from IT.{until}</>;
  }
  if (a === "wait" && approved && r.route === "native_uac") return <>Approved. Waiting for the prompt open on the device to use it.{until}</>;
  return NEXT_ACTIONS[a] ?? sentence(a);
}

/** The route, the approval's state and validity, and the user's next step: what a technician needs at a glance. */
export function RouteRows({ r }: { r: RequestDetail }) {
  if (!r.route && !r.decision_state && !r.next_action) return null;
  const last = [...(r.decisions ?? [])].reverse().find((d) => d.state);
  const limits = last?.limits;
  return (
    <>
      {r.route && <EvidenceRow label="Method"><RouteBadge route={r.route} /></EvidenceRow>}
      {r.decision_state && (
        <EvidenceRow label="Approval">
          <DecisionStateBadge state={r.decision_state} />
          {r.redeem_until && r.decision_state === "redeemable" && <span className="ml-2 text-[12.5px] text-ink-600">usable until {fmtDateTime(r.redeem_until)}</span>}
        </EvidenceRow>
      )}
      {r.next_action && <EvidenceRow label="The user's next step">{nextStepText(r)}</EvidenceRow>}
      {limits && (
        <EvidenceRow label="Approved limits">
          {Math.round(limits.execution_seconds / 60)} minutes{limits.max_launches > 1 ? `, up to ${limits.max_launches} launches` : ""}
          <div className="text-[12.5px] text-ink-600">
            Child processes: {sentence(limits.child_policy).toLowerCase()}
            {!limits.child_policy_enforced && <Badge tone="yellow" className="ml-1.5">Observed, not enforced</Badge>}
          </div>
        </EvidenceRow>
      )}
    </>
  );
}

export function AttemptsCard({ attempts }: { attempts: RequestAttempt[] }) {
  if (!attempts.length) return null;
  return (
    <Card title="Tries to use the approval" pad={false} help="Each time the device tried to use the approval: Run now, or a UAC prompt that was still open.">
      <ul className="divide-y divide-ink-100">
        {attempts.map((a) => {
          const s = ATTEMPT_STATES[a.state];
          return (
            <li key={a.attempt_id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-[13px]">
              <Badge tone={s?.tone ?? "gray"}>{s?.label ?? sentence(a.state)}</Badge>
              <span className="text-ink-600">{routeLabel(a.route)}</span>
              <span className="text-ink-500"><When ts={a.created_at} /></span>
              {a.reason_code && <span className="text-amber-900">{reasonLabel(a.reason_code)}</span>}
              <span className="ml-auto font-mono text-[11.5px] text-ink-400">{a.attempt_id.slice(0, 8)}</span>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}

// ---------------------------------------------------------------- lease: the exchange and closure as separate lines

type Mark = "done" | "pending" | "problem" | "skipped" | "unknown";

const MARK: Record<Mark, { icon: typeof CheckCircle2; className: string; label: string }> = {
  done: { icon: CheckCircle2, className: "text-emerald-600", label: "Done" },
  pending: { icon: CircleDashed, className: "text-ink-400", label: "Not yet" },
  problem: { icon: XCircle, className: "text-red-600", label: "Problem" },
  skipped: { icon: MinusCircle, className: "text-ink-300", label: "Did not happen" },
  unknown: { icon: CircleHelp, className: "text-amber-600", label: "Unknown" },
};

function Line({ mark, label, at, children }: { mark: Mark; label: string; at?: string | null; children?: ReactNode }) {
  const m = MARK[mark];
  const Icon = m.icon;
  return (
    <li className="flex gap-2.5 py-1.5">
      <Icon className={cx("mt-0.5 size-4 shrink-0", m.className)} aria-label={m.label} />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-baseline gap-x-2">
          <span className="font-medium text-ink-900">{label}</span>
          {at && <span className="text-[12px] text-ink-500">{fmtDateTime(at)}</span>}
        </div>
        {children && <div className="text-[12.5px] text-ink-600">{children}</div>}
      </div>
    </li>
  );
}

const EXCHANGE_PROBLEM: Partial<Record<ExchangeState, string>> = {
  failed: "Windows rejected the temporary admin credential.",
  unused: "Nobody signed in with the credential in time; it was closed and the approval is spent.",
  dropped: "The prompt did not hand the credential to Windows; it was closed.",
  unconfirmed: "Windows took the credential and the prompt closed, but no sign-in was seen. The work may have run.",
};

const WORKLOAD: Record<WorkloadState, { mark: Mark; text: string }> = {
  not_started: { mark: "pending", text: "Nothing has started." },
  running: { mark: "pending", text: "Still running." },
  ended: { mark: "done", text: "Every process of the account ended." },
  no_process: { mark: "unknown", text: "No process of the account was seen, so whether the work finished is unknown." },
  terminated: { mark: "done", text: "Ended by the device at the deadline or when access was taken back." },
};

const DISPOSAL: Record<DisposalState, { mark: Mark; text: string }> = {
  not_required: { mark: "pending", text: "Not started: admin rights must be removed first." },
  pending: { mark: "pending", text: "Deleting the temporary account, its profile, and files." },
  retrying: { mark: "unknown", text: "Retrying; admin rights stay removed meanwhile." },
  complete: { mark: "done", text: "The temporary account, its profile, and files are deleted." },
  intervention: { mark: "problem", text: "Needs a technician; admin rights stay removed." },
};

/** An access check's result. Anything else from the device reads "unknown". */
const CHECK_RESULT: Record<string, string> = { pass: "passed", fail: "failed", unknown: "unknown", not_applicable: "not applicable" };

/** The native_mismatch alert's sentence (rerun ruling of 2026-12-08, section 4). */
export const MISMATCH_TEXT = HOLD_REASONS.native_mismatch!.text;

/** What ran instead of the file the broker held: its path and hash, as the device reported them (untrusted text). */
export function MismatchFacts({ image, sha256 }: { image: string | null | undefined; sha256?: string | null }) {
  return (
    <dl className="mt-1 grid grid-cols-[4.5rem_1fr] gap-x-2 gap-y-0.5 text-[12.5px]">
      <dt className="opacity-80">Path</dt>
      <dd className="min-w-0 break-all">{image ? <PlainText value={image} mono path /> : "Not reported"}</dd>
      <dt className="opacity-80">SHA-256</dt>
      <dd className="min-w-0 break-all">{sha256 ? <PlainText value={sha256} mono /> : "Not reported"}</dd>
    </dl>
  );
}

/** A native_mismatch: the alert's sentence, with the path and hash of what ran. */
export function MismatchAlert({ image, sha256 }: { image: string | null | undefined; sha256?: string | null }) {
  return (
    <div className="mb-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-[12.5px] text-red-900">
      <p className="flex items-start gap-1.5 font-semibold"><AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />{MISMATCH_TEXT}</p>
      <MismatchFacts image={image} sha256={sha256} />
    </div>
  );
}

/**
 * A lease as separate facts: for the native route the credential released, the sign-in, the start, the
 * credential closed, and the work ended; then access closure and disposal. Each line stands on its own: one being
 * done never implies the next.
 */
/** `context` is what the page knows about the lease's request (the request page knows it; the lease list does not). */
export function LeaseLines({ lease, state, context }: { lease: LeaseFactsInput; state: string; context?: LeaseContext }) {
  const x = lease.exchange;
  const w = lease.workload;
  const access = lease.access;
  const disposal = lease.disposal;
  const ended = state === "access_closed" || state === "closure_unverified";
  // Nothing reported yet on a lease still open. A closure_unverified lease never reads as "Still open".
  if (!x && !w && !access && !disposal && !ended && !lease.no_record) {
    return <span className="inline-flex items-center gap-1 text-[13px] text-ink-600"><LockKeyhole className="size-3.5" aria-hidden />Still open</span>;
  }
  const problem = x ? EXCHANGE_PROBLEM[x.state] : undefined;
  // After a release that went wrong, the later steps did not happen. For unconfirmed they are unknown: Windows most
  // likely used the credential (section 11.5).
  const after = (): Mark | null =>
    !x ? null : x.state === "unconfirmed" ? "unknown" : x.state === "dropped" || x.state === "failed" || x.state === "unused" ? "skipped" : null;
  // Signing in is a problem only when Windows rejected the credential; dropped never reached Windows, unused was not tried.
  const signIn: Mark = !x ? "pending" : x.authenticated_at ? "done" : x.state === "failed" ? "problem" : after() ?? "pending";
  const fp = w?.first_process;
  // The broker never saw a process of the account, after a sign-in it saw or could not rule out: it is not compared,
  // never guessed, and the device reports native_first_process_unseen (N11), for a program prompt whose file it held only
  // (contract item 80). Installer and COM leases that end no_process keep the "completion unknown" wording.
  const fpUnseen = firstProcessUnseen(lease, context);
  // ND-L1: with no file held, nothing is compared; say so where a technician looks first, not only on the Started line.
  // DNR-N5: its sentence says why (not a program file, no file held), or claims no cause when the page cannot tell.
  const noCompare = nothingComparedReason(lease, context);
  // Every check that did not pass, and every check with a detail, passes included: a pass can carry what is left
  // (for example Windows' own held logon session of a deleted account), and it is honest only if it is shown.
  const listedChecks = access?.checks.filter((c) => (c.result !== "pass" && c.result !== "not_applicable") || !!c.detail) ?? [];
  return (
    <div>
      {lease.no_record && (
        <p className="mb-1.5 flex flex-wrap items-center gap-1.5 text-[12.5px] text-amber-800">
          <NoRecordBadge />{NO_RECORD_TEXT} Check the device for a leftover temporary account.
        </p>
      )}
      {fp?.matches === false && <MismatchAlert image={fp.image} sha256={fp.sha256} />}
      {noCompare && (
        <p className="mb-1.5 flex items-start gap-1.5 rounded-md border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-[12.5px] font-medium text-amber-900">
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />{NOTHING_COMPARED_TEXT[noCompare]}
        </p>
      )}
      {problem && (
        <p className="mb-1.5 flex items-start gap-1.5 text-[12.5px] font-medium text-red-700">
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />{problem}{x?.reason_code ? ` (${reasonLabel(x.reason_code)})` : ""}
        </p>
      )}
      <ul className="divide-y divide-ink-100 text-[13px]">
        {x && (
          <>
            <Line mark={x.released_at ? "done" : x.state === "prepared" ? "pending" : "skipped"} label="Credential given to Windows" at={x.released_at}>
              {!x.released_at && x.state === "prepared" ? "The account is ready; waiting for the user's Yes." : null}
            </Line>
            <Line mark={signIn} label="Signed in" at={x.authenticated_at} />
            <Line mark={fpUnseen ? "unknown" : x.started_at ? (fp?.matches === false ? "problem" : "done") : after() ?? "pending"} label="Started" at={x.started_at}>
              {fpUnseen && "The program was not seen starting, so it was not compared with the file Admin Access checked. A warning was raised."}
              {fp && (
                <>
                  First process <PlainText value={fp.image} mono path /> ({fp.pid}).{" "}
                  {fp.matches === true ? "It is the file Admin Access checked." : fp.matches === false ? "It is not the file Admin Access checked: the account's processes were ended and an alert raised. This is detection, not prevention." : unmatchedFirstProcessText(context)}
                </>
              )}
            </Line>
            <Line mark={x.credential_closed_at ? "done" : x.released_at ? "pending" : "skipped"} label="Credential closed" at={x.credential_closed_at}>
              {x.credential_closed_at ? "New random password, account disabled. This does not end work that already started; ending the admin session does." : null}
            </Line>
          </>
        )}
        {w && (
          <Line mark={WORKLOAD[w.state]?.mark ?? "unknown"} label="Work ended" at={w.ended_at}>
            {w.state === "terminated" && fp?.matches === false
              ? "Ended by the device as soon as the different program was seen: every process of the account was ended."
              : unseenWorkEndedText(lease, context) ?? WORKLOAD[w.state]?.text ?? sentence(w.state)}
            {w.untracked.length > 0 && (
              <div className="mt-0.5">
                Not ended with the admin session (handed to Windows services or tasks): {w.untracked.map((u, i) => <span key={u.pid}>{i > 0 && ", "}<PlainText value={u.image} mono path /> ({u.pid})</span>)}
              </div>
            )}
          </Line>
        )}
        {(access || ended) && (
          <Line mark={access?.closed_at ? "done" : state === "closure_unverified" ? "problem" : "pending"} label="Admin rights removed" at={access?.closed_at}>
            {state === "closure_unverified" ? "The device could not confirm that admin rights are gone. Treat the temporary account as possibly usable until a technician checks." : access?.closed_at
              ? listedChecks.some((c) => c.result === "pass")
                ? "No process, no sign-in session in use, account disabled and out of Administrators. What the device noted:"
                : "No process, no sign-in session, account disabled and out of Administrators."
              : "Not yet: the admin session is still open."}
            {listedChecks.length > 0 && (
              <div className="mt-0.5 space-y-0.5">
                {listedChecks.map((c, i) => (
                  <div key={`${c.check}-${i}`}>
                    <div>{sentence(c.check)}: {CHECK_RESULT[c.result] ?? "unknown"}</div>
                    {c.detail && <div className="text-[12px] break-words text-ink-500"><PlainText value={c.detail} /></div>}
                  </div>
                ))}
              </div>
            )}
          </Line>
        )}
        {disposal && (
          <Line mark={DISPOSAL[disposal.state]?.mark ?? "unknown"} label="Cleanup" at={disposal.state === "complete" ? disposal.updated_at : null}>
            {DISPOSAL[disposal.state]?.text ?? sentence(disposal.state)}
            {disposal.steps.filter((s) => s.result !== "done").map((s) => (
              <div key={s.step}>{sentence(s.step)}: {s.result}{s.attempts > 1 ? `, ${s.attempts} tries` : ""}{s.detail ? <> (<PlainText value={s.detail} />)</> : null}</div>
            ))}
          </Line>
        )}
      </ul>
    </div>
  );
}
