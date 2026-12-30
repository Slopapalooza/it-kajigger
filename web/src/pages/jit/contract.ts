// JIT contract values and shapes (docs/jit-admin.md D22 to D31, sections 7, 11 and 12; samples in docs/jit-samples/).
// The server's package `kajigger/internal/jit/wire` and the broker's `jit-common` and `wire.rs` hold the same lists;
// the server test TestReasonCodesMatchEverywhere checks REASON_CODES against both. api.ts holds the API's shapes.

// ---------------------------------------------------------------- routes and records (D22, D23)

/** An execution route (D22). */
export const ROUTES = ["fixed_task", "managed_launch", "native_uac", "technician_login"] as const;
export type Route = (typeof ROUTES)[number];

/** Whose rights the work runs with (D22). */
export type Identity = "temp_account" | "broker_task" | "temp_login";

/** The request (case) states (D23). */
export type CaseState =
  | "captured" | "evaluating" | "awaiting_approval" | "awaiting_confirmation" | "approved" | "denied" | "canceled"
  | "superseded" | "expired";

/** A decision and its slot (D23). One decision holds one slot. */
export type DecisionState = "redeemable" | "reserved" | "spent" | "expired" | "revoked";

/** One Run now or native attempt (D23). */
export type AttemptState =
  | "observed" | "verified" | "waiting" | "ready" | "released" | "canceled" | "stale" | "expired";

/** A grant as the server tracks it (D23). */
export type GrantState = "issued" | "consumed" | "invalidated" | "expired";

/** What the broker reported about a grant: the only thing that frees a slot. */
export type GrantFate = "consumed" | "void";

/** A lease (D25). access_closed is final; closure_unverified needs a technician. */
export type LeaseStateV2 = "starting" | "active" | "closing" | "access_closed" | "closure_unverified";

export type LeaseKindV2 = "app" | "task" | "login" | "techmode" | "native";

/** Removing what is left once access is closed (D25). Never reopens access. */
export type DisposalState = "not_required" | "pending" | "retrying" | "complete" | "intervention";

/** The next thing the user can do, as the endpoint shows it. */
export type NextAction = "none" | "wait" | "confirm" | "run_now" | "restart_program" | "end_access" | "contact_it";

// ---------------------------------------------------------------- native route (D27, D28)

/**
 * How much the broker could verify about what a prompt runs (D28). A native prompt is `displayed` or `unidentified`
 * only (rerun ruling 2026-12-08): a native request that carries `identified` is invalid.
 */
export type EvidenceClass = "identified" | "displayed" | "unidentified";

/** The credential exchange of a native lease (D27), each step journaled before the next. */
export type ExchangeState =
  | "prepared" | "released" | "authenticated" | "started" | "failed" | "unused" | "dropped" | "unconfirmed";

/**
 * What ran under a native lease (D27). Windows starts it; the broker observes it. Only "ended" may be shown as
 * finished; "no_process" means completion is unknown.
 */
export type WorkloadState = "not_started" | "running" | "ended" | "no_process" | "terminated";

/** What a native prompt asks for (section 11.3). It decides who may approve. */
export type PromptKind = "program" | "installer_package" | "com_class" | "packaged_app" | "unknown";

/**
 * The class reason of a native prompt (D28): the first step of section 11.3 that failed, or `location_from_requester`
 * when every step passed. Never null on the native route. Unknown values are refused. `details_not_read` (class
 * `unidentified`): the broker read no details line from the prompt, so its kind, location, and command line are unknown.
 */
export type ClassReason =
  | "location_from_requester"
  | "path_not_shown"
  | "path_unparsed"
  | "file_unreadable"
  | "location_user_writable"
  | "publisher_inconsistent"
  | "command_line_incomplete"
  | "not_a_program"
  | "not_a_file"
  | "layout_unknown"
  | "details_not_read";

/** What the native route does with a prompt nothing could be read from (setting native_unidentified). */
export type NativeUnidentified = "deny" | "technician";

/** Whether a technician may approve a displayed native prompt, examined or not (setting native_displayed). */
export type NativeDisplayed = "technician" | "deny";

/** The largest native_wait_s the server accepts (plan decision U8 after the prototype's gate review). */
export const NATIVE_WAIT_MAX_S = 105;

/** Whether a native prompt may continue without a second Yes after approval (setting native_auto_continue, U2). */
export type NativeAutoContinue = "off" | "on";

/** Facts the broker verified about the process hosting a native prompt (consent.exe). */
export type HostFacts = {
  image: string;
  pid: number;
  created_at: string;
  session_id: number;
  user_sid: string;
  integrity: string;
  signer: string | null;
  parent_image: string | null;
  parent_service: string | null;
  verified: boolean;
};

/** What the observer read from the prompt. Untrusted text: show it as read, never as verified. */
export type Observation = {
  read_at: string;
  reader: string;
  kind: PromptKind;
  program_name: string | null;
  publisher: string | null;
  publisher_verified: boolean | null;
  origin: string | null;
  path: string | null;
  /** Null when the prompt showed none (never equal to an empty command line). */
  arguments: { exact: string; display: string; redacted: number; truncated: boolean; exact_length: number } | null;
  /** COM elevation only. */
  clsid: string | null;
  /** The observer opened the prompt's own "Show more details" to read the path (U4). */
  details_opened: boolean;
};

/** The native part of a request. */
export type NativeRequest = {
  attempt_id: string;
  prompt_id: string;
  evidence_class: EvidenceClass;
  /** Never null on the native route; a null value is read as an invalid record. */
  class_reason: ClassReason | null;
  observation: Observation;
  host: HostFacts;
  requester_basis: string;
  initiator: string;
  /** The user's Yes sent the request; only then can the grant allow automatic continuation. */
  sent_by_user: boolean;
};

/** Whether approved work starts without a second Yes (D27, section 5). */
export type Continuation = "auto" | "user_yes";

/**
 * The native part of a request record from the API (docs/api/jit.md). `continuation_if_approved` is what
 * the grant would say if the request were approved now; the approval sends back the value the dialog showed.
 */
export type NativeRequestRecord = NativeRequest & { continuation_if_approved: Continuation };

/** Where a request came from (`source` on request rows and records). Native requests are `elevation_provider`. */
export const REQUEST_SOURCES = [
  "context_menu",
  "session_ui",
  "techmode_palette",
  "portal",
  "catalog",
  "credential_provider",
  "elevation_provider",
] as const;
export type RequestSource = (typeof REQUEST_SOURCES)[number];

// ---------------------------------------------------------------- decisions, attempts and leases

export type DecisionLimits = {
  execution_seconds: number;
  child_policy: string;
  /** False: the route cannot enforce child_policy; it is observed and reported only. */
  child_policy_enforced: boolean;
  max_launches: number;
};

export type Decision = {
  local_id: string;
  request_id: number;
  decision_id: number;
  state: DecisionState;
  route: Route;
  approved_at: string | null;
  redeem_until: string | null;
  slot_id: string | null;
  actor: string;
  approver: { id: number; name: string } | null;
  limits: DecisionLimits;
  reason_code: ReasonCode | null;
  user_message: string | null;
};

export type Attempt = {
  attempt_id: string;
  local_id: string;
  request_id: number;
  decision_id: number;
  slot_id: string;
  route: Route;
  manifest_version: number;
  manifest_digest: string;
  requester: { sid: string; name: string; logon_id: string; session_id: number };
  state: AttemptState;
  created_at: string;
  expires_at: string;
  intent_id: string | null;
  native: { prompt_id: string; evidence_class: EvidenceClass; host: HostFacts } | null;
};

export type AccessCheck = { check: string; result: "pass" | "fail" | "not_applicable" | "unknown"; detail: string | null };

export type DisposalStep = { step: string; result: "done" | "pending" | "failed"; attempts: number; detail: string | null };

export type ExchangeReport = {
  state: ExchangeState;
  prepared_at: string | null;
  released_at: string | null;
  authenticated_at: string | null;
  started_at: string | null;
  credential_closed_at: string | null;
  reason_code: ReasonCode | null;
};

export type WorkloadReport = {
  state: WorkloadState;
  first_process: { pid: number; image: string; created_at: string; matches: boolean | null; sha256?: string | null } | null;
  ended_at: string | null;
  untracked: { pid: number; image: string }[];
};

/** The lease record as the broker reports it (D25): access closure and disposal apart. */
export type LeaseRecord = {
  lease_id: string;
  grant_id: string | null;
  local_id: string | null;
  attempt_id: string | null;
  route: Route;
  kind: LeaseKindV2;
  state: LeaseStateV2;
  started_at: string;
  deadline: string;
  account: { sid: string; name: string; state: string; profile: string } | null;
  logon_id: string | null;
  process: { pid: number; image: string; created_at: string | null } | null;
  children: { pid: number; image: string }[];
  parent_lease: string | null;
  technician: string | null;
  access: { checks: AccessCheck[]; closed_at: string | null };
  disposal: { state: DisposalState; steps: DisposalStep[]; updated_at: string };
  exchange: ExchangeReport | null;
  workload: WorkloadReport | null;
  no_record: boolean;
  details: string[];
};

// ---------------------------------------------------------------- capability matrix (D26, section 12)

export type RouteState = "certified" | "handoff" | "unsupported" | "off";

export type RouteReport = {
  state: RouteState;
  adapter_rev: number;
  reason: string | null;
  identity: Identity;
  observation: "path" | "name_publisher" | "none" | null;
  continuation: "user_yes" | "auto" | null;
  /** Native route only: whether automatic rules may approve a prompt here; "off" until reruns R1 and R2 (D28). */
  auto_rules: AutoRules | null;
  /** Native route only, where it is certified: false (or left out) until the acceptance tests ran on that Windows release. */
  acceptance_tested?: boolean | null;
};

/** An unknown value reads as "off". */
export type AutoRules = "on" | "off";

/**
 * Server-derived, per route, in `GET /jit/capabilities` and on the device record: whether automatic rules can approve
 * on this route and device now. `reason` when not: the route's own reason, `native_auto_rules_off`, or
 * `not_applicable` (technician_login).
 */
export type RouteAutomatic = { available: boolean; reason: string | null };

/** A route as `GET /jit/capabilities` lists it per device. */
export type CapabilityRouteSummary = {
  state: RouteState;
  reason: string | null;
  adapter_rev: number;
  auto_rules: AutoRules | null;
  automatic: RouteAutomatic;
  acceptance_tested?: boolean | null;
};

export type SurfaceRow = {
  surface: string;
  route: Route | null;
  detected: "explicit" | "prompt_only" | "no";
  evidence: "file" | "observed" | "none";
  exact_binding: boolean;
  broker_launch: boolean;
  native_continuation: boolean;
  execution_prevention: boolean;
  closure_verified: boolean;
  alternative: string | null;
};

export type Capabilities = {
  v: number;
  matrix_rev: string;
  os: { build: string; feature_release: string | null; product_type: string; arch: string };
  security: {
    admin_protection: boolean;
    uac: { enabled: boolean; user_prompt: string; secure_desktop: boolean; enumerate_admins: boolean };
    app_control: string;
    applocker: string;
    credential_guard: boolean | null;
    lsa_protection: boolean | null;
    hvci: boolean | null;
    join: string;
    /** unverified: how many of third_party are not validly signed, or can be changed by someone other than an administrator. */
    credential_providers: { third_party: number; unverified?: number; filters: number };
    logon_rights: { temp_account_interactive: string; smartcard_required: boolean };
  };
  providers: {
    scan: { engine: string; on_demand: boolean };
    enforcement: { profile: string; rev: number; strict: boolean };
  };
  routes: Record<Route, RouteReport>;
  surfaces: SurfaceRow[];
  is_vm: boolean;
  offline: boolean;
};

/** A route turned off for a range of Windows builds, whatever devices report. */
export type RouteOverride = { route: Route; min_build: string | null; max_build: string | null; reason: string | null };

// ---------------------------------------------------------------- rules (D28, D29)

/**
 * Additions to a rule's `match` (api.ts `Rule["match"]`). `path` is the file's exact full path (`C:\...`):
 * the server normalizes it on save and refuses patterns, relative paths, and `.` or `..` components; it is compared
 * ignoring case. null does not constrain. Only rules that can approve take it, and an automatic rule that covers
 * `native_uac` must set it (gate review H24). It narrows a rule; it never matches alone.
 */
export type RuleMatchV2 = { path: string | null };

// ---------------------------------------------------------------- reason codes (section 7)

/**
 * Every reason code in contract order. cleanup_pending is retired: never sent, kept while the server's list has it.
 * The same list is ReasonCodes in the server's wire package and REASON_CODES in the broker's jit-common ui.rs.
 */
export const REASON_CODES = [
  "policy_denied",
  "malware_detected",
  "stale_evidence",
  "scan_unavailable",
  "authentication_required",
  "outside_technician_scope",
  "changed_artifact",
  "changed_session",
  "expired_grant",
  "already_consumed",
  "enforcement_unavailable",
  "connectivity_required",
  "launch_failed",
  "cleanup_pending",
  "rate_limited",
  "cooldown",
  "unsupported_artifact",
  "halted",
  "journal_unavailable",
  "bad_request",
  "stale_attempt",
  "unsupported_route",
  "execution_unconfirmed",
  "access_closure_unverified",
  "disposal_pending",
  "scan_pending",
  "approval_expired",
  "update_required",
  "consumer_unverified",
  "program_unidentified",
  "evidence_changed",
  "prompt_closed",
  "native_wait_expired",
  "credential_unused",
  "sign_in_failed",
  "native_mismatch",
  "credential_dropped",
  "sign_in_unobserved",
  "program_unexamined",
  "native_route_held",
  "grant_reused",
  "techmode_ended",
  "device_client_changed",
  "internal",
] as const;
export type ReasonCode = (typeof REASON_CODES)[number];

/** Reads a reason code from the server; an unknown one reads as "internal", as on the broker. */
export function asReasonCode(code: string | null | undefined): ReasonCode | null {
  if (code == null) return null;
  return (REASON_CODES as readonly string[]).includes(code) ? (code as ReasonCode) : "internal";
}
