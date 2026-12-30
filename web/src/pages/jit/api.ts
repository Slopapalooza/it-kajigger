// JIT admin ("Admin access") REST API: every type and every path the pages use, in one place, so changes to the
// server's shapes stay in this file. The server's reference is docs/api/jit.md (server branch); the build contract is
// docs/jit-admin.md sections 8 and 10.

import { api, ApiError, type List, type Query } from "@/lib/api";
import type {
  AccessCheck, AttemptState, Capabilities, DecisionLimits, DecisionState, DisposalState, DisposalStep, EvidenceClass, ExchangeReport,
  CapabilityRouteSummary, Continuation, NativeRequestRecord, NextAction, Route, RouteOverride, RouteState, WorkloadReport,
} from "./contract";

// ---------------------------------------------------------------- permissions (contract D17)

export const PERM = {
  view: "jit.view",
  approve: "jit.approve",
  technician: "jit.technician",
  policy: "jit.policy",
  publish: "jit.publish",
  security: "jit.security",
} as const;

// ---------------------------------------------------------------- shared values

/** Request states (contract section 7). */
export type RequestState =
  | "captured" | "evaluating" | "awaiting_approval" | "awaiting_confirmation" | "denied" | "canceled" | "expired" | "superseded"
  /** A decision exists; execution states are on attempts and leases (D23). */
  | "approved"
  /** The server took the authorization back (halt, key change, block, suspension, or a device decision it withdrew). */
  | "revoked";

export type RequestKind = "app" | "task" | "techmode" | "techmode_launch";

/** Lease states (D25): access_closed is final, closure_unverified needs a technician. */
export type LeaseState = "starting" | "active" | "closing" | "access_closed" | "closure_unverified";

/** Lease fields (D25, section 4.3): access closure and disposal apart, and for the native route the exchange. */
export type LeaseFields = {
  route?: Route | null;
  /**
   * Native leases only (WS1 29bbe30; null on other routes): nothing was compared with the program Windows started,
   * because the prompt's kind is not program, its request has no opened file, or native.first_process_not_compared
   * names this lease. The server's word decides the "Nothing was compared" flag; the page infers only when it is absent.
   */
  nothing_compared?: boolean | null;
  access?: { checks: AccessCheck[]; closed_at: string | null } | null;
  disposal?: { state: DisposalState; steps: DisposalStep[]; updated_at: string } | null;
  exchange?: ExchangeReport | null;
  workload?: WorkloadReport | null;
  /** The device closed it saying it had no record of the lease (journal lost): its closure is not verified. */
  no_record?: boolean | null;
};

export type ScopeType = "global" | "client" | "folder" | "device";

/** The evaluated action (and rule actions). */
export type RuleAction = "deny" | "support_approval" | "user_confirm" | "auto_approve" | "security_review";

// ---------------------------------------------------------------- summary

export type Summary = {
  /** Leases whose access closure is not verified (an access incident), and disposals not finished. */
  closure_unverified: number;
  disposal_open: number;
  awaiting_approval: number;
  awaiting_security_review: number;
  active_leases: number;
  key_changes: number;
  /** Devices whose broker has not acknowledged the latest policy revision. */
  policy_unacknowledged: number;
  global_halt: boolean;
  /** The devices with a changed broker key (at most 100). */
  key_change_devices?: { device_id: number; device_name: string; client_id: number; client_name: string; pending_since?: string | null }[];
};

// ---------------------------------------------------------------- requests

/** Queue row (`GET /jit/requests`). Known `flags` are listed in shared.tsx (`FLAGS`); unknown ones still show. */
export type RequestRow = {
  id: number;
  client_id: number;
  client_name: string;
  device_id: number;
  device_name: string;
  device_online: boolean | null;
  requester_name: string;
  requester_sid: string;
  kind: RequestKind;
  display_name: string;
  state: RequestState;
  version: number;
  /** How many times the user asked (the broker joins identical requests); also the sort key. */
  ask_count: number;
  created_at: string;
  last_seen_at: string;
  expires_at: string | null;
  claimed_by: string | null;
  claimed_by_id: number | null;
  flags: string[];
  reason_code: string | null;
  needs_security: boolean;
  /** Approving needs jit.security because the prompt's command line is cut or redacted for other technicians (WS1 0f61602; missing reads as false). */
  approve_needs_security?: boolean | null;
  sha256: string | null;
  item_id: string | null;
  evaluation: RuleAction | null;
  route?: Route | null;
  decision_state?: DecisionState | null;
  redeem_until?: string | null;
  next_action?: NextAction | null;
  evidence_class?: EvidenceClass | null;
};

/** Evidence (contract section 5.1). Every text field from the file is untrusted. */
export type Evidence = {
  path_requested?: string | null;
  path_resolved?: string | null;
  path_final?: string | null;
  file_id?: { volume_serial: string; file_id: string } | null;
  size?: number | null;
  sha256?: string | null;
  // owner_allowance: `protected` holds only through the trusted-owner allowance (D28).
  location?: { protected: boolean; staged: boolean; reasons: string[]; owner_allowance?: boolean } | null;
  signature?: {
    state: "trusted" | "untrusted_root" | "unsigned" | "invalid" | "error";
    subject?: string | null; thumbprint?: string | null; issuer?: string | null; timestamp?: string | null;
    /**
     * From the local certificate cache, read from the signer's and the timestamp's chains. Automatic
     * approval that rests on the publisher needs `good`; absent counts as not confirmed.
     */
    revocation?: "good" | "revoked" | "not_checked" | "offline" | null;
    source?: "embedded" | "catalog" | null;
  } | null;
  version?: {
    product_name?: string | null; company_name?: string | null; original_filename?: string | null;
    file_version?: string | null; description?: string | null;
  } | null;
  origin?: { zone_id?: number | null; host_url?: string | null; referrer_url?: string | null } | null;
  scan?: {
    engine: "defender" | "none";
    result: "no_detection" | "detected" | "unavailable" | "timeout" | "error";
    threat?: string | null; engine_version?: string | null; signatures_version?: string | null; at?: string | null;
  } | null;
  posture?: { defender_active?: boolean | null; realtime?: boolean | null; quarantined?: boolean | null } | null;
  /** Hash reputation (contract section 10). Separate from `scan` and `signature`; never merged with them. */
  reputation?: Reputation | null;
  /** `exact` is present only for jit.security; `exact_hidden` is true when the server removed it. */
  arguments?: {
    exact?: string | null; display?: string | null; exact_hidden?: boolean;
    /** How many values the broker hid because they looked like secrets. */
    redacted?: number | null;
    /** Whether the broker shortened the argument text, and its full length. */
    truncated?: boolean | null; exact_length?: number | null;
  } | null;
  working_dir?: string | null;
  file_type?: "exe" | "msi" | null;
  collected_at?: string | null;
};

/** VirusTotal hash reputation (contract section 10). */
export type Reputation = {
  source: "virustotal";
  state: "not_configured" | "pending" | "found" | "not_found" | "unavailable";
  /** Why it is unavailable: rate_limited, invalid_key, timeout, error, not_looked_up. */
  reason?: string | null;
  malicious?: number | null;
  suspicious?: number | null;
  harmless?: number | null;
  undetected?: number | null;
  last_analysis_at?: string | null;
  fetched_at?: string | null;
  /** Ignored by the UI: the link is built from the digest itself. */
  link?: string | null;
};

/** Administration > Settings > VirusTotal (`GET /jit/virustotal`). The key itself is never returned. */
export type VirusTotalSettings = {
  enabled: boolean;
  has_api_key: boolean;
  tier: "public" | "premium";
  per_minute: number;
  per_day: number;
  deny_at_malicious: number;
  review_at_malicious: number;
  review_at_suspicious: number;
  revoke_on_detection: boolean;
  deny_on_reputation_unavailable: boolean;
  usage?: { today?: number | null; minute?: number | null; last_error?: string | null; last_error_at?: string | null; key_invalid?: boolean | null } | null;
};

/** `PUT /jit/virustotal`: the settings plus `api_key` (replaces the key) or `clear_api_key`. */
export type VirusTotalUpdate = Omit<VirusTotalSettings, "has_api_key" | "usage"> & { api_key?: string; clear_api_key?: boolean };

/**
 * One step of the decision trace, in evaluation order. `step`: identity, halt, hard_deny, guardrail, exception, rule,
 * default, result. `subject`: a rule as `r-<id>@<revision>`, a blocklist entry `bl-<id>`, an emergency block `bd-<id>`,
 * or a guardrail name. `result`: pass, deny, match, no_match, skipped, waived, conflict, downgraded, info, or (for the
 * last step) the action.
 */
export type TraceEntry = { step: string; subject?: string | null; result: string; detail?: string | null };

export type Decision = {
  id: number;
  kind?: string | null;
  actor_type: "technician" | "rule" | "system" | string;
  user_id?: number | null;
  user_name?: string | null;
  action: string;
  rule_id?: number | null;
  rule_revision?: number | null;
  minutes?: number | null;
  request_version?: number | null;
  user_note?: string | null;
  internal_note?: string | null;
  grant_state?: "issued" | "refused" | "none" | null;
  grant_refusal?: string | null;
  created_at: string;
  /** A decision holds one slot and is redeemable until redeem_until. */
  state?: DecisionState | null;
  redeem_until?: string | null;
  slot_id?: string | null;
  route?: Route | null;
  limits?: DecisionLimits | null;
  /** What the approver was told about continuation (native route). */
  continuation?: Continuation | null;
};

/** One Run now or native attempt that tried to use a decision. */
export type RequestAttempt = {
  attempt_id: string;
  decision_id: number | null;
  route: Route;
  state: AttemptState;
  manifest_digest?: string | null;
  intent_id?: string | null;
  grant_id?: string | null;
  lease_uid?: string | null;
  reason_code?: string | null;
  created_at: string;
  expires_at?: string | null;
};

export type GrantSummary = {
  id: string;
  decision_id?: number | null;
  type: string;
  state: "issued" | "redeemed" | "expired" | "revoked" | string;
  execution_seconds?: number | null;
  redeem_by: string;
  redeemed_at?: string | null;
  lease_uid?: string | null;
  created_at: string;
  attempt_id?: string | null;
  slot_id?: string | null;
  route?: Route | null;
};

/** A JIT event (`body` as in `/jit/audit`). */
export type JitEvent = { id: number; device_id?: number | null; seq?: number | null; kind: string; body?: AuditBody | null; created_at: string };

export type RequestLease = {
  id: number;
  lease_uid?: string | null;
  kind?: string | null;
  state: LeaseState;
  started_at?: string | null;
  deadline?: string | null;
  account?: { sid?: string | null; name?: string | null; state?: string | null } | null;
  revoke_requested_at?: string | null;
  presence_lost_at?: string | null;
} & LeaseFields;

/** The full record. `attempts` is the record's list of attempts; the ask count is `ask_count`. */
export type RequestDetail = RequestRow & {
  attempts?: RequestAttempt[] | null;
  local_id?: string | null;
  logon_id?: string | null;
  session_id?: number | null;
  manifest_digest?: string | null;
  params?: Record<string, unknown> | null;
  /** The user's justification (untrusted). */
  reason?: string | null;
  /** The ticket number the user typed (untrusted). */
  ticket_ref?: string | null;
  ticket_id?: number | null;
  ticket_number?: number | string | null;
  ticket_subject?: string | null;
  evidence?: Evidence | null;
  trace?: TraceEntry[];
  eval_result?: {
    action?: RuleAction | null; reason_code?: string | null; user_message?: string | null; rule_id?: number | null;
    rule_revision?: number | null; max_seconds?: number | null; child_policy?: string | null; required_enforcement?: string | null;
    flags?: string[] | null;
    /** What an approver must be told before approving (what was not checked, how far an approval reaches). */
    notices?: string[] | null;
  } | null;
  local_decision?: { action: string; rule_id: string; rule_revision: number } | null;
  user_message?: string | null;
  decision_id?: number | null;
  cooldown_until?: string | null;
  linked_from?: number | null;
  updated_at?: string | null;
  device_serial?: string | null;
  device_folder_id?: number | null;
  /** Null at the client root. */
  device_folder_name?: string | null;
  /** Where the request came from (REQUEST_SOURCES): a native request is elevation_provider. */
  source?: string | null;
  decisions?: Decision[];
  grants?: GrantSummary[];
  leases?: RequestLease[];
  events?: JitEvent[];
  /** Native route: what the prompt showed, the host facts, and the evidence class (untrusted text throughout). */
  native?: NativeRequestRecord | null;
};

export const attemptList = (r: { attempts?: RequestAttempt[] | null }): RequestAttempt[] => (Array.isArray(r.attempts) ? r.attempts : []);

export type DecideBody = {
  version: number;
  action: "approve" | "deny" | "needs_info";
  user_note: string;
  internal_note: string;
  minutes: number | null;
  ticket_id: number | null;
  idempotency_key: string;
  /**
   * Native route, unidentified prompt (any class reason, details_not_read included): the technician acknowledged that
   * nothing identifies the program, how far the approval reaches, and what is unknown (delegation item 107).
   */
  acknowledge_unidentified?: boolean;
  /**
   * Native route (rerun ruling of 2026-12-08, section 3): Windows showed no verified publisher, or (delegation item
   * 88) the observer did not read the prompt's verified-publisher marker. The name the web proposed, adopted for WS1
   * and the contract.
   */
  acknowledge_no_verified_publisher?: boolean;
  /** Native route, class reason publisher_inconsistent. Adopted for WS1 and the contract. */
  acknowledge_publisher_inconsistent?: boolean;
  /**
   * Native route: the `continuation_if_approved` the dialog showed. The grant says `auto` only when this and the
   * current value are both `auto`; a missing value counts as `user_yes`.
   */
  continuation?: Continuation;
};

export type DecideResult = {
  request?: RequestRow; decision_id?: number; grant_state?: "issued" | "refused" | "none"; grant_refusal?: string | null;
  decision?: { state: DecisionState; redeem_until: string | null; slot_id: string | null; route: Route } | null;
  continuation?: Continuation | null;
};

// ---------------------------------------------------------------- leases

export type Lease = {
  id: number;
  lease_uid?: string | null;
  client_id: number;
  client_name?: string | null;
  device_id: number;
  device_name?: string | null;
  /** app | task | login | techmode */
  kind?: string | null;
  state: LeaseState;
  started_at?: string | null;
  deadline?: string | null;
  account?: { sid?: string | null; name?: string | null; state?: string | null } | null;
  request_id?: number | null;
  display_name?: string | null;
  requester_name?: string | null;
  technician_id?: number | null;
  technician_name?: string | null;
  techmode_id?: number | null;
  grant_id?: string | null;
  revoke_requested_at?: string | null;
  presence_lost_at?: string | null;
  renewed_seconds?: number | null;
  /**
   * The latest deadline a renewal may set: when the lease started (for Technician Mode, when that started) plus the
   * maximum it may last (the client's limit for its kind, and for elevated work never more than the original decision
   * allowed). Asked of the server (WS1); until it sends it, the Renew dialog leaves that check to the server's refusal.
   */
  renew_max_deadline?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  device_online?: boolean | null;
  /** When the device first reported the lease closed. */
  closed_at?: string | null;
} & LeaseFields;

export type LeaseDetail = Lease & {
  process?: { pid?: number | null; image?: string | null; created_at?: string | null } | null;
  children?: { pid?: number | null; image?: string | null; created_at?: string | null }[] | null;
  revoke_reason?: string | null;
  local_id?: string | null;
  session_id?: number | null;
  temp_account?: { sid?: string | null; name?: string | null; state?: string | null; updated_at?: string | null }[] | null;
  grants?: GrantSummary[] | null;
  /** The lease's own events and its request's. */
  events?: JitEvent[] | null;
};

/** A Technician Mode lease (`techmode[]` on a device, `lease` from starting one). `items` are catalog item ids. */
export type TechmodeLease = {
  id: number;
  lease_uid?: string | null;
  client_id: number;
  device_id: number;
  technician_id?: number | null;
  technician_name?: string | null;
  request_id?: number | null;
  items: string[];
  convenience: boolean;
  state: "starting" | "active" | "ended";
  started_at?: string | null;
  deadline?: string | null;
  max_deadline?: string | null;
  presence_lost_at?: string | null;
  ended_at?: string | null;
  end_reason?: string | null;
};

/** The answer of revoke and renew. */
export type GrantAnswer = {
  grant_state?: "issued" | "refused" | "none"; grant_refusal?: string | null; note?: string | null;
  /** Renewals: the deadline asked for; the lease's deadline changes when the device reports it applied it. */
  requested_deadline?: string | null;
};

// ---------------------------------------------------------------- rules

export type RuleState = "draft" | "in_review" | "published" | "archived";

/** A rule's content (design 8.4), as stored in a revision's `body`. */
export type Rule = {
  id?: number | null;
  revision?: number;
  client_id?: number | null;
  name: string;
  purpose: string;
  owner_id: number | null;
  scope_type: ScopeType;
  scope_id: number | null;
  kind: "app" | "task" | "techmode_launch";
  match: {
    sha256: string[];
    signer_subject: string[];
    signer_thumbprint: string[];
    item_ids: string[];
    /** null matches any arguments, "" only none. */
    arguments_exact: string | null;
    /**
     * RuleMatchV2: the file's exact full path, compared ignoring case after the server normalizes it;
     * null does not constrain. Required for an automatic rule that covers native_uac; refused on deny and security_review.
     */
    path?: string | null;
  };
  requester_sids: string[];
  privilege_mode: "elevated_app" | "task";
  action: RuleAction;
  child_policy: "none" | "each_needs_rule" | "manifest";
  require_scan: boolean;
  require_strict_descendants: boolean;
  offline: boolean;
  max_seconds: number;
  persistence: "none" | "allowed";
  effective_from: string | null;
  effective_until: string | null;
  review_date: string | null;
  overrides_rule_id: number | null;
  rollout_ring: string;
  user_message: string;
  /**
   * The routes the rule covers (D29); an empty or absent list covers none. native_uac is only ever added by an
   * editor.
   */
  routes?: Route[];
};

export type RuleRevision = {
  revision: number;
  state: string;
  scope_type?: ScopeType;
  scope_id?: number | null;
  action?: RuleAction;
  kind?: string;
  body?: Rule;
  author_id?: number | null;
  author_name?: string | null;
  submitted_at?: string | null;
  approved_by?: number | null;
  approved_by_name?: string | null;
  approved_at?: string | null;
  published_by?: number | null;
  published_by_name?: string | null;
  published_at?: string | null;
  created_at: string;
};

/** Rule row (`GET /jit/rules`); `body` is the working revision's Rule. */
export type RuleRow = {
  id: number;
  client_id: number | null;
  client_name: string | null;
  name: string;
  state: RuleState;
  revision: number;
  published_revision: number | null;
  revision_state: "draft" | "in_review" | "approved" | "published" | "superseded";
  scope_type: ScopeType;
  scope_id: number | null;
  /** "All clients", or the client, folder, or device name. */
  scope_name?: string | null;
  action: RuleAction;
  kind: Rule["kind"];
  body: Rule;
  author_id: number | null;
  author_name: string | null;
  submitted_at: string | null;
  approved_by: number | null;
  approved_by_name: string | null;
  approved_at: string | null;
  published_at: string | null;
  created_at: string;
  updated_at: string;
  source_request_id?: number | null;
  /**
   * A rule drafted from a request is a pilot until this time. Only the server sets it (never in `body`)
   * and clears it when a later revision is published.
   */
  pilot_until?: string | null;
  /** When the pilot ended without a later approved revision (event `rule.pilot_expired`). */
  pilot_expired_at?: string | null;
  /** The routes the working revision covers (also in `body.routes`). */
  routes?: Route[];
  /**
   * UI extension (not in docs/api/jit.md yet): a published rule naming catalog items whose content changed since it
   * was approved; such a rule is out of force until a revision is approved and published against the new content.
   */
  items_changed?: boolean | null;
};

/** `GET /jit/rules/{id}` and every rule step. */
export type RuleDetail = RuleRow & {
  revisions?: RuleRevision[];
  needs_second_person?: boolean;
  /** Hash of the working revision's content; approve and publish send it so a reviewer approves what they saw (D21). */
  content_hash?: string | null;
  /** Everyone who edited a revision since the last publication; none of them may approve it. */
  editor_ids?: number[] | null;
  /** The request a rule was created from ("Create rule from this request"); null when absent or not visible to you. */
  source_request?: SourceRequest | null;
  /**
   * The content of every catalog item the rule names, as the review hash covers it (kind, adapter, allowed, client,
   * and Technician Mode only), so a reviewer approves what the items do, not their titles. Filtered by client like the
   * rule itself.
   */
  named_items?: NamedItem[] | null;
  /** Items the working revision names that no longer exist: the rule must be edited before approval. */
  missing_item_ids?: string[] | null;
};

export type NamedItem = {
  /** The catalog item ID the rule's match names (match.item_ids). */
  id: string | number;
  title: string;
  kind: "task" | "app";
  adapter?: string | null;
  category?: string | null;
  client_id: number | null;
  client_name?: string | null;
  techmode_only: boolean;
  allowed?: Record<string, unknown> | null;
  revision?: number | null;
  updated_at?: string | null;
  content_hash?: string | null;
  /** True when the item changed after this rule revision was approved. */
  changed_since_approval?: boolean | null;
};

export type SourceRequest = { id: number; requester_sid: string; requester_name: string; device_id: number; device_name: string; client_id: number };

export type Simulation = {
  rule?: Rule;
  devices: { id: number; name: string; client_id: number; client_name?: string | null; folder_id?: number | null; jit_registered?: boolean }[];
  device_count: number;
  requests: {
    request_id: number;
    device_id: number;
    client_id: number;
    display_name: string;
    state: string;
    created_at: string;
    original_result: string;
    effective_result: string;
    reason_code?: string | null;
    changed: boolean;
    trace?: TraceEntry[];
  }[];
  request_count: number;
  changed_count: number;
  needs_second_person?: boolean;
  /** Whether the rule goes into device policy bundles (decided on the device as well). */
  in_bundle?: boolean;
};

// ---------------------------------------------------------------- catalog, blocklist, exceptions

/**
 * Catalog item. `allowed` holds the fixed parameters: `service.restart` `{services}`; `software.install` `{sha256,
 * file_type, arguments, source_url?, display_name?}`; app items `{sha256, arguments, display_name?, path?}`.
 */
export type CatalogItem = {
  id: number;
  item_id: string;
  client_id: number | null;
  client_name?: string | null;
  kind: "task" | "app";
  title: string;
  adapter?: string | null;
  allowed?: Record<string, unknown> | null;
  auto: boolean;
  techmode_only: boolean;
  enabled: boolean;
  revision?: number;
  created_by?: number | null;
  created_at?: string | null;
  updated_at?: string | null;
  /** With include_global: whether the row is for every client or this client. */
  scope?: "global" | "client";
  /** Fixed by kind and adapter (docs/jit-admin.md section 6): applications, software, settings, tasks, diagnostics. */
  category?: string | null;
};

export type CatalogBody = Pick<CatalogItem, "client_id" | "kind" | "title" | "adapter" | "allowed" | "auto" | "techmode_only" | "enabled">;

export const ADAPTERS = [
  "service.restart", "print.clear_queue", "print.restart_spooler", "network.flush_dns", "network.renew_dhcp",
  "software.install", "diagnostics.collect", "network.set_dns",
] as const;

/** Blocklist `match`: exact digests, or the original file name together with the signer subject's SHA-256. */
export type BlockMatch = { sha256?: string[]; original_filename?: string[]; signer_subject_sha256?: string[] };

export type BlockEntry = {
  id: number;
  revision: number;
  category: string;
  match: BlockMatch;
  user_message?: string | null;
  note?: string | null;
  /** A seeded entry nobody reviewed yet. */
  placeholder?: boolean;
  enabled: boolean;
};

export type BlockEntryBody = { category: string; match: BlockMatch; user_message: string; note: string; enabled: boolean };

export type BlockProfile = {
  id: number;
  client_id: number | null;
  client_name?: string | null;
  name: string;
  description?: string | null;
  enforcement: "deny_elevation";
  enabled: boolean;
  builtin?: boolean;
  scope?: "global" | "client";
  entries: BlockEntry[];
};

export type BlockProfileBody = { client_id: number | null; name: string; description: string; enabled: boolean };

export type BlockedDigest = { id: number; client_id: number | null; sha256: string; reason?: string | null; created_by?: number | null; created_by_name?: string | null; created_at: string; scope?: "global" | "client" };

export type Blocklist = List<BlockProfile> & { blocked_digests?: BlockedDigest[]; note?: string | null };

export type ExceptionRestriction = "require_scan" | "deny_unsigned_auto" | "deny_on_scan_unavailable" | "reputation_malicious";

export type JitException = {
  id: number;
  scope_type: ScopeType;
  scope_id: number | null;
  client_id: number | null;
  client_name?: string | null;
  /** Folder or device name, for those scopes. */
  scope_name?: string | null;
  restriction: ExceptionRestriction | string;
  sha256: string[] | null;
  justification: string;
  owner_id?: number | null;
  owner_name?: string | null;
  created_by?: number | null;
  expires_at: string;
  revoked_at?: string | null;
  created_at: string;
  active: boolean;
};

export type ExceptionBody = {
  scope_type: ScopeType;
  scope_id: number | null;
  restriction: ExceptionRestriction;
  sha256: string[];
  justification: string;
  owner_id: number | null;
  expires_at: string;
};

// ---------------------------------------------------------------- settings, guardrails

/** Settings keys (one flat object per level; a level holds only the keys it sets). */
export type JitSettings = {
  pending_lifetime_s: number; redeem_s: number; qr_challenge_s: number; qr_logon_s: number;
  app_max_s: number; techmode_default_s: number; techmode_max_s: number; login_default_s: number; login_max_s: number;
  inactivity_s: number; denial_cooldown_s: number; closure_grace_s: number; warn_before_s: number[];
  qr_login: boolean; techmode: boolean; techmode_hotkey: string; request_rate_per_hour: number;
  offline_max_policy_age_s: number; offline_max_lease_s: number;
  evidence_max_age_s: number; techmode_convenience_ok: boolean; notify_new_requests: boolean;
  company_name: string; support_phone: string; support_email: string; request_text: string; denied_text: string; approved_text: string;
} & NativeSettings;

/** Settings added by design v2 (section 7.2). Optional until the server returns them. */
export type NativeSettings = {
  attempt_grant_s?: number; native_wait_s?: number; native_auth_s?: number; native_quiet_s?: number;
  native_unidentified?: "deny" | "technician"; native_displayed?: "technician" | "deny"; native_auto_continue?: "off" | "on";
  native_other_providers?: boolean;
  presence_loss_close_techmode_s?: number; presence_loss_close_login_s?: number; pilot_rule_days?: number;
  /**
   * Routes turned off for a range of Windows builds. Global and client lists add up: a client can add one, never
   * remove a global one; removing one is administrator-only.
   */
  route_overrides?: RouteOverride[];
};

export type SettingLimit = { min: number; max: number; stricter?: "lower" | "higher" | null };

/** `GET /jit/settings[?client_id]`. */
export type SettingsDoc = {
  global: Partial<JitSettings>;
  client?: Partial<JitSettings> | null;
  effective: JitSettings;
  defaults: JitSettings;
  limits: Record<string, SettingLimit>;
};

export type Guardrails = {
  require_scan: boolean; deny_on_scan_unavailable: boolean; deny_unsigned_auto: boolean;
  require_strict_descendants: boolean; offline_allow_vm: boolean;
};

export type GuardrailRow = {
  id: number; scope_type: ScopeType; scope_id: number | null; client_id: number | null; client_name?: string | null; scope_name?: string | null;
  guardrails: Partial<Guardrails>; updated_by?: number | string | null; updated_at?: string | null;
};

export type GuardrailsDoc = List<GuardrailRow> & { defaults: Guardrails; effective?: Guardrails };

// ---------------------------------------------------------------- devices

export type DeviceJit = {
  device_id: number;
  client_id: number;
  device_name: string;
  registered: boolean;
  key_id?: string | null;
  /** `retired`: the module retired its key before it was removed, because the device's policy turned admin access off. */
  key_state?: "approved" | "changed_pending" | "revoked" | "retired" | null;
  pending_key_id?: string | null;
  pending_since?: string | null;
  broker_version?: string | null;
  os?: { build?: string | null; product_type?: string | null; arch?: string | null } | null;
  /** The capability report (D26). Read it through capabilitiesOf. */
  capabilities?: Capabilities | null;
  /** False when the report could not be read: it certifies nothing (reason report_invalid). */
  capabilities_readable?: boolean | null;
  capabilities_rev?: number | null;
  /** Each route as the server acts on it, with route_overrides applied. */
  routes?: Partial<Record<Route, Partial<CapabilityRouteSummary>>> | null;
  policy_revision_sent?: number | null;
  policy_revision_acked?: number | null;
  policy_status?: string | null;
  policy_current?: boolean | null;
  /** The broker's last `state` body (contract 4.3). */
  last_state?: {
    policy_revision?: number; policy_status?: string; online?: boolean; halted?: boolean;
    clock?: { rollback_detected?: boolean } | null; supervisor?: "running" | "starting" | "stopped" | string | null;
    /** The revision of an authentic newer policy the broker refused (decision 84), or null. Until it accepts a
     * policy of at least this revision it approves nothing on its own: every request goes to a technician. */
    policy_refused_revision?: number | null;
  } | null;
  last_state_at?: string | null;
  last_envelope_at?: string | null;
  key_approved_at?: string | null;
  registered_at?: string | null;
  /** True while a retired record trusts the next new key on first use; false after a key was rejected since the retirement. */
  first_use_after_retire?: boolean | null;
  /** When the module retired its key; kept while a key that arrived with admin access off waits for approval. */
  retired_at?: string | null;
  /** Why the platform refuses elevated applications and sign-in (D18), when it does. */
  platform_refused?: string | string[] | null;
  halted: boolean;
  /** The agent's inventory section `jit` (contract 4.1), or null when the agent has not reported it. */
  module?: {
    installed: boolean; version?: string | null; broker?: "running" | "stopped" | "missing" | string | null;
    supervisor?: "running" | "stopped" | "missing" | string | null; credential_provider?: boolean | null; error?: string | null;
    /** Whether the elevation provider is registered with Windows. */
    elevation_provider?: boolean | null;
  } | null;
  module_reported_at?: string | null;
  /** The device's effective RMM policy `jit` key, or null. */
  rmm_policy?: { jit_enabled: boolean; qr_login: boolean; native_uac?: boolean } | null;
  capabilities_history?: { changed_at: string; matrix_rev?: string | null; routes?: Partial<Record<Route, { state: RouteState; reason: string | null }>> }[] | null;
  /** The module on the device is too old to register: it gets no grants until it is updated. */
  module_update_required?: boolean | null;
  /**
   * The native route's hold: no prompt on the device is approved until a technician with jit.security clears it with
   * a note (rerun ruling of 2026-12-08, "For the maintainer" item 5). `reason` is native_mismatch, or (contract item 86)
   * first_process_unseen_repeated after native_first_process_unseen twice on the device within 7 days; `image` and
   * `sha256` come only with a mismatch. Null or absent when the route is not held.
   */
  native_hold?: {
    since: string;
    reason: string;
    request_id?: number | null;
    lease_id?: string | null;
    /** What ran instead of the file the broker held. */
    image?: string | null;
    sha256?: string | null;
  } | null;
  settings: { qr_login: boolean; techmode: boolean; techmode_convenience_ok: boolean; techmode_default_minutes: number; techmode_max_minutes: number };
  leases: Lease[];
  techmode: TechmodeLease[];
  temp_accounts: { lease_uid?: string | null; sid?: string | null; name?: string | null; state?: string | null; updated_at?: string | null }[];
  /** Waiting requests: kind `techmode` (the hotkey) and `techmode_launch` (palette proposals) among them. */
  pending_requests: { id: number; kind: RequestKind; display_name?: string | null; requester_name?: string | null; state: string; version: number; created_at: string; expires_at?: string | null }[];
};

// ---------------------------------------------------------------- QR approval

export type QrChallenge = {
  challenge_id: string;
  /**
   * After approval the device moves on: account_created, credential_released, signed_in. "canceled" means the
   * device abandoned it (canceled, asked for a new code, or closed the tile); "failed" is a server-side failure
   * (five wrong codes, or the grant issuer refused).
   */
  state: "pending" | "approved" | "account_created" | "credential_released" | "signed_in" | "denied" | "expired" | "canceled" | "failed";
  client_id: number;
  client_name: string;
  device_id: number;
  device_name: string;
  hostname?: string | null;
  asset?: string | null;
  manufacturer?: string | null;
  model?: string | null;
  surface: "logon" | "unlock";
  expires_at: string;
  /** Seconds left when the server answered; used in place of expires_at so a wrong phone clock does not matter. */
  expires_in_s?: number | null;
  created_at?: string | null;
  match_code_length?: number | null;
  match_code_required?: boolean | null;
  attempts?: number | null;
  attempts_left?: number | null;
  default_minutes?: number | null;
  max_minutes?: number | null;
};

// ---------------------------------------------------------------- audit

export type AuditBody = {
  device_id?: number; seq?: number; at?: string; kind?: string; client_id?: number | null; request_id?: number | null;
  actor_type?: "technician" | "broker" | "system" | "rule" | string; actor_id?: number | null; actor_name?: string | null;
  data?: Record<string, unknown> | null;
};

export type AuditRow = {
  id: number;
  device_id: number | null;
  seq: number;
  client_id: number | null;
  request_id: number | null;
  kind: string;
  body: AuditBody | null;
  prev_hash?: string | null;
  hash?: string | null;
  created_at: string;
  device_name?: string | null;
  /** Whether the hash chain verifies up to this row for its device. */
  chain_ok: boolean | null;
};

export type AuditList = List<AuditRow> & {
  chains?: Record<string, boolean>;
  /** The last check of each device's whole chain from its first row (`full=1` runs it now); null when never run. */
  full_verification?: Record<string, { verified_at: string; ok: boolean } | null>;
};

// ---------------------------------------------------------------- signing keys

/** `GET /jit/keys` (administrators). */
export type SigningKey = {
  key_id: string;
  purpose: "policy" | "grant";
  state: "active" | "retiring" | "retired";
  replaces_key_id?: string | null;
  created_at: string;
  retired_at?: string | null;
  /** Devices whose broker still pins this key (docs/api/jit.md names it devices_pinned). */
  devices_pinned?: number | null;
  devices_pinning?: number | null;
};

// ---------------------------------------------------------------- emergency

// ---------------------------------------------------------------- capabilities (D26)

/** The device's capability report, or null when it has none or it is not a report this page can read. */
export function capabilitiesOf(d: Pick<DeviceJit, "capabilities">): Capabilities | null {
  const c = d.capabilities as Partial<Capabilities> | null | undefined;
  return c && typeof c === "object" && c.v === 2 && c.routes && typeof c.routes === "object" ? (c as Capabilities) : null;
}

export type CapabilityRow = {
  device_id: number; device_name: string; client_id: number; client_name?: string | null; matrix_rev?: string | null;
  routes: Partial<Record<Route, Partial<CapabilityRouteSummary> & { state: RouteState }>>;
  /** The module on the device is too old to register: it gets no grants until it is updated. */
  module_update_required?: boolean | null;
  updated_at?: string | null;
};

export type InactiveRule = { rule_id: number; name: string; route: Route; devices: number; reasons: string[] };

export type CapabilityList = List<CapabilityRow> & { inactive_rules?: InactiveRule[] | null };

export type EmergencyAction = "halt" | "resume" | "suspend_technician" | "resume_technician" | "block_digest";

export type EmergencyBody = {
  action: EmergencyAction;
  client_id: number | null;
  device_id: number | null;
  technician_id: number | null;
  sha256: string | null;
  reason: string;
};

// ---------------------------------------------------------------- calls

const seg = (v: number | string) => encodeURIComponent(String(v));

export const jitApi = {
  summary: (q: Query) => api.get<Summary>("/jit/summary", q),

  requestsPath: "/jit/requests",
  request: (id: number) => api.get<RequestDetail>(`/jit/requests/${seg(id)}`),
  claim: (id: number, version: number) => api.post(`/jit/requests/${seg(id)}/claim`, { version }),
  decide: (id: number, body: DecideBody) => api.post<DecideResult>(`/jit/requests/${seg(id)}/decide`, body),
  ruleDraft: (id: number) => api.post<RuleDetail>(`/jit/requests/${seg(id)}/rule-draft`),
  refreshReputation: (id: number) => api.post<{ request_id: number; reputation: Reputation }>(`/jit/requests/${seg(id)}/reputation/refresh`),

  leasesPath: "/jit/leases",
  lease: (id: number | string) => api.get<LeaseDetail>(`/jit/leases/${seg(id)}`),
  revoke: (id: number, reason: string, urgent: boolean) => api.post<GrantAnswer>(`/jit/leases/${seg(id)}/revoke`, { reason, urgent }),
  renew: (id: number, minutes: number) => api.post<GrantAnswer>(`/jit/leases/${seg(id)}/renew`, { minutes }),

  rulesPath: "/jit/rules",
  rule: (id: number) => api.get<RuleDetail>(`/jit/rules/${seg(id)}`),
  createRule: (rule: Rule) => api.post<RuleDetail>("/jit/rules", rule),
  saveRule: (id: number, rule: Rule) => api.put<RuleDetail>(`/jit/rules/${seg(id)}`, rule),
  /** Approve and publish name the revision and content hash the reviewer saw; a changed rule answers 409 stale_version. */
  ruleStep: (id: number, step: "submit" | "approve" | "publish" | "archive", seen?: { revision: number; content_hash: string | null }) =>
    api.post<RuleDetail>(`/jit/rules/${seg(id)}/${step}`, seen ?? {}),
  simulate: (rule: Rule) => api.post<Simulation>("/jit/rules/simulate", { rule }),

  guardrails: (q: Query) => api.get<GuardrailsDoc>("/jit/guardrails", q),
  saveGuardrails: (body: { scope_type: ScopeType; scope_id: number | null; guardrails: Partial<Guardrails> }) => api.put<GuardrailsDoc>("/jit/guardrails", body),
  settings: (q: Query) => api.get<SettingsDoc>("/jit/settings", q),
  saveSettings: (clientId: number | null, settings: Partial<JitSettings>) => api.put<SettingsDoc>("/jit/settings", { client_id: clientId, settings }),

  exceptionsPath: "/jit/exceptions",
  createException: (body: ExceptionBody) => api.post<{ id: number }>("/jit/exceptions", body),
  revokeException: (id: number) => api.del(`/jit/exceptions/${seg(id)}`),

  catalogPath: "/jit/catalog",
  createCatalog: (item: CatalogBody) => api.post<CatalogItem>("/jit/catalog", item),
  saveCatalog: (id: number, item: CatalogBody) => api.put<CatalogItem>(`/jit/catalog/${seg(id)}`, item),
  deleteCatalog: (id: number) => api.del(`/jit/catalog/${seg(id)}`),

  blocklist: (q: Query) => api.get<Blocklist>("/jit/blocklist", q),
  createBlockProfile: (p: BlockProfileBody) => api.post<Blocklist>("/jit/blocklist/profiles", p),
  saveBlockProfile: (id: number, p: BlockProfileBody) => api.put<Blocklist>(`/jit/blocklist/profiles/${seg(id)}`, p),
  createBlockEntry: (profileId: number, e: BlockEntryBody) => api.post<Blocklist>(`/jit/blocklist/profiles/${seg(profileId)}/entries`, e),
  saveBlockEntry: (id: number, e: BlockEntryBody) => api.put<Blocklist>(`/jit/blocklist/entries/${seg(id)}`, e),
  deleteBlockEntry: (id: number) => api.del(`/jit/blocklist/entries/${seg(id)}`),

  device: (id: number) => api.get<DeviceJit>(`/jit/devices/${seg(id)}`),
  capabilitiesPath: "/jit/capabilities",
  capabilities: (q: Query) => api.get<CapabilityList>("/jit/capabilities", q),
  approveKey: (id: number, keyId: string) => api.post<DeviceJit>(`/jit/devices/${seg(id)}/approve-key`, { key_id: keyId }),
  /** Refuses the pending key and keeps trusting the registered one. */
  rejectKey: (id: number, keyId: string) => api.post<DeviceJit>(`/jit/devices/${seg(id)}/reject-key`, { key_id: keyId }),
  revokeKey: (id: number, reason: string) => api.post<DeviceJit>(`/jit/devices/${seg(id)}/revoke-key`, { reason }),
  /** Clears the native route's hold (jit.security, note required). Endpoint adopted for WS1 and the contract. */
  clearNativeHold: (id: number, note: string) => api.post<DeviceJit>(`/jit/devices/${seg(id)}/native-hold/clear`, { note }),
  startTechmode: (id: number, body: { minutes: number; request_id: number | null; items: string[]; convenience: boolean }) =>
    api.post<{ lease: TechmodeLease; grant_state: string; grant_refusal: string | null }>(`/jit/devices/${seg(id)}/techmode`, body),
  /** `techmodeId` is the Technician Mode lease's numeric `id`. */
  /** `params` for task items: one value chosen from the item's list (`service`, `printer`, or `adapter`). */
  techmodeLaunch: (techmodeId: number, body: { item_id: string; params?: Record<string, string> } | { request_id: number }) =>
    api.post<GrantAnswer & { decision_id?: number }>(`/jit/techmode/${seg(techmodeId)}/launch`, body),

  qr: (challengeId: string) => api.get<QrChallenge>(`/jit/qr/${seg(challengeId)}`),
  qrApprove: (challengeId: string, matchCode: string, minutes: number) =>
    api.post<{ challenge_id: string; state: string; grant_state?: string; grant_refusal?: string | null }>(`/jit/qr/${seg(challengeId)}/approve`, { match_code: matchCode, minutes }),
  qrDeny: (challengeId: string) => api.post<{ challenge_id: string; state: string }>(`/jit/qr/${seg(challengeId)}/deny`),

  emergency: (body: EmergencyBody) => api.post("/jit/emergency", body),

  virustotal: () => api.get<VirusTotalSettings>("/jit/virustotal"),
  saveVirustotal: (body: VirusTotalUpdate) => api.put<VirusTotalSettings>("/jit/virustotal", body),
  testVirustotal: () => api.post<{ ok: boolean; message: string }>("/jit/virustotal/test"),
  reputation: (sha256: string) => api.get<Reputation>(`/jit/reputation/${seg(sha256)}`),

  auditList: (q: Query) => api.get<AuditList>("/jit/audit", q),

  keys: () => api.get<List<SigningKey>>("/jit/keys"),
  rotateKey: (purpose: SigningKey["purpose"]) => api.post<{ purpose: string; old_key_id: string; new_key_id: string; sent: number }>("/jit/keys/rotate", { purpose }),
  retireKey: (keyId: string) => api.post<{ key_id: string; purpose: string; devices_revoked: number }>(`/jit/keys/${seg(keyId)}/retire`),
};

/**
 * A list query for one client that also returns the global rows (catalog items and blocklist profiles for every
 * client): a client's view must still show what applies to it from above.
 */
export function withGlobal(q: Query): Query {
  return q.client_id ? { ...q, include_global: 1 } : q;
}

/** Query keys start with "jit" so `useInvalidate()("jit")` refreshes every JIT view; lists use the shared "list" key. */
export const jitKey = (...parts: unknown[]) => ["jit", ...parts];

/**
 * A random key so a decision sent twice (a double click, a retry after a network error) is applied once. Built
 * from getRandomValues because crypto.randomUUID exists only on https pages and localhost, and a server reached
 * over plain http (a lab or an internal address) must still be able to approve.
 */
export function idempotencyKey(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  b[6] = (b[6] & 0x0f) | 0x40; // version 4
  b[8] = (b[8] & 0x3f) | 0x80; // RFC 4122 variant
  const h = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

/**
 * A 409 that means "the record changed under you" (reload and decide again). Other 409 codes (grant_refused,
 * no_request, reputation_malicious...) carry their own message and are shown as errors instead.
 */
export function isStale(e: unknown): boolean {
  return e instanceof ApiError && e.status === 409 && (!e.code || e.code === "stale_version" || e.code === "stale_state");
}

export const secondsToMinutes = (s: number | null | undefined) => (s ? Math.round(s / 60) : 0);
