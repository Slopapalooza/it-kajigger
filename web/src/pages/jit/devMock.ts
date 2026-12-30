// Development only: canned answers in the server's shapes (docs/api/jit.md on the server branch), so the Admin access
// pages can be looked at without a server that has the JIT endpoints. main.tsx installs it only when
// `import.meta.env.DEV` is true (the production build drops this file) and only after
// `localStorage.setItem("kj-jit-mock", "1")` in the browser. It then also answers sign-in and the few other calls the
// shell makes, as a fake administrator; every other path gets an empty list.

import type { Rule } from "./api";

/**
 * `kj-jit-mock-skew-s` puts the mock server's clock that many seconds ahead of the browser's (negative: behind): its
 * times and its Date header follow it, as a real server's would when the browser's clock is off.
 */
const skewMs = (() => {
  try {
    const n = Number(localStorage.getItem("kj-jit-mock-skew-s") ?? "0");
    return Number.isFinite(n) ? n * 1000 : 0;
  } catch {
    return 0;
  }
})();
const now = Date.now() + skewMs;
const iso = (offsetS: number) => new Date(now + offsetS * 1000).toISOString();
const SHA = "3f79bb7b435b05321651daefd374cdc681dc06faa65e374e38337b88ca046dea";

const user = {
  id: 1, email: "dev@example.test", name: "Dev Admin", role: "admin", role_name: "Administrator", permissions: [], all_clients: true, client_ids: [],
  totp_enabled: false, has_password: true, sso_linked: false, preferences: {},
};

const rows = [
  {
    id: 101, client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", device_online: true, requester_name: "pat",
    requester_sid: "S-1-5-21-1004336348-1177238915-682003330-1104", kind: "app", display_name: "Contoso Setup", state: "awaiting_approval", version: 3,
    ask_count: 4, created_at: iso(-600), last_seen_at: iso(-60), expires_at: iso(1200), claimed_by: null, claimed_by_id: null,
    flags: ["scan_unavailable", "unsigned", "user_writable", "reputation_flagged"], reason_code: null, needs_security: false, sha256: SHA, item_id: null, evaluation: "support_approval",
  },
  {
    id: 102, client_id: 7, client_name: "Contoso", device_id: 43, device_name: "CONTOSO-WS-002", device_online: false, requester_name: "sam",
    requester_sid: "S-1-5-21-1004336348-1177238915-682003330-1107", kind: "app", display_name: "invoice\u202Efdp.exe", state: "awaiting_approval", version: 1,
    ask_count: 1, created_at: iso(-120), last_seen_at: iso(-120), expires_at: iso(1680), claimed_by: "Sam Ortiz", claimed_by_id: 5,
    flags: ["stale_evidence", "rule_conflict", "security_review"], reason_code: null, needs_security: true, sha256: SHA, item_id: null, evaluation: "security_review",
  },
  {
    id: 104, client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", device_online: true, requester_name: "pat",
    requester_sid: "S-1-5-21-1004336348-1177238915-682003330-1104", kind: "app", display_name: "Old setup", state: "revoked", version: 4,
    ask_count: 1, created_at: iso(-7200), last_seen_at: iso(-7200), expires_at: null, claimed_by: null, claimed_by_id: null,
    flags: ["local_decision_revoked", "arguments_redacted"], reason_code: "halted", needs_security: false, sha256: SHA, item_id: null, evaluation: "deny",
  },
  {
    id: 103, client_id: 9, client_name: "Fabrikam", device_id: 77, device_name: "FAB-PC-1", device_online: true, requester_name: "lee", requester_sid: "S-1-5-21-2-3-4-1001",
    kind: "task", display_name: "Restart the print spooler", state: "approved", version: 2, ask_count: 1, created_at: iso(-3000), last_seen_at: iso(-3000), expires_at: null,
    claimed_by: null, claimed_by_id: null, flags: ["local_decision"], reason_code: null, needs_security: false, sha256: null, item_id: "c-1", evaluation: "auto_approve",
  },
];

const evidence = {
  path_requested: "C:\\Users\\pat\\Downloads\\setup.exe", path_resolved: "C:\\Users\\pat\\Downloads\\setup.exe", path_final: "\\\\?\\C:\\Users\\pat\\Downloads\\setup.exe",
  file_id: { volume_serial: "a1b2c3d4", file_id: "0001000000001234" }, size: 18432000, sha256: SHA,
  location: { protected: false, staged: true, reasons: ["user_writable_parent"] },
  signature: { state: "unsigned" },
  version: { product_name: "Contoso Setup <script>alert(1)</script>", company_name: "Contoso Ltd.", original_filename: "setup.exe", file_version: "4.2.0.17", description: "Installer" },
  origin: { zone_id: 3, host_url: "https://downloads.example.test/setup.exe", referrer_url: null },
  scan: { engine: "defender", result: "unavailable", threat: null, engine_version: null, signatures_version: null, at: iso(-590) },
  posture: { defender_active: false, realtime: false, quarantined: false },
  reputation: { source: "virustotal", state: "found", reason: null, malicious: 2, suspicious: 1, harmless: 0, undetected: 69, last_analysis_at: iso(-86400 * 2), fetched_at: iso(-580), link: "javascript:alert(1)" },
  arguments: { display: "/S /D=C:\\Contoso password=****", exact_hidden: true, redacted: 1, truncated: true, exact_length: 9120 }, working_dir: "C:\\Users\\pat\\Downloads",
  file_type: "exe", collected_at: iso(-590),
};

const body = (kind: string, actor: string, data: Record<string, unknown> = {}) => ({ kind, actor_type: actor === "Device" ? "broker" : "technician", actor_name: actor === "Device" ? null : actor, data });
/**
 * A broker warning as the server stores it (WS1 29bbe30): the lease it matched on top (`lease_id`), and in `data` the
 * category, severity and message beside the broker's own details (`data.data`, its lease_id among them).
 */
const brokerWarning = (kind: string, message: string, details: Record<string, unknown>) => ({
  ...body(kind, "Device", { category: kind.replace(/^native\./, "native_"), severity: "warning", message, pending_key: false, data: details }),
  ...(typeof details.lease_id === "string" ? { lease_id: details.lease_id } : {}),
});
const UNSEEN_MESSAGE = "The approved program was not seen starting.";
const NOT_COMPARED_MESSAGE = "No file was held for this prompt.";

const detail = (id: number) => {
  const r = rows.find((x) => x.id === id) ?? rows[0]!;
  return {
    ...r, local_id: "6d0c", logon_id: "0x0000000000a1b2c3", session_id: 2, manifest_digest: "9d5ed678fe57bcca610140957afab571f3a8ef0aa1e0e1e1e1e1e1e1e1e1e1e1",
    params: null, reason: "Need to install the new invoicing client for the finance close.", ticket_ref: "12345", ticket_id: null, ticket_number: null, ticket_subject: null,
    evidence: r.kind === "task" ? {} : evidence,
    eval_result: { action: r.evaluation, reason_code: null, user_message: null, rule_id: null, rule_revision: null, max_seconds: 1800, child_policy: "none", required_enforcement: "baseline", flags: r.flags },
    user_message: null, cooldown_until: null, linked_from: null, device_serial: "5CG1234XYZ", device_folder_id: 3, device_folder_name: "Main office", source: r.kind === "task" ? "catalog" : "context_menu",
    trace: [
      { step: "identity", subject: null, result: "pass", detail: "Device approved, broker registered, key approved." },
      { step: "hard_deny", subject: "bl-12", result: "no_match", detail: "Not on the blocklist." },
      { step: "guardrail", subject: "require_scan", result: "downgraded", detail: "No scan result: Defender is off." },
      { step: "rule", subject: "r-40@2", result: "no_match", detail: "Digest not in the rule." },
      { step: "default", subject: null, result: "match", detail: "No rule decided the request." },
      { step: "result", subject: null, result: r.evaluation, detail: null },
    ],
    decisions: r.id === 103 ? [{ id: 9, actor_type: "rule", action: "auto_approve", rule_id: 41, rule_revision: 1, created_at: iso(-3000), grant_state: "issued" }] : [],
    grants: r.id === 103 ? [{ id: "g-1", type: "task", state: "redeemed", redeem_by: iso(-2700), redeemed_at: iso(-2990), created_at: iso(-3000) }] : [],
    // Lease 501 has reported nothing yet ("Still open").
    leases: r.id === 103 ? [{ id: 501, lease_uid: "6f1c", kind: "task", state: "active", deadline: iso(600) }]
      // A revoked request whose lease the device had no record of.
      : r.state === "revoked" ? [{ id: 504, lease_uid: "9c4f", kind: "app", state: "closure_unverified", deadline: iso(-12600), no_record: true }]
      : [],
    events: [
      { id: 1, kind: "request.created", body: body("request.created", "Device", { message: "Request from the Explorer context menu" }), created_at: iso(-600) },
      { id: 2, kind: "request.repeated", body: body("request.repeated", "Device", { message: "Third repeated attempt; no new notification sent" }), created_at: iso(-60) },
    ],
  };
};

const leases = [
  { id: 501, lease_uid: "6f1c", client_id: 9, client_name: "Fabrikam", device_id: 77, device_name: "FAB-PC-1", kind: "task", state: "active", started_at: iso(-120), deadline: iso(480), account: null, request_id: 103, display_name: "Restart the print spooler", requester_name: "lee", renewed_seconds: 0, device_online: true },
  // #519 already runs past an hour from now: no renewal length fits, and the dialog keeps 60 minutes sendable.
  { id: 519, lease_uid: "f19a", client_id: 9, client_name: "Fabrikam", device_id: 77, device_name: "FAB-PC-1", kind: "app", route: "managed_launch", state: "active", started_at: iso(-300), deadline: iso(4500), account: null, request_id: null, display_name: "Accounting add-in", requester_name: "lee", renewed_seconds: 0, device_online: true },
  { id: 502, lease_uid: "7a2d", client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", kind: "app", state: "closure_unverified", started_at: iso(-7200), deadline: iso(-5400), account: { name: "itkjjit_3fa91c0d", sid: "S-1-5-21-9-9-9-1010", state: "enabled" }, request_id: 99, display_name: "Visual Studio Installer", requester_name: "pat", revoke_requested_at: iso(-5500), device_online: false,
    access: { checks: [{ check: "account_disabled", result: "unknown", detail: "The device went offline before it reported" }], closed_at: null } },
  { id: 503, lease_uid: "8b3e", client_id: 7, client_name: "Contoso", device_id: 43, device_name: "CONTOSO-WS-002", kind: "techmode", state: "access_closed", started_at: iso(-90000), deadline: iso(-89100), technician_name: "Sam Ortiz", display_name: "Technician Mode", techmode_id: 3, device_online: true, closed_at: iso(-89050),
    access: { checks: [], closed_at: iso(-89050) }, disposal: { state: "complete", steps: [], updated_at: iso(-89000) } },
  { id: 504, lease_uid: "9c4f", client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", kind: "app", state: "closure_unverified", started_at: iso(-14400), deadline: iso(-12600), no_record: true, account: { name: "itkjjit_77b2e910", sid: "S-1-5-21-9-9-9-1011", state: null }, request_id: 99, display_name: "Contoso Setup", requester_name: "pat", revoke_requested_at: iso(-3700), device_online: true, closed_at: iso(-3600) },
];

const ruleBody: Rule = {
  id: 40, revision: 2, client_id: 7, name: "Contoso approved installers", purpose: "Finance installs the invoicing client.", owner_id: 1,
  scope_type: "client", scope_id: 7, kind: "app",
  match: { sha256: [SHA], signer_subject: [], signer_thumbprint: [], item_ids: [], arguments_exact: "/S" },
  requester_sids: [], privilege_mode: "elevated_app", action: "auto_approve", child_policy: "none", require_scan: true, require_strict_descendants: false,
  offline: false, max_seconds: 900, persistence: "none", effective_from: null, effective_until: null, review_date: "2027-03-31", overrides_rule_id: null,
  rollout_ring: "all", user_message: "", routes: ["managed_launch"],
};

const rule = {
  id: 40, client_id: 7, client_name: "Contoso", name: ruleBody.name, state: "in_review", revision: 2, published_revision: 1, revision_state: "in_review",
  scope_type: "client", scope_id: 7, scope_name: "Contoso", action: "auto_approve", kind: "app", body: ruleBody, author_id: 1, author_name: "Dev Admin", submitted_at: iso(-3600),
  approved_by: null, approved_by_name: null, approved_at: null, published_at: iso(-86400 * 10), created_at: iso(-86400 * 10), updated_at: iso(-3600),
  needs_second_person: true, content_hash: "9f2c41", editor_ids: [1, 5], items_changed: true, source_request_id: 101, routes: ["managed_launch"], pilot_until: iso(86400 * 12),
  source_request: { id: 101, requester_sid: "S-1-5-21-1004336348-1177238915-682003330-1104", requester_name: "pat", device_id: 42, device_name: "CONTOSO-LT-014", client_id: 7 },
  revisions: [
    { revision: 2, state: "in_review", author_name: "Dev Admin", created_at: iso(-3600) },
    { revision: 1, state: "published", author_name: "Dev Admin", approved_by_name: "Sam Ortiz", published_by_name: "Sam Ortiz", created_at: iso(-86400 * 10) },
  ],
};

// A catalog task rule in review, with the content of the items it names. Built on demand: module-level spreads would
// keep the mock in the production build.
const taskRuleBody = (): Rule => ({
  ...ruleBody, id: 41, revision: 3, name: "Contoso printing and DNS fixes", purpose: "Front desk can fix printing and switch DNS themselves.", kind: "task",
  privilege_mode: "task", match: { sha256: [], signer_subject: [], signer_thumbprint: [], item_ids: ["c-4", "c-7", "c-9"], arguments_exact: "" },
});

const taskRule = () => ({
  ...rule, id: 41, name: "Contoso printing and DNS fixes", kind: "task", body: taskRuleBody(), revision: 3, published_revision: 2, revision_state: "approved", state: "published",
  approved_by: 5, approved_by_name: "Sam Ortiz", approved_at: iso(-1800), items_changed: true, source_request_id: null, source_request: null, editor_ids: [1],
  revisions: [
    { revision: 3, state: "approved", author_name: "Dev Admin", approved_by_name: "Sam Ortiz", created_at: iso(-7200) },
    { revision: 2, state: "published", author_name: "Dev Admin", approved_by_name: "Sam Ortiz", published_by_name: "Sam Ortiz", created_at: iso(-86400 * 20) },
  ],
  missing_item_ids: ["c-9"],
  named_items: [
    { id: "c-4", title: "Install the scanner driver", kind: "task", adapter: "software.install", category: "software", client_id: 7, client_name: "Contoso", techmode_only: false,
      allowed: { path: "C:\\Packages\\scanner.msi", sha256: SHA, type: "msi", properties: ["ALLUSERS=1", "INSTALLDIR=C:\\Scan\u202Etxt.exe"], timeout_s: 1800 },
      revision: 4, updated_at: iso(-600), content_hash: "4be1" + "0".repeat(60), changed_since_approval: true },
    { id: "c-7", title: "Switch DNS servers", kind: "task", adapter: "network.set_dns", category: "settings", client_id: null, techmode_only: false,
      allowed: { adapters: ["Ethernet", "Wi-Fi"], server_sets: [{ name: "Office DNS", servers: ["10.0.0.10", "10.0.0.11"] }, { name: "Automatic (DHCP)", servers: [] }] },
      revision: 1, updated_at: iso(-86400 * 30), content_hash: "77aa" + "0".repeat(60), changed_since_approval: false },
  ],
});

const catalog = [
  { id: 1, item_id: "c-1", client_id: null, kind: "task", title: "Restart the print spooler", adapter: "print.restart_spooler", allowed: {}, auto: true, techmode_only: false, enabled: true, revision: 1 },
  { id: 2, item_id: "c-2", client_id: 7, client_name: "Contoso", kind: "app", title: "Invoicing client 4.2", adapter: null, allowed: { path: "C:\\Program Files\\Contoso\\invoicing.exe", sha256: SHA, arguments: "/S" }, auto: false, techmode_only: false, enabled: true, revision: 2 },
  { id: 3, item_id: "c-3", client_id: null, scope: "global", kind: "task", title: "Restart a service", adapter: "service.restart", allowed: { services: ["Spooler", "W32Time"] }, auto: false, techmode_only: true, enabled: true, revision: 1 },
  { id: 6, item_id: "c-6", client_id: 7, client_name: "Contoso", scope: "client", kind: "app", title: "Legacy tool (old format)", adapter: null, allowed: { sha256: SHA, file_type: "exe" }, auto: false, techmode_only: false, enabled: false, revision: 3 },
  { id: 4, item_id: "c-4", client_id: 7, client_name: "Contoso", kind: "task", title: "Install the scanner driver", adapter: "software.install", allowed: { path: "C:\\Packages\\scanner.msi", sha256: SHA, type: "msi", properties: ["ALLUSERS=1"], timeout_s: 1800 }, auto: false, techmode_only: false, enabled: true, revision: 1 },
  { id: 5, item_id: "c-5", client_id: null, kind: "task", title: "Renew the network address", adapter: "network.renew_dhcp", allowed: { adapters: ["Ethernet", "*"] }, auto: false, techmode_only: false, enabled: true, revision: 1 },
  { id: 7, item_id: "c-7", client_id: null, kind: "task", title: "Switch DNS servers", adapter: "network.set_dns", allowed: { adapters: ["Ethernet", "Wi-Fi"], server_sets: [{ name: "Office DNS", servers: ["10.0.0.10", "10.0.0.11"] }, { name: "Automatic (DHCP)", servers: [] }] }, auto: false, techmode_only: false, enabled: true, revision: 1 },
  { id: 8, item_id: "c-8", client_id: 7, client_name: "Contoso", kind: "app", title: "Label printer utility", adapter: null, allowed: { path: "C:\\Program Files\\Labels\\labels.exe", arguments: "" }, auto: false, techmode_only: false, enabled: true, revision: 1 },
];

const defaults = {
  pending_lifetime_s: 1800, redeem_s: 300, qr_challenge_s: 60, qr_logon_s: 60, app_max_s: 1800, techmode_default_s: 900, techmode_max_s: 3600, login_default_s: 1800,
  login_max_s: 3600, inactivity_s: 300, denial_cooldown_s: 300, closure_grace_s: 60, warn_before_s: [300, 60], qr_login: false, techmode: true,
  techmode_hotkey: "Ctrl+Alt+Shift+F12", request_rate_per_hour: 10, offline_max_policy_age_s: 86400, offline_max_lease_s: 1800, pilot_rule_days: 14, route_overrides: [],
  attempt_grant_s: 60, native_wait_s: 100, native_auth_s: 30, native_quiet_s: 15, native_unidentified: "deny", native_displayed: "technician", native_auto_continue: "off", native_other_providers: false,
  presence_loss_close_techmode_s: 120, presence_loss_close_login_s: 0,
  evidence_max_age_s: 900, techmode_convenience_ok: false, notify_new_requests: true, company_name: "", support_phone: "", support_email: "", request_text: "",
  denied_text: "", approved_text: "",
};
const limits = { app_max_s: { min: 60, max: 3600, stricter: "lower" }, pending_lifetime_s: { min: 60, max: 86400, stricter: "lower" }, request_rate_per_hour: { min: 1, max: 100, stricter: "lower" },
  pilot_rule_days: { min: 1, max: 90, stricter: "lower" }, native_auth_s: { min: 5, max: 60, stricter: "lower" }, native_quiet_s: { min: 5, max: 300, stricter: "lower" } };

// ---------------------------------------------------------------- native route
// Everything below is built on demand (functions only), so the production build can drop this file.

const PAT = { sid: "S-1-5-21-1004336348-1177238915-682003330-1104", name: "pat" };
const host = (pid: number) => ({
  image: "C:\\Windows\\System32\\consent.exe", pid, created_at: iso(-300), session_id: 2, user_sid: "S-1-5-18", integrity: "system",
  signer: "Microsoft Windows", parent_image: "C:\\Windows\\System32\\svchost.exe", parent_service: "Appinfo", verified: true,
});
const observation = (o: Record<string, unknown>) => ({
  read_at: iso(-290), reader: "uia", kind: "program", program_name: null, publisher: null, publisher_verified: null, origin: "Hard drive on this computer",
  path: null, arguments: null, clsid: null, details_opened: true, ...o,
});
// The server adds "native", the class, and "native_<class>" to a native request's flags (requests.go, eval.go).
/** The server's problemFlags (requests.go): what the queue's "evidence=problem" filter matches. */
const PROBLEM_FLAGS = ["detected", "scan_unavailable", "unsigned", "stale_evidence", "rule_conflict", "local_decision_revoked", "reputation_flagged", "arguments_redacted"];
const nativeFlags = (o: Record<string, unknown>) => {
  const c = typeof o.evidence_class === "string" ? o.evidence_class : "displayed";
  return [...((o.flags as string[] | undefined) ?? []), "native", c, ...(c === "displayed" || c === "unidentified" ? [`native_${c}`] : [])].sort();
};
const nativeRow = (id: number, o: Record<string, unknown>) => ({
  id, client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", device_online: true, requester_name: PAT.name, requester_sid: PAT.sid,
  kind: "app", state: "awaiting_approval", version: 1, ask_count: 1, created_at: iso(-300), last_seen_at: iso(-290), expires_at: iso(70), claimed_by: null,
  claimed_by_id: null, reason_code: null, needs_security: false, sha256: null as string | null, item_id: null, evaluation: "support_approval",
  route: "native_uac", decision_state: null, redeem_until: null, next_action: "wait", evidence_class: "displayed", ...o, flags: nativeFlags(o),
});

/** Native requests: one per evidence class, a COM prompt, an approval waiting for a restart, and one with a lease. */
const nativeRows = () => [
  // Displayed: the prompt showed a name and publisher, not the location. Arguments shortened by the prompt.
  nativeRow(110, { display_name: "Contoso Updater", flags: ["unsigned"], evidence_class: "displayed" }),
  // Displayed although the broker opened the file: the user can change it (location_user_writable), so the file's checks
  // apply but only what the prompt showed counts. Sent by the user's Yes: automatic continuation wording.
  nativeRow(111, { display_name: "diag.exe", evidence_class: "displayed", sha256: SHA, flags: ["user_writable"], created_at: iso(-200) }),
  // Unidentified on Fabrikam, where the setting allows technician review with an acknowledgement.
  nativeRow(112, { id: 112, client_id: 9, client_name: "Fabrikam", device_id: 77, device_name: "FAB-PC-1", requester_name: "lee", requester_sid: "S-1-5-21-2-3-4-1001",
    display_name: "Unknown program", evidence_class: "unidentified", next_action: "wait" }),
  // #112 approved: its prompt closed, so the user starts the program again. Its evaluation has no notices (an older
  // server): the page adds how far the approval reaches, with its deadline.
  nativeRow(132, { client_id: 9, client_name: "Fabrikam", device_id: 77, device_name: "FAB-PC-1", requester_name: "lee", requester_sid: "S-1-5-21-2-3-4-1001",
    display_name: "Unknown program", evidence_class: "unidentified", state: "approved", decision_state: "redeemable", redeem_until: iso(240),
    next_action: "restart_program", created_at: iso(-700), expires_at: null }),
  // ND-H1: the prompt's details were not opened, so only the name and publisher were read (class unidentified, reason
  // details_not_read). On Fabrikam, where technicians may review unidentified prompts: needs jit.security and two
  // acknowledgments.
  nativeRow(133, { client_id: 9, client_name: "Fabrikam", device_id: 77, device_name: "FAB-PC-1", requester_name: "lee", requester_sid: "S-1-5-21-2-3-4-1001",
    display_name: "Fabrikam Backup", evidence_class: "unidentified", approve_needs_security: true, created_at: iso(-40) }),
  // The lab case as a broker without details_not_read sends it (VM 165): displayed, path_not_shown, details not opened,
  // no file held. Approved and used: its lease 520 compared nothing.
  nativeRow(134, { display_name: "Contoso Tools", evidence_class: "displayed", state: "approved", decision_state: "spent", next_action: "end_access",
    created_at: iso(-900), expires_at: null }),
  // A COM elevation prompt: never approvable on this route.
  nativeRow(113, { display_name: "Windows Firewall settings", evidence_class: "displayed", created_at: iso(-100) }),
  // Approved, the prompt closed before the release: the decision waits for the user to start the program again.
  nativeRow(114, { display_name: "mmc.exe", evidence_class: "displayed", sha256: SHA, state: "approved", decision_state: "redeemable", redeem_until: iso(240),
    next_action: "restart_program", ask_count: 2, created_at: iso(-900), expires_at: null }),
  // Approved and used: the lease shows each step of the exchange.
  nativeRow(115, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, state: "approved", decision_state: "spent", next_action: "end_access",
    created_at: iso(-1500), expires_at: null }),
  // An installer package: displayed at most (not_a_program), with its file checked; protected only through the
  // trusted-owner allowance.
  nativeRow(116, { display_name: "scanner.msi", evidence_class: "displayed", sha256: SHA, created_at: iso(-60) }),
  // Every check passed on the file the location names (location_from_requester), verified publisher: the three
  // source lines, the checks, and no acknowledgment.
  nativeRow(118, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, created_at: iso(-30) }),
  // Protected only through the owner allowance, so location_user_writable (WS4 review D2): never worded "protected".
  nativeRow(121, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, created_at: iso(-20) }),
  // Checked, but the path could not be confirmed for the user (file_unreadable), and a path read on a configuration
  // not certified to read it (path_not_shown): both with evidence, so the section 8 sentences apply.
  nativeRow(122, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, created_at: iso(-15) }),
  // #123's certificate revocation is offline: flagged revocation_unconfirmed, and the dialog says so.
  nativeRow(123, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, created_at: iso(-10), flags: ["auto_blocked", "revocation_unconfirmed"] }),
  // A path through two right-to-left (Persian) folders, in a folder the user can change.
  nativeRow(124, { display_name: "setup.exe", evidence_class: "displayed", sha256: SHA, created_at: iso(-5), flags: ["user_writable"] }),
  // The file at the location is signed by another publisher than Windows showed (publisher_inconsistent): its own
  // acknowledgment.
  nativeRow(125, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, created_at: iso(-4) }),
  // An invalid record: the native route never uses identified. Shown as invalid and refused.
  nativeRow(126, { display_name: "Contoso Setup", evidence_class: "identified", sha256: SHA, created_at: iso(-3) }),
  // On device 48, whose native route is held after a native_mismatch: the dialog refuses before anything is filled in.
  nativeRow(127, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, created_at: iso(-2), device_id: 48, device_name: "CONTOSO-LT-048" }),
  // The hold was set after the page loaded: the device record shows none, and the server answers 409 native_route_held.
  nativeRow(128, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, created_at: iso(-1), device_id: 49, device_name: "CONTOSO-LT-049" }),
  // On device 50, held after the first process went unseen twice within 7 days (contract item 86).
  nativeRow(129, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, created_at: iso(0), device_id: 50, device_name: "CONTOSO-LT-050" }),
  // Its lease (518) ended with no sign-in the broker could rule out and no first process seen (contract item 80).
  nativeRow(131, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, created_at: iso(-12) }),
  // The observer did not read the verified-publisher marker (publisher_verified null, delegation item 88).
  nativeRow(130, { display_name: "Contoso Setup", evidence_class: "displayed", sha256: SHA, created_at: iso(0) }),
];
const FA_DOCS = "اسناد";
const FA_TOOLS = "ابزارها";

const nativeDetail = (r: ReturnType<typeof nativeRows>[number]) => {
  const id = r.id;
  // The broker opened a file for every request with a strictly parsed path, whatever the class (contract f4fc148).
  const opened = [111, 114, 115, 116, 118, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131].includes(id);
  const classReason = id === 110 || id === 123 ? "path_not_shown" : id === 122 ? "file_unreadable" : id === 111 || id === 121 || id === 124 ? "location_user_writable"
    : id === 112 || id === 132 ? "layout_unknown" : id === 133 ? "details_not_read" : id === 134 ? "path_not_shown" : id === 113 ? "not_a_file" : id === 116 ? "not_a_program" : id === 125 ? "publisher_inconsistent" : "location_from_requester";
  const obs =
    id === 110 ? observation({ program_name: "Contoso Updater\u202Etxt.exe", publisher: "Unknown", publisher_verified: false, path: null, details_opened: false,
      arguments: { exact: "", display: "--channel=stable --token=**** --log=C:\\Users\\pat\\AppData\\Local\\Temp\\upd.log ...", redacted: 1, truncated: true, exact_length: 2048 } })
    : id === 133 || id === 134 ? observation({ kind: "unknown", program_name: id === 133 ? "Fabrikam Backup" : "Contoso Tools", publisher: id === 133 ? "Fabrikam Inc." : "Contoso Ltd.",
      publisher_verified: null, path: null, arguments: null, details_opened: false })
    : id === 112 || id === 132 ? observation({ program_name: null, publisher: null, origin: null, reader: "none", kind: "unknown", details_opened: false })
    : id === 113 ? observation({ kind: "com_class", program_name: "Windows Firewall settings", publisher: "Microsoft Windows", publisher_verified: true,
      clsid: "{E2B3C97F-6AE1-41AC-817A-F6F92166D7DD}", details_opened: false })
    : id === 114 ? observation({ program_name: "Microsoft Management Console", publisher: "Microsoft Windows", publisher_verified: true, path: "C:\\Windows\\System32\\mmc.exe",
      arguments: { exact: "", display: "\"C:\\Windows\\System32\\services.msc\"", redacted: 0, truncated: false, exact_length: 33 } })
    : id === 116 ? observation({ kind: "installer_package", program_name: "Scanner driver", publisher: "Contoso Ltd.", publisher_verified: true,
      path: "C:\\ProgramData\\Contoso\\Packages\\scanner.msi", arguments: { exact: "", display: "/qn ALLUSERS=1", redacted: 0, truncated: false, exact_length: 14 } })
    // The exact command line holds a tab and a tag character: shown as code points, never as blank space.
    : id === 122 ? observation({ program_name: "Contoso Setup", publisher: "Contoso Ltd.", publisher_verified: true, path: "C:\\Program Files\\Contoso\\setup.exe",
      arguments: { exact: "/install\t/quiet\u{E0041}", display: "/install /quiet", redacted: 0, truncated: false, exact_length: 17 } })
    // Two Persian folder names in a row ("documents", "tools"): the folders must show in the order read, left to right.
    : id === 124 ? observation({ program_name: "Contoso Setup", publisher: "Contoso Ltd.", publisher_verified: true,
      path: `C:\\Users\\pat\\${FA_DOCS}\\${FA_TOOLS}\\setup.exe`,
      arguments: { exact: `/log "C:\\Users\\pat\\${FA_DOCS}\\${FA_TOOLS}\\log.txt" /quiet`, display: `/log "C:\\Users\\pat\\${FA_DOCS}\\${FA_TOOLS}\\log.txt" /quiet`, redacted: 0, truncated: false, exact_length: 52 } })
    : observation({ program_name: id === 111 ? "Diagnostics tool <b>bold</b>" : "Contoso Setup", publisher: "Contoso Ltd.", publisher_verified: id === 130 ? null : true,
      path: id === 111 ? "C:\\Users\\pat\\AppData\\Local\\Tools\\diag.exe" : "C:\\Program Files\\Contoso\\setup.exe", arguments: null });
  const nativeEvidence = opened ? {
    ...evidence, path_requested: obs.path, path_resolved: obs.path, path_final: `\\\\?\\${obs.path}`,
    location: id === 111 || id === 124 ? { protected: false, staged: false, reasons: ["user_writable_parent"], owner_allowance: false }
      : id === 116 || id === 121 ? { protected: true, staged: false, reasons: id === 116 ? ["trusted_owner"] : [], owner_allowance: true }
      : { protected: true, staged: false, reasons: [], owner_allowance: false },
    signature: { state: "trusted", subject: id === 114 ? "CN=Microsoft Windows" : id === 125 ? "CN=Fabrikam Tools" : "CN=Contoso Ltd.", thumbprint: "e".repeat(64), issuer: "CN=Example Code Signing CA", timestamp: iso(-86400 * 90),
      revocation: id === 123 ? "offline" : "good", source: "embedded" },
    origin: null, arguments: null, scan: { ...evidence.scan, result: "no_detection", engine_version: "1.1.24090.11", signatures_version: "1.421.0.0" },
    posture: { defender_active: true, realtime: true, quarantined: false }, reputation: null,
  } : null;
  const decision = (state: string, extra: Record<string, unknown> = {}) => ({
    id: 20 + id, actor_type: "technician", actor_name: "Sam Ortiz", action: "approve", rule_id: null, rule_revision: null, created_at: iso(-600), grant_state: "none",
    minutes: 15, state, route: "native_uac", slot_id: `slot-${id}`, redeem_until: r.redeem_until,
    limits: { execution_seconds: 900, child_policy: "none", child_policy_enforced: false, max_launches: 1 }, continuation: "user_yes", ...extra,
  });
  const attempt = (n: number, state: string, extra: Record<string, unknown> = {}) => ({
    attempt_id: `a-${id}-${n}`, decision_id: r.decision_state ? 20 + id : null, route: "native_uac", state, manifest_digest: "f".repeat(64), intent_id: null,
    grant_id: null, lease_uid: null, reason_code: null, created_at: iso(-300 + n * 60), expires_at: iso(-200 + n * 60), ...extra,
  });
  return {
    ...detail(rows[0]!.id), ...r,
    // The server's notices for an unidentified prompt (WS1 3c30992), the reach among them: shown once.
    ...(id === 112 ? { eval_result: { ...detail(rows[0]!.id).eval_result, notices: [
      "Nothing identifies the program this prompt is for. Approving lets Windows start whatever the prompt asked for, as a temporary administrator.",
      "Any other Windows prompt on this device that Admin Access cannot read either, for this user in the same sign-in, can use this approval until it expires: nothing was read from this prompt to tell them apart.",
    ] } } : {}),
    evidence: nativeEvidence, source: "elevation_provider", reason: null, ticket_ref: null, params: null,
    trace: [
      { step: "identity", subject: null, result: "pass", detail: "Device approved, broker registered, prompt host verified." },
      ...(opened ? [{ step: "hard_deny", subject: "bl-12", result: "no_match", detail: "Not on the blocklist." }] : []),
      { step: "evidence", subject: null, result: r.evidence_class, detail: classReason === "location_from_requester" ? "File at the supplied location opened and checked; publisher consistent." : opened ? `File opened and checked; ${classReason}.` : "The file was not examined." },
      ...(id === 111 ? [{ step: "rule", subject: "r-42@1", result: "downgraded", detail: "native_auto_rules_off" }] : []),
      { step: "result", subject: null, result: "support_approval", detail: null },
    ],
    native: {
      attempt_id: `a-${id}-1`, prompt_id: `p-${id}`, evidence_class: r.evidence_class,
      class_reason: classReason,
      observation: obs, host: host(4100 + id), requester_basis: "session_user", initiator: id === 111 ? "C:\\Windows\\explorer.exe" : "unknown", sent_by_user: id === 111 || id === 114,
      continuation_if_approved: id === 111 ? "auto" : "user_yes",
    },
    attempts: id === 114 || id === 132 ? [attempt(1, "canceled", { reason_code: "prompt_closed" }), attempt(2, "expired", { reason_code: "native_wait_expired" })]
      : id === 115 ? [attempt(1, "released", { grant_id: "g-115", lease_uid: "b51a" })]
      : [attempt(1, "waiting")],
    decisions: id === 114 || id === 132 ? [decision("redeemable")] : id === 115 ? [decision("spent", { continuation: "auto", grant_state: "consumed" })] : [],
    grants: id === 115 ? [{ id: "g-115", type: "native", state: "consumed", attempt_id: "a-115-1", slot_id: "slot-115", route: "native_uac", redeem_by: iso(-1100), redeemed_at: iso(-1190), created_at: iso(-1200) }] : [],
    leases: id === 115 ? nativeLeases().filter((l) => l.id === 510 || l.id === 515) : id === 116 ? nativeLeases().filter((l) => l.id === 517)
      : id === 131 ? nativeLeases().filter((l) => l.id === 518) : id === 134 ? nativeLeases().filter((l) => l.id === 520) : [],
    events: [{ id: 1, kind: "request.created", body: body("request.created", "Device", { message: "Request from the Windows elevation prompt" }), created_at: r.created_at },
      // The server's exact kinds (WS1 at 46b126f): the native events of a used approval.
      ...(id === 115 ? [
        { id: 2, kind: "native.attempt", body: body("native.attempt", "Device", { attempt_id: "a-115-1", state: "waiting", evidence_class: "displayed" }), created_at: iso(-1495) },
        { id: 3, kind: "native.released", body: body("native.released", "Device", { grant_id: "g-115", attempt_id: "a-115-1" }), created_at: iso(-1190) },
        { id: 4, kind: "native.exchange", body: body("native.exchange", "Device", { lease_id: "b51a", state: "authenticated", previous: "released" }), created_at: iso(-1189) },
        { id: 5, kind: "native.first_process_unseen", body: brokerWarning("native.first_process_unseen", UNSEEN_MESSAGE, { lease_id: "a06f", sign_in: "seen", process_name: "setup.exe" }), created_at: iso(-1180) },
      ] : []),
      // ND-L1: the broker's warning that nothing will be compared (native.first_process_not_compared, WS1 29bbe30).
      ...(id === 134 ? [
        { id: 7, kind: "native.first_process_not_compared", body: brokerWarning("native.first_process_not_compared", NOT_COMPARED_MESSAGE, { lease_id: "f20b", pid: 6604, prompt_kind: "unknown", evidence_class: "displayed", class_reason: "path_not_shown" }), created_at: iso(-880) },
      ] : []),
      ...(id === 131 ? [
        { id: 6, kind: "native.first_process_unseen", body: brokerWarning("native.first_process_unseen", UNSEEN_MESSAGE, { lease_id: "d77e", sign_in: "not_ruled_out", process_name: "setup.exe" }), created_at: iso(-640) },
      ] : [])],
  };
};

/** The broker warnings, stored with the broker's details in data.data (WS1 29bbe30). */
const BROKER_WARNINGS = new Set(["native.first_process_unseen", "native.foreign_sign_in_failure", "native.sign_in_after_failure", "native.first_process_not_compared"]);

/** One audit event per native event kind the server emits (WS1 at 46b126f), with the data each carries. */
const nativeAudit = () => ([
  ["native.attempt", 118, { attempt_id: "a-118-1", state: "waiting", evidence_class: "displayed", prompt_kind: "program", verified: true }],
  ["native.attempt_conflict", 118, { attempt_id: "a-118-1" }],
  ["native.exchange_conflict", 118, { lease_id: "l-118-1", state: "prepared", recorded: "started" }],
  ["native.attempt_malformed", null, { attempt_id: "a-0-1", why: "native.evidence_class" }],
  ["native.ungranted", 118, { attempt_id: "a-118-1" }],
  ["native.released", 115, { grant_id: "g-115", attempt_id: "a-115-1" }],
  ["native.credential_dropped", 97, { grant_id: "g-97", attempt_id: "a-97-1" }],
  ["native.sign_in_failed", 99, { lease_id: "c62b", state: "failed", reason_code: "sign_in_failed" }],
  ["native.credential_unused", 99, { lease_id: "c62b", state: "unused", reason_code: "credential_unused" }],
  ["native.sign_in_unobserved", 98, { lease_id: "c62b", state: "unconfirmed", reason_code: "sign_in_unobserved" }],
  ["native.exchange", 115, { lease_id: "b51a", state: "started", previous: "authenticated" }],
  ["native.first_process_unseen", 115, { lease_id: "a06f", sign_in: "seen", process_name: "setup.exe" }],
  ["native.first_process_unseen", 131, { lease_id: "d77e", sign_in: "not_ruled_out", process_name: "setup.exe" }],
  ["native.foreign_sign_in_failure", 115, { lease_id: "b51a" }],
  ["native.sign_in_after_failure", 115, { lease_id: "b51a" }],
  ["native.first_process_not_compared", 134, { lease_id: "f20b", pid: 6604, prompt_kind: "unknown", evidence_class: "displayed", class_reason: "path_not_shown" }],
  ["native.hold_set", 109, { lease_id: "b17c", reason: "native_mismatch" }],
  ["native.hold_set", 115, { reason: "first_process_unseen_repeated" }],
  ["native.mismatch", 109, { lease_id: "b17c", reason_code: "native_mismatch", sha256: "9".repeat(64), path: `C:\\Users\\pat\\${FA_DOCS}\\setup.exe` }],
  ["native.hold_cleared", 109, { note: "Checked accounts, services, and scheduled tasks; nothing new." }],
  ["decision.unconfirmed", 114, { decision_id: 134, reason_code: "execution_unconfirmed" }],
  ["lease.grant_mismatch", null, { lease_id: "b51a", grant_id: "g-115", grant_route: "managed_launch", lease_route: "native_uac" }],
] as const).map(([kind, requestId, data], i) => ({
  id: 100 + i, seq: 1100 + i, device_id: requestId === 109 ? 48 : 42, device_name: requestId === 109 ? "CONTOSO-LT-048" : "CONTOSO-LT-014", client_id: 7,
  request_id: requestId, kind, created_at: iso(-3000 + i * 60), chain_ok: true,
  body: BROKER_WARNINGS.has(kind) ? brokerWarning(kind, kind === "native.first_process_not_compared" ? NOT_COMPARED_MESSAGE : kind === "native.first_process_unseen" ? UNSEEN_MESSAGE : "", { ...data })
    : body(kind, kind === "decision.unconfirmed" ? "System" : "Device", { ...data }),
}));

const checks = (fail?: string) => [
  { check: "account_disabled", result: fail === "account_disabled" ? "fail" : "pass", detail: fail === "account_disabled" ? "The account is still enabled: access denied" : null },
  { check: "sessions_ended", result: "pass", detail: null },
  { check: "tokens_closed", result: fail ? "unknown" : "pass", detail: fail ? "Could not enumerate tokens" : null },
];

/** Native leases: active, an access incident, a dropped credential, and a disposal backlog item. */
const nativeLeases = () => [
  { id: 510, lease_uid: "b51a", client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", kind: "native", route: "native_uac", state: "active",
    started_at: iso(-1180), deadline: iso(-280 + 1200), renew_max_deadline: iso(-1180 + 3600), account: { name: "itkjjit_5b1ae0c2", sid: "S-1-5-21-9-9-9-1020", state: "enabled" }, request_id: 115,
    display_name: "Contoso Setup", requester_name: "pat", device_online: true,
    exchange: { state: "started", prepared_at: iso(-1195), released_at: iso(-1190), authenticated_at: iso(-1189), started_at: iso(-1188), credential_closed_at: iso(-1185), reason_code: null },
    workload: { state: "running", first_process: { pid: 7712, image: "C:\\Program Files\\Contoso\\setup.exe", created_at: iso(-1188), matches: true }, ended_at: null, untracked: [] },
    access: { checks: [], closed_at: null }, disposal: { state: "not_required", steps: [], updated_at: iso(-1180) } },
  { id: 511, lease_uid: "c62b", client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", kind: "native", route: "native_uac", state: "closure_unverified",
    started_at: iso(-7200), deadline: iso(-6300), account: { name: "itkjjit_c62b9f10", sid: "S-1-5-21-9-9-9-1021", state: "enabled" }, request_id: 98,
    display_name: "Printer setup <img src=x onerror=alert(1)>", requester_name: "pat", device_online: false,
    exchange: { state: "unconfirmed", prepared_at: iso(-7205), released_at: iso(-7200), authenticated_at: null, started_at: null, credential_closed_at: iso(-7170), reason_code: "sign_in_unobserved" },
    workload: { state: "no_process", first_process: null, ended_at: null, untracked: [{ pid: 9120, image: "C:\\Users\\pat\\AppData\\Local\\Temp\\helper\u202Efdp.exe" }] },
    access: { checks: checks("account_disabled"), closed_at: null },
    disposal: { state: "intervention", steps: [{ step: "delete_account", result: "failed", attempts: 5, detail: "Access denied" }, { step: "delete_profile", result: "pending", attempts: 0, detail: null }], updated_at: iso(-600) } },
  { id: 512, lease_uid: "d73c", client_id: 7, client_name: "Contoso", device_id: 43, device_name: "CONTOSO-WS-002", kind: "native", route: "native_uac", state: "access_closed",
    started_at: iso(-20000), deadline: iso(-19100), account: null, request_id: 97, display_name: "Contoso Updater", requester_name: "sam", device_online: false,
    exchange: { state: "dropped", prepared_at: iso(-20005), released_at: iso(-20000), authenticated_at: null, started_at: null, credential_closed_at: iso(-19970), reason_code: "credential_dropped" },
    workload: { state: "not_started", first_process: null, ended_at: null, untracked: [] },
    access: { checks: checks(), closed_at: iso(-19960) }, disposal: { state: "complete", steps: [{ step: "delete_account", result: "done", attempts: 1, detail: null }, { step: "delete_profile", result: "done", attempts: 1, detail: null }], updated_at: iso(-19900) },
    closed_at: iso(-19960) },
  { id: 513, lease_uid: "e84d", client_id: 9, client_name: "Fabrikam", device_id: 77, device_name: "FAB-PC-1", kind: "app", route: "managed_launch", state: "access_closed",
    started_at: iso(-30000), deadline: iso(-28200), account: { name: "itkjjit_e84d0a11", sid: "S-1-5-21-2-3-4-1030", state: "disabled" }, request_id: 96,
    display_name: "Label printer utility", requester_name: "lee", device_online: true, exchange: null,
    workload: { state: "ended", first_process: { pid: 5120, image: "C:\\Program Files\\Labels\\labels.exe", created_at: iso(-29990), matches: null }, ended_at: iso(-29000), untracked: [] },
    access: { checks: checks(), closed_at: iso(-28990) },
    disposal: { state: "retrying", steps: [{ step: "delete_account", result: "done", attempts: 1, detail: null }, { step: "delete_profile", result: "failed", attempts: 2, detail: "Profile in use by a process" }], updated_at: iso(-900) },
    closed_at: iso(-28990) },
  // A program prompt whose file was held: signed in, and no process of the account was ever seen (N11, contract item
  // 80). The device's native.first_process_unseen event is recorded on #115.
  { id: 515, lease_uid: "a06f", client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", kind: "native", route: "native_uac", state: "active",
    started_at: iso(-400), deadline: iso(800), account: { name: "itkjjit_a06f1d33", sid: "S-1-5-21-9-9-9-1032", state: "enabled" }, request_id: 115,
    display_name: "Contoso Setup", requester_name: "pat", device_online: true,
    exchange: { state: "authenticated", prepared_at: iso(-405), released_at: iso(-400), authenticated_at: iso(-399), started_at: null, credential_closed_at: iso(-395), reason_code: null },
    workload: { state: "no_process", first_process: null, ended_at: null, untracked: [] },
    access: { checks: [], closed_at: null }, disposal: { state: "not_required", steps: [], updated_at: iso(-400) } },
  // #131: a watch gap closed the lease in a round that could not read the sessions, so the broker could not rule a
  // sign-in out; no process was seen and the device ended the lease (contract items 80 and 90). No authenticated_at.
  { id: 518, lease_uid: "d77e", client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", kind: "native", route: "native_uac", state: "access_closed",
    started_at: iso(-700), deadline: iso(500), account: { name: "itkjjit_d77e40b9", sid: "S-1-5-21-9-9-9-1044", state: "disabled" }, request_id: 131,
    display_name: "Contoso Setup", requester_name: "pat", device_online: true,
    exchange: { state: "unconfirmed", prepared_at: iso(-705), released_at: iso(-700), authenticated_at: null, started_at: null, credential_closed_at: iso(-695), reason_code: null },
    workload: { state: "terminated", first_process: null, ended_at: iso(-640), untracked: [] },
    access: { checks: [], closed_at: iso(-630) }, disposal: { state: "complete", steps: [], updated_at: iso(-600) } },
  // #134: no file was held (the prompt's details were not read), so the first process is not compared (ND-L1).
  { id: 520, lease_uid: "f20b", client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", kind: "native", route: "native_uac", state: "active",
    started_at: iso(-880), deadline: iso(20), account: { name: "itkjjit_f20b5c77", sid: "S-1-5-21-9-9-9-1050", state: "enabled" }, request_id: 134,
    display_name: "Contoso Tools", requester_name: "pat", device_online: true,
    exchange: { state: "started", prepared_at: iso(-885), released_at: iso(-880), authenticated_at: iso(-879), started_at: iso(-878), credential_closed_at: iso(-875), reason_code: null },
    workload: { state: "running", first_process: { pid: 6604, image: "C:\\Program Files\\Contoso\\tools.exe", created_at: iso(-878), matches: null }, ended_at: null, untracked: [] },
    access: { checks: [], closed_at: null }, disposal: { state: "not_required", steps: [], updated_at: iso(-880) } },
  // An installer package (#116): signed in, and its work ran in the Windows Installer service, so no process of the
  // account was seen. That is normal for the kind: "completion unknown", never "not seen" (contract item 80).
  { id: 517, lease_uid: "c28e", client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", kind: "native", route: "native_uac", state: "access_closed",
    started_at: iso(-50), deadline: iso(850), account: { name: "itkjjit_c28e7a01", sid: "S-1-5-21-9-9-9-1041", state: "disabled" }, request_id: 116,
    display_name: "scanner.msi", requester_name: "pat", device_online: true,
    exchange: { state: "authenticated", prepared_at: iso(-55), released_at: iso(-50), authenticated_at: iso(-49), started_at: null, credential_closed_at: iso(-48), reason_code: null },
    workload: { state: "no_process", first_process: null, ended_at: null, untracked: [] },
    // Windows still holds the released logon with its loaded profile: the check passes, with that as its detail.
    access: { checks: [...checks(), { check: "sessions_logged_off", result: "pass", detail: "the account is deleted and no process runs as it; Windows still lists 1 logon session of it with nothing running in it (0x3e7a2c, interactive, since 01:00:24Z), held with its loaded profile until the next restart" }], closed_at: iso(-20) },
    disposal: { state: "complete", steps: [{ step: "delete_account", result: "done", attempts: 1, detail: null }], updated_at: iso(-10) },
    closed_at: iso(-20) },
  // A native_mismatch on device 48: the first process was not the file the broker held (rerun ruling, section 4).
  { id: 516, lease_uid: "b17c", client_id: 7, client_name: "Contoso", device_id: 48, device_name: "CONTOSO-LT-048", kind: "native", route: "native_uac", state: "access_closed",
    started_at: iso(-1800), deadline: iso(-900), account: { name: "itkjjit_b17c4e90", sid: "S-1-5-21-9-9-9-1040", state: "disabled" }, request_id: 109,
    display_name: "Contoso Setup", requester_name: "pat", device_online: true,
    exchange: { state: "started", prepared_at: iso(-1805), released_at: iso(-1800), authenticated_at: iso(-1799), started_at: iso(-1798), credential_closed_at: iso(-1798), reason_code: "native_mismatch" },
    workload: { state: "terminated", first_process: { pid: 6604, image: `C:\\Users\\pat\\${FA_DOCS}\\setup.exe`, created_at: iso(-1798), matches: false, sha256: "9".repeat(64) }, ended_at: iso(-1797), untracked: [] },
    access: { checks: checks(), closed_at: iso(-1796) }, disposal: { state: "complete", steps: [{ step: "delete_account", result: "done", attempts: 1, detail: null }], updated_at: iso(-1700) },
    closed_at: iso(-1796) },
  // An access incident reported by state only, without the access or disposal fields: must not read as "Still open".
  { id: 514, lease_uid: "f95e", client_id: 9, client_name: "Fabrikam", device_id: 77, device_name: "FAB-PC-1", kind: "app", route: "managed_launch", state: "closure_unverified",
    started_at: iso(-5000), deadline: iso(-4100), account: { name: "itkjjit_f95e0b22", sid: "S-1-5-21-2-3-4-1031", state: "enabled" }, request_id: 95,
    display_name: "Label printer utility", requester_name: "lee", device_online: false },
// The server's nothing_compared (WS1 29bbe30): a boolean on native leases, null elsewhere. Lease 520's request held no file.
].map((l) => ({ ...l, nothing_compared: l.route === "native_uac" ? l.id === 520 : null }));

const routeReport = (state: string, reason: string | null, extra: Record<string, unknown> = {}) => ({ state, adapter_rev: 1, reason, identity: "temp_account", observation: null, continuation: null, ...extra });

/** Device 42's capability report. */
const capabilities2 = () => ({
  v: 2, matrix_rev: "2026-12-08.1",
  os: { build: "26100.2605", feature_release: "24H2", product_type: "workstation", arch: "x64" },
  security: {
    admin_protection: false, uac: { enabled: true, user_prompt: "credentials_secure_desktop", secure_desktop: true, enumerate_admins: false },
    app_control: "off", applocker: "off", credential_guard: true, lsa_protection: true, hvci: null, join: "workgroup",
    credential_providers: { third_party: 2, unverified: 1, filters: 0 }, logon_rights: { temp_account_interactive: "allowed", smartcard_required: false },
  },
  providers: { scan: { engine: "defender", on_demand: true }, enforcement: { profile: "baseline", rev: 3, strict: false } },
  routes: {
    fixed_task: routeReport("certified", null, { identity: "broker_task" }),
    managed_launch: routeReport("certified", null, { observation: "path" }),
    native_uac: routeReport("certified", null, { observation: "path", continuation: "auto", auto_rules: "off", acceptance_tested: false }),
    technician_login: routeReport("unsupported", "credential_providers", { identity: "temp_login" }),
  },
  surfaces: [
    { surface: "context_menu", route: "managed_launch", detected: "explicit", evidence: "file", exact_binding: true, broker_launch: true, native_continuation: false, execution_prevention: false, closure_verified: true, alternative: null },
    { surface: "manifest_elevation", route: "native_uac", detected: "prompt_only", evidence: "observed", exact_binding: false, broker_launch: false, native_continuation: true, execution_prevention: false, closure_verified: true, alternative: null },
    { surface: "windows_installer", route: "native_uac", detected: "prompt_only", evidence: "observed", exact_binding: false, broker_launch: false, native_continuation: true, execution_prevention: false, closure_verified: true, alternative: "technician" },
    { surface: "script_host", route: null, detected: "prompt_only", evidence: "observed", exact_binding: false, broker_launch: false, native_continuation: false, execution_prevention: false, closure_verified: false, alternative: "fixed_task" },
    { surface: "com_elevation", route: null, detected: "prompt_only", evidence: "none", exact_binding: false, broker_launch: false, native_continuation: false, execution_prevention: false, closure_verified: false, alternative: "Use Admin Access on your desktop" },
  ],
  is_vm: false, offline: true,
});

// Automatic availability as the server derives it (item 6 of contract update 5fe8fd1).
const auto = (route: string, r: { state: string; reason: string | null }) => ({
  ...r, automatic: route === "technician_login" ? { available: false, reason: "not_applicable" }
    : r.state !== "certified" ? { available: false, reason: r.reason }
    : route === "native_uac" ? { available: false, reason: "native_auto_rules_off" } : { available: true, reason: null },
});
const withAuto = (routes: Record<string, { state: string; reason: string | null; adapter_rev?: number }>) =>
  Object.fromEntries(Object.entries(routes).map(([k, v]) => [k, auto(k, v)]));

// Device 43's module is too old to register: it gets no grants, and the server shows every route unsupported with
// reason update_required.
const updateRoutes = () => Object.fromEntries(["fixed_task", "managed_launch", "native_uac", "technician_login"].map((r) => [r, { state: "unsupported", reason: "update_required" }]));
const capabilitiesUpdate = () => ({ ...capabilities2(), routes: Object.fromEntries(Object.keys(capabilities2().routes).map((r) => [r, routeReport("unsupported", "update_required")])) });
const capabilityRows = () => capabilityRows1().map((d) => ({ ...d, module_update_required: d.device_id === 43, routes: withAuto(d.device_id === 43 ? updateRoutes() : d.routes) }));
const capabilityRows1 = (): { device_id: number; client_id: number; routes: Record<string, { state: string; reason: string | null; adapter_rev?: number; acceptance_tested?: boolean }>; [k: string]: unknown }[] => [
  { device_id: 42, device_name: "CONTOSO-LT-014", client_id: 7, client_name: "Contoso", matrix_rev: "2026-12-08.1", updated_at: iso(-240),
    routes: { native_uac: { state: "certified", reason: null, adapter_rev: 1, acceptance_tested: false }, managed_launch: { state: "certified", reason: null }, fixed_task: { state: "certified", reason: null }, technician_login: { state: "unsupported", reason: "credential_providers" } } },
  { device_id: 43, device_name: "CONTOSO-WS-002", client_id: 7, client_name: "Contoso", matrix_rev: null, updated_at: null, routes: {} },
  { device_id: 46, device_name: "CONTOSO-DC-01", client_id: 7, client_name: "Contoso", matrix_rev: "2026-12-08.1", updated_at: iso(-7200),
    routes: { native_uac: { state: "unsupported", reason: "product_type" }, managed_launch: { state: "unsupported", reason: "product_type" }, fixed_task: { state: "certified", reason: null } } },
  { device_id: 47, device_name: "CONTOSO-LT-030", client_id: 7, client_name: "Contoso", matrix_rev: "2026-12-01.2", updated_at: iso(-86400),
    routes: { native_uac: { state: "handoff", reason: "handoff" }, managed_launch: { state: "certified", reason: null } } },
  { device_id: 77, device_name: "FAB-PC-1", client_id: 9, client_name: "Fabrikam", matrix_rev: "2026-12-08.1", updated_at: iso(-600),
    routes: { native_uac: { state: "unsupported", reason: "credential_providers" }, managed_launch: { state: "certified", reason: null }, fixed_task: { state: "certified", reason: null } } },
];

/** A rule that adds the native route to an automatic decision (shows the note and the technician-only state); its pilot ended. */
const nativeRule = () => ({
  ...rule, id: 42, name: "Contoso diagnostics from the elevation prompt", state: "published", revision: 1, published_revision: 1, revision_state: "published",
  routes: ["managed_launch", "native_uac"], pilot_until: iso(-86400), pilot_expired_at: iso(-86340), items_changed: false, needs_second_person: false, source_request_id: 111,
  source_request: { id: 111, requester_sid: PAT.sid, requester_name: PAT.name, device_id: 42, device_name: "CONTOSO-LT-014", client_id: 7 },
  body: { ...ruleBody, id: 42, revision: 1, name: "Contoso diagnostics from the elevation prompt", routes: ["managed_launch", "native_uac"],
    match: { ...ruleBody.match, arguments_exact: "", path: "C:\\Program Files\\Contoso\\diag.exe" } },
  revisions: [{ revision: 1, state: "published", author_name: "Dev Admin", approved_by_name: "Sam Ortiz", published_by_name: "Sam Ortiz", created_at: iso(-86400 * 15) }],
});

/** A draft never published (broad publisher match, any arguments, one device), and a plain deny rule in force everywhere. */
const draftRule = () => ({
  ...rule, id: 43, client_id: 9, client_name: "Fabrikam", name: "Fabrikam label printer tools", state: "draft", revision: 1, published_revision: null, revision_state: "draft",
  scope_type: "device", scope_id: 77, scope_name: "FAB-PC-1", action: "support_approval", kind: "app", routes: ["managed_launch"], pilot_until: null, pilot_expired_at: null,
  items_changed: false, needs_second_person: false, submitted_at: null, published_at: null, source_request_id: null, source_request: null, editor_ids: [1],
  body: { ...ruleBody, id: 43, revision: 1, client_id: 9, name: "Fabrikam label printer tools", purpose: "Label printer updates from the vendor.", scope_type: "device", scope_id: 77,
    action: "support_approval", requester_sids: [PAT.sid, "S-1-5-21-9-9-9-1200"], review_date: null,
    match: { sha256: [], signer_subject: ["CN=Label Vendor Inc., O=Label Vendor Inc., C=US"], signer_thumbprint: [], item_ids: [], arguments_exact: null } },
  revisions: [{ revision: 1, state: "draft", author_name: "Dev Admin", created_at: iso(-5400) }],
});
const denyRule = () => ({
  ...rule, id: 44, client_id: null, client_name: null, name: "Never elevate legacy script hosts", state: "published", revision: 1, published_revision: 1, revision_state: "published",
  scope_type: "global", scope_id: null, scope_name: "All clients", action: "deny", kind: "app", routes: ["managed_launch", "native_uac"], pilot_until: null, pilot_expired_at: null,
  items_changed: false, needs_second_person: false, source_request_id: null, source_request: null, editor_ids: [],
  body: { ...ruleBody, id: 44, revision: 1, client_id: null, name: "Never elevate legacy script hosts", purpose: "Script hosts are not needed as administrator.", scope_type: "global", scope_id: null,
    action: "deny", routes: ["managed_launch", "native_uac"], review_date: "2026-11-30", user_message: "Ask IT for another way to do this.",
    match: { sha256: [SHA], signer_subject: [], signer_thumbprint: [], item_ids: [], arguments_exact: null } },
  revisions: [{ revision: 1, state: "published", author_name: "Dev Admin", approved_by_name: "Sam Ortiz", published_by_name: "Sam Ortiz", created_at: iso(-86400 * 60) }],
});

// localStorage "kj-jit-mock-signedout" = "1" starts signed out, to try the sign-in round trip (the QR page). Set in
// installJitDevMock: nothing in this file may run at import time, or the production build could not drop it.
let signedIn = true;
/** Device 48's native route hold, until a technician clears it in the preview. */
let hold48 = true;
let hold50 = true;

function answer(method: string, path: string, query: URLSearchParams, reqBody: Record<string, unknown> | null = null): unknown {
  if (path === "/auth/login" && method === "POST") {
    signedIn = true;
    try {
      localStorage.removeItem("kj-jit-mock-signedout");
    } catch { /* storage unavailable */ }
    return { ok: true };
  }
  if (path === "/jit/keys") {
    return {
      items: [
        { key_id: "a1b2c3d4e5f60718", purpose: "policy", state: "active", created_at: iso(-86400 * 40), devices_pinned: 48 },
        { key_id: "0f1e2d3c4b5a6978", purpose: "grant", state: "active", created_at: iso(-3600), replaces_key_id: "99aa88bb77cc66dd", devices_pinned: 45 },
        { key_id: "99aa88bb77cc66dd", purpose: "grant", state: "retiring", created_at: iso(-86400 * 40), devices_pinned: 3 },
      ],
      total: 3,
    };
  }
  if (path === "/jit/keys/rotate") return { purpose: "policy", old_key_id: "a1b2c3d4e5f60718", new_key_id: "5e6f7a8b9c0d1e2f", sent: 46 };
  if (/^\/jit\/keys\/[0-9a-f]+\/retire$/.test(path)) return { key_id: path.split("/")[3], purpose: "grant", devices_revoked: 3 };
  if (path === "/me/totp/setup") return { secret: "JBSWY3DPEHPK3PXP", url: "otpauth://totp/IT-Kajigger:dev?secret=JBSWY3DPEHPK3PXP&issuer=IT-Kajigger" };
  if (path === "/auth/status") return { needs_setup: false, user: signedIn ? user : null, company_name: "Dev MSP", logo_url: "", mode: "msp", version: "dev" };
  if (path === "/dashboard") return { counts: {} };
  if (/^\/clients\/\d+$/.test(path)) return { id: Number(path.split("/")[2]), name: path.endsWith("/9") ? "Fabrikam" : "Contoso" };
  if (/^\/clients\/\d+\/overview$/.test(path)) return { counts: {}, expiring: [] };
  if (path === "/clients") return { items: [{ id: 7, name: "Contoso" }, { id: 9, name: "Fabrikam" }], total: 2 };
  if (path === "/users") return { items: [{ id: 1, name: "Dev Admin", email: "", role: "admin", disabled: false }, { id: 5, name: "Sam Ortiz", email: "", role: "technician", disabled: false }], total: 2 };
  if (path === "/jit/virustotal") {
    return { enabled: true, has_api_key: true, tier: "public", per_minute: 4, per_day: 500, deny_at_malicious: 3, review_at_malicious: 1, review_at_suspicious: 1, revoke_on_detection: true, deny_on_reputation_unavailable: false, usage: { today: 37, minute: 1, last_error: "Rate limited (429)", last_error_at: iso(-3600), key_invalid: false } };
  }
  if (path === "/jit/virustotal/test") return { ok: true, message: "EICAR test file found: 66 engines." };
  if (path.startsWith("/jit/reputation/")) return path.endsWith(SHA) ? { source: "virustotal", state: "found", malicious: 0, suspicious: 0, harmless: 0, undetected: 72, last_analysis_at: iso(-86400) } : { source: "virustotal", state: "unavailable", reason: "not_looked_up" };
  if (/^\/jit\/requests\/\d+\/reputation\/refresh$/.test(path)) return { request_id: 101, reputation: evidence.reputation };
  if (path === "/jit/summary") return { awaiting_approval: 2, awaiting_security_review: 1, active_leases: 1, key_changes: 1, key_change_devices: [{ device_id: 43, device_name: "CONTOSO-WS-002", client_id: 7, client_name: "Contoso", pending_since: iso(-700) }], policy_unacknowledged: 3, global_halt: false, closure_unverified: 1, disposal_open: 2 };
  if (path === "/jit/requests") {
    const states = (query.get("state") ?? "").split(",").filter(Boolean);
    // #140 starts waiting 20 seconds after the page loaded: the waiting toast announces it on the next poll.
    const late = Date.now() + skewMs - now > 20_000 ? [{ ...rows[0]!, id: 140, display_name: "Contoso Tax Tool", requester_name: "sam", version: 1, ask_count: 1, created_at: iso(20), last_seen_at: iso(20), flags: [] }] : [];
    const items = [...late, ...rows, ...nativeRows()].filter((r) => !states.length || states.includes(r.state)).filter((r) => query.get("evidence") !== "problem" || r.flags.some((f) => PROBLEM_FLAGS.includes(f)));
    return { items, total: items.length };
  }
  const req = /^\/jit\/requests\/(\d+)$/.exec(path);
  if (req) {
    const n = nativeRows().find((x) => String(x.id) === req[1]);
    // #117: a native_uac request whose prompt block is missing; the approve dialog must refuse, not fall back.
    if (req[1] === "117") return { ...nativeDetail(nativeRows()[1]!), id: 117, display_name: "Missing prompt block", native: null, evidence: null };
    return n ? nativeDetail(n) : detail(Number(req[1]));
  }
  if (path === "/jit/requests/113/decide") throw { status: 409, error: "A COM elevation prompt cannot be approved on this route.", code: "unsupported_route" };
  const nativeDecide = /^\/jit\/requests\/(11[0-68]|12[1-9]|130)\/decide$/.exec(path);
  if (nativeDecide) {
    const id = Number(nativeDecide[1]);
    // The acknowledgments the server enforces (rerun ruling, section 3; placeholder field names), and the invalid record.
    if (id === 126) throw { status: 409, error: "A native request cannot be identified.", code: "bad_request" };
    if ((id === 127 && hold48) || id === 128 || (id === 129 && hold50)) throw { status: 409, error: "The device's native route is held.", code: "native_route_held" };
    if (reqBody?.action === "approve" && (id === 110 || id === 130) && reqBody.acknowledge_no_verified_publisher !== true) throw { status: 400, error: "Acknowledge that Windows shows no verified publisher." };
    if (reqBody?.action === "approve" && id === 125 && reqBody.acknowledge_publisher_inconsistent !== true) throw { status: 400, error: "Acknowledge that the location does not name the program Windows will start." };
    return { decision_id: 20 + id, grant_state: "none", decision: { state: "redeemable", redeem_until: iso(120), slot_id: `slot-${id}`, route: "native_uac" }, continuation: id === 111 && reqBody?.continuation === "auto" ? "auto" : "user_yes" };
  }
  // Request 102 changed underneath: deciding on it answers 409, to show the conflict handling.
  if (path === "/jit/requests/102/decide" || path === "/jit/requests/102/claim") throw 409;
  // #501's refusal names a route with a hidden direction character, as a device could report it.
  if (path === "/jit/leases/501/renew") throw { status: 409, error: "renewal refused: the lease's route managed\u202Elaunch cannot be renewed as task", code: "grant_refused" };
  // #515 has no renew_max_deadline: the dialog cannot see the maximum, and the server refuses with its own reason.
  if (path === "/jit/leases/515/renew") throw { status: 409, error: "renewal refused: the renewal would pass the maximum of 20 minutes for this access", code: "grant_refused" };
  if (/^\/jit\/leases\/\d+\/renew$/.test(path)) return { id: 501, decision_id: 11, grant_state: "issued", requested_deadline: iso(1500) };
  if (/^\/jit\/requests\/\d+\/decide$/.test(path)) return { decision_id: 10, grant_state: "issued" };
  if (/^\/jit\/requests\/\d+\/rule-draft$/.test(path)) return rule;
  if (path === "/jit/leases") {
    const states = (query.get("state") ?? "").split(",").filter(Boolean);
    const access = query.get("access");
    const disposal = query.get("disposal");
    const all: { state: string; disposal?: { state: string } }[] = [...leases, ...nativeLeases()];
    const items = all.filter((l) => (!states.length || states.includes(l.state))
      && (access !== "unverified" || l.state === "closure_unverified")
      && (disposal !== "open" || ["pending", "retrying", "intervention"].includes(l.disposal?.state ?? "")));
    return { items, total: items.length };
  }
  const lease = /^\/jit\/leases\/(\d+)$/.exec(path);
  if (lease) {
    const nl = nativeLeases().find((x) => String(x.id) === lease[1]);
    if (nl) return { ...nl, temp_account: nl.account ? [nl.account] : [], process: nl.workload?.first_process ?? null, children: nl.workload?.untracked ?? [] };
    const l = leases.find((x) => String(x.id) === lease[1]) ?? leases[0]!;
    return { ...l, temp_account: l.account ? [l.account] : [], process: null, children: [] };
  }
  if (path === "/jit/rules") {
    const state = query.get("state");
    const items = [rule, taskRule(), nativeRule(), draftRule(), denyRule()].filter((r) => !state || r.state === state);
    return { items, total: items.length };
  }
  if (/^\/jit\/rules\/43(\/\w+)?$/.test(path)) return draftRule();
  if (/^\/jit\/rules\/44(\/\w+)?$/.test(path)) return denyRule();
  if (/^\/jit\/rules\/42(\/\w+)?$/.test(path)) return nativeRule();
  if (path === "/jit/capabilities") {
    const route = query.get("route") || "native_uac";
    const state = query.get("state");
    const reason = query.get("reason");
    const clientId = query.get("client_id");
    const items = capabilityRows().filter((d) => {
      const x = (d.routes as Record<string, { state: string; reason: string | null } | undefined>)[route];
      return (!state || x?.state === state) && (!reason || x?.reason === reason) && (!clientId || String(d.client_id) === clientId);
    });
    return {
      items, total: items.length,
      inactive_rules: [{ rule_id: 42, name: "Contoso diagnostics from the elevation prompt", route: "native_uac", devices: 3, reasons: ["os_build", "product_type", "handoff"] }],
    };
  }
  if (/^\/jit\/rules\/41(\/\w+)?$/.test(path)) return taskRule();
  if (path === "/jit/rules/simulate") {
    return {
      devices: [{ id: 42, name: "CONTOSO-LT-014", client_id: 7, jit_registered: true }, { id: 43, name: "CONTOSO-WS-002", client_id: 7, jit_registered: false }], device_count: 48,
      requests: [{ request_id: 88, device_id: 42, client_id: 7, display_name: "Contoso Setup", state: "approved", created_at: iso(-86400 * 3), original_result: "support_approval", effective_result: "auto_approve", changed: true }],
      request_count: 1, changed_count: 1, needs_second_person: true, in_bundle: true,
    };
  }
  if (/^\/jit\/rules\/\d+(\/\w+)?$/.test(path)) return rule;
  if (path === "/jit/catalog") {
    const cat = (c: { kind: string; adapter?: string | null }) => (c.kind === "app" ? "applications" : c.adapter === "software.install" ? "software" : c.adapter === "network.set_dns" ? "settings" : c.adapter === "diagnostics.collect" ? "diagnostics" : "tasks");
    const wanted = (query.get("category") ?? "").split(",").filter(Boolean);
    const items = catalog.map((c) => ({ ...c, category: cat(c) })).filter((c) => !wanted.length || wanted.includes(c.category));
    return { items, total: items.length };
  }
  if (path === "/jit/blocklist") {
    return {
      items: [{
        id: 1, client_id: null, name: "Default deny elevation", description: "Seeded profile", enforcement: "deny_elevation", enabled: true, builtin: true,
        entries: [
          { id: 12, revision: 1, category: "script_host", match: { original_filename: ["mshta.exe"], signer_subject_sha256: ["a".repeat(64)] }, user_message: "", note: "Legacy script host.", placeholder: true, enabled: true },
          { id: 13, revision: 2, category: "build_tools", match: { sha256: [SHA] }, user_message: "Not allowed.", note: "", placeholder: false, enabled: false },
        ],
      }],
      total: 1,
      blocked_digests: [{ id: 4, client_id: null, sha256: "b".repeat(64), reason: "Incident 2026-11-30", created_by_name: "Dev Admin", created_at: iso(-86400) }],
      note: "Deny elevation is not execution blocking.",
    };
  }
  if (path === "/jit/exceptions") {
    return { items: [{ id: 1, scope_type: "client", scope_id: 7, client_id: 7, client_name: "Contoso", restriction: "require_scan", sha256: [SHA], justification: "Defender replaced by another product on these devices until March.", owner_name: "Dev Admin", expires_at: iso(86400 * 20), created_at: iso(-86400), active: true }], total: 1 };
  }
  if (path === "/jit/settings") {
    const global = { app_max_s: 1800, techmode_convenience_ok: true, company_name: "Dev MSP",
      route_overrides: [{ route: "technician_login", min_build: "26100", max_build: "26100.9999", reason: "Sign-in tile regression on this build" }] };
    // Contoso continues native prompts without a second Yes; Fabrikam lets a technician review unidentified prompts.
    const cid = query.get("client_id");
    const client = cid === "7" ? { app_max_s: 900, native_auto_continue: "on", route_overrides: [{ route: "native_uac", min_build: null, max_build: "22631", reason: null }] } : cid === "9" ? { native_unidentified: "technician" } : cid ? { app_max_s: 900 } : null;
    return { global, client, effective: { ...defaults, ...global, ...client, route_overrides: [...global.route_overrides, ...(client?.route_overrides ?? [])] }, defaults, limits: { ...limits, native_wait_s: { min: 30, max: 105, stricter: "lower" }, attempt_grant_s: { min: 1, max: 60, stricter: "lower" } } };
  }
  if (path === "/jit/guardrails") {
    return {
      items: [{ id: 1, scope_type: "global", scope_id: null, client_id: null, guardrails: { require_scan: true } },
        // Folder and device overrides (Settings > Guardrails list them).
        { id: 2, scope_type: "folder", scope_id: 31, client_id: 7, client_name: "Contoso", scope_name: "Contoso / Finance", guardrails: { deny_on_scan_unavailable: true, require_strict_descendants: false } },
        { id: 3, scope_type: "device", scope_id: 42, client_id: 7, client_name: "Contoso", scope_name: "CONTOSO-LT-014", guardrails: { offline_allow_vm: true } }],
      total: 3, defaults: { require_scan: false, deny_on_scan_unavailable: false, deny_unsigned_auto: true, require_strict_descendants: false, offline_allow_vm: false },
    };
  }
  if (path === "/jit/audit") {
    return {
      items: [
        { id: 1, seq: 1047, device_id: 42, device_name: "CONTOSO-LT-014", client_id: 7, request_id: 99, kind: "lease.closure_unverified", body: body("lease.closure_unverified", "Device", { reason: "The device went offline before it reported the account disabled" }), hash: "c".repeat(64), prev_hash: "d".repeat(64), created_at: iso(-5300), chain_ok: true },
        { id: 4, seq: 13, device_id: 43, device_name: "CONTOSO-WS-002", client_id: 7, request_id: null, kind: "broker.update_required", body: body("broker.update_required", "Device", { key_id: "0a1b2c3d4e5f6071", broker_version: "0.1.24", proto: 1 }), hash: "e".repeat(64), prev_hash: "f".repeat(64), created_at: iso(-650), chain_ok: true },
        { id: 2, seq: 12, device_id: 43, device_name: "CONTOSO-WS-002", client_id: 7, request_id: null, kind: "broker.key_changed", body: body("broker.key_changed", "Device"), created_at: iso(-700), chain_ok: false },
        { id: 3, seq: 5, device_id: 0, client_id: null, request_id: null, kind: "settings.changed", body: body("settings.changed", "Dev Admin", { client_id: null }), created_at: iso(-60), chain_ok: true },
        ...nativeAudit(),
      ],
      total: 4 + nativeAudit().length, chains: { "42": true, "43": false, "0": true },
      full_verification: query.get("full") === "1"
        ? { "42": { verified_at: iso(0), ok: true }, "43": { verified_at: iso(0), ok: false }, "0": { verified_at: iso(0), ok: true } }
        : { "42": { verified_at: iso(-86400), ok: true }, "43": null, "0": null },
    };
  }
  // Devices 44 and 45 load as removed (retired key): 44 trusts the next key on first use, 45 had a key rejected since.
  // Device 48 sends a partial capability report: its tab must still render, with "Not reported" where fields are missing.
  // Device 50 is the same device held after a repeated "not seen" (contract item 86): the hold names no program.
  const clear = /^\/jit\/devices\/(48|50)\/native-hold\/clear$/.exec(path);
  if (clear) {
    if (typeof reqBody?.note !== "string" || reqBody.note.trim().length < 10) throw { status: 400, error: "A note of at least 10 characters is required." };
    if (clear[1] === "48") hold48 = false;
    else hold50 = false;
    return {};
  }
  const heldDevice = /^\/jit\/devices\/(48|50)$/.exec(path);
  if (heldDevice) {
    const id = Number(heldDevice[1]);
    const hold = id === 48
      ? (hold48 ? { since: iso(-1797), reason: "native_mismatch", request_id: 109, lease_id: "b17c", image: `C:\\Users\\pat\\${FA_DOCS}\\setup.exe`, sha256: "9".repeat(64) } : null)
      : (hold50 ? { since: iso(-600), reason: "first_process_unseen_repeated", request_id: 115, lease_id: null } : null);
    return {
      device_id: id, client_id: 7, device_name: `CONTOSO-LT-0${id}`, registered: true, key_id: "48aa48aa48aa48aa", key_state: "approved", broker_version: "0.1.26",
      os: { build: "26100", product_type: "workstation", arch: "x64" }, module_update_required: false,
      capabilities: { v: 2, routes: { native_uac: { state: "certified" }, managed_launch: "garbage" }, surfaces: [null, { surface: "manifest_elevation" }] },
      capabilities_readable: true, capabilities_rev: 1,
      policy_status: "ok", policy_current: true, policy_revision_sent: 1765040100, policy_revision_acked: 1765040100,
      last_state: { supervisor: "running", halted: false, clock: { rollback_detected: false } }, last_state_at: iso(-30), registered_at: iso(-86400), platform_refused: null, halted: false,
      module: { installed: true, version: "0.1.26", broker: "running", supervisor: "running", credential_provider: true, elevation_provider: true, error: null },
      rmm_policy: { jit_enabled: true, qr_login: false, native_uac: true },
      native_hold: hold,
      settings: { qr_login: false, techmode: true, techmode_convenience_ok: true, techmode_default_minutes: 15, techmode_max_minutes: 60 },
      leases: nativeLeases().filter((l) => l.id === (id === 48 ? 516 : 515)), techmode: [], temp_accounts: [], pending_requests: [],
    };
  }
  const removed = /^\/jit\/devices\/(44|45)$/.exec(path);
  if (removed) {
    const id = Number(removed[1]);
    return {
      device_id: id, client_id: 7, device_name: id === 44 ? "CONTOSO-LT-021" : "CONTOSO-LT-022", registered: true, key_id: "7c41d09e2b6a5f38",
      key_state: "retired", retired_at: iso(-3600), first_use_after_retire: id === 44, pending_key_id: null, pending_since: null, broker_version: "0.1.31",
      os: { build: "26100", product_type: "workstation", arch: "x64" },
      capabilities: capabilities2(), capabilities_readable: true, capabilities_rev: 3,
      policy_revision_sent: 1765040100, policy_revision_acked: 1765040100, policy_status: "ok", policy_current: true,
      last_state: { supervisor: "stopped", halted: false, clock: { rollback_detected: false } }, last_state_at: iso(-3610), registered_at: iso(-86400 * 30),
      platform_refused: null, halted: false,
      module: { installed: false, version: null, broker: "missing", supervisor: "missing", credential_provider: false, error: null }, module_reported_at: iso(-3500),
      rmm_policy: { jit_enabled: false, qr_login: false },
      settings: { qr_login: false, techmode: true, techmode_convenience_ok: true, techmode_default_minutes: 15, techmode_max_minutes: 60 },
      leases: [], techmode: [], temp_accounts: [], pending_requests: [],
    };
  }
  if (/^\/jit\/devices\/\d+(\/[\w-]+)?$/.test(path)) {
    // Device 43's module is too old to register: no capability report, no grants, until it is updated.
    const old = path.split("/")[3] === "43";
    // Device 46 has emergency stop on (and an accepted key), to show the stopped state.
    const stopped = path.split("/")[3] === "46";
    return {
      device_id: 42, client_id: 7, device_name: "CONTOSO-LT-014", registered: true, key_id: "fe812c12f3ab4ce6", key_state: stopped ? "approved" : "changed_pending", pending_key_id: stopped ? null : "0a1b2c3d4e5f6071",
      pending_since: iso(-700), broker_version: "0.1.0", os: { build: "26100", product_type: "workstation", arch: "x64" },
      // The report and each route's effective state: on 42 an override turns technician sign-in off for this build.
      // On 43 the server shows every route unsupported with reason update_required.
      capabilities: old ? capabilitiesUpdate() : capabilities2(), capabilities_readable: true, capabilities_rev: old ? 2 : 5,
      routes: withAuto(old ? updateRoutes() : {
        fixed_task: { state: "certified", reason: null, adapter_rev: 1 }, managed_launch: { state: "certified", reason: null, adapter_rev: 1 },
        native_uac: { state: "certified", reason: null, adapter_rev: 1 },
        technician_login: { state: "off", reason: "override" },
      }),
      module_update_required: old,
      capabilities_history: old ? [] : [
        { changed_at: iso(-3600 * 6), matrix_rev: "2026-12-08.1", routes: { native_uac: { state: "certified", reason: null } } },
        { changed_at: iso(-86400 * 3), matrix_rev: "2026-12-01.2", routes: { native_uac: { state: "off", reason: "policy" } } },
      ],
      // On 42 the broker refused the newer revision it was sent (decision 84): its own approvals pause until it accepts one.
      policy_revision_sent: 1765040100, policy_revision_acked: 1765040000, policy_status: old ? "ok" : "malformed", policy_current: false,
      last_state: { supervisor: "stopped", halted: stopped, clock: { rollback_detected: false }, policy_refused_revision: old ? null : 1765040100 }, last_state_at: iso(-30), registered_at: iso(-86400 * 30),
      platform_refused: null, halted: stopped,
      module: { installed: true, version: old ? "0.1.24" : "0.1.26", broker: "running", supervisor: "stopped", credential_provider: false, elevation_provider: !old, error: null }, module_reported_at: iso(-240),
      rmm_policy: { jit_enabled: true, qr_login: true, native_uac: true },
      settings: { qr_login: false, techmode: true, techmode_convenience_ok: true, techmode_default_minutes: 15, techmode_max_minutes: 60 },
      leases: old ? [leases[0], leases.find((l) => l.no_record)!] : [leases[0], ...nativeLeases().slice(0, 2)],
      techmode: [{ id: 3, client_id: 7, device_id: 42, technician_name: "Sam Ortiz", items: ["c-1", "c-3", "c-5", "c-7"], convenience: false, state: "active", started_at: iso(-300), deadline: iso(600), max_deadline: iso(3300) }],
      temp_accounts: [{ name: "itkjjit_3fa91c0d", state: "delete_failed", updated_at: iso(-5000) }],
      pending_requests: [
        { id: 119, kind: "techmode", display_name: "Technician Mode", requester_name: "pat", state: "awaiting_approval", version: 1, created_at: iso(-90), expires_at: iso(1700) },
        { id: 120, kind: "techmode_launch", display_name: "Restart a service: Spooler", requester_name: "pat", state: "awaiting_approval", version: 1, created_at: iso(-30) },
      ],
    };
  }
  if (/^\/rmm\/devices\/\d+$/.test(path)) {
    const id = Number(path.split("/")[3]);
    const hostname = id === 44 ? "CONTOSO-LT-021" : id === 45 ? "CONTOSO-LT-022" : "CONTOSO-LT-014";
    return {
      id, client_id: 7, client_name: "Contoso", hostname, display_name: null, role: "workstation", os_name: "Windows 11 Pro", online: true, approval: "approved",
      health: "healthy", isolation_desired: false, isolation_actual: false, open_alerts: 0, active_threats: 0, software_count: 0, patches_pending: 0, patches_approved: 0,
      patches_failed: 0, jobs_active: 0, open_tickets: 0, connected: true, tags: [], local_ips: [], av: null, inventory: null, metrics: null, patch_summary: null,
    };
  }
  // Challenge IDs starting with "canceled" load as canceled; "stale" ones answer approve and deny with the server's 409.
  if (/^\/jit\/qr\/stale[\w-]*\/(approve|deny)$/.test(path)) throw { status: 409, error: "This sign-in request was canceled on the device, or replaced by a new code. Use the code the device shows now.", code: "stale_state" };
  if (/^\/jit\/qr\/[\w-]+\/approve$/.test(path)) return { challenge_id: path.split("/")[3], state: "approved", grant_state: "issued", grant_refusal: null };
  if (/^\/jit\/qr\/[\w-]+\/deny$/.test(path)) return { challenge_id: path.split("/")[3], state: "denied" };
  if (path.startsWith("/jit/qr/")) {
    return {
      challenge_id: path.split("/")[3], state: path.split("/")[3]!.startsWith("canceled") ? "canceled" : "pending", client_id: 7, client_name: "Contoso", device_id: 42, device_name: "CONTOSO-LT-014", hostname: "CONTOSO-LT-014",
      asset: "A-0042", manufacturer: "HP", model: "EliteBook 840", surface: "logon", expires_at: iso(60), expires_in_s: 60, match_code_length: 6, match_code_required: true,
      attempts: 0, attempts_left: 5, default_minutes: 30, max_minutes: 60,
    };
  }
  if (method !== "GET") return {};
  return { items: [], total: 0 };
}

export function installJitDevMock() {
  let on = false;
  try {
    on = localStorage.getItem("kj-jit-mock") === "1";
  } catch {
    on = false;
  }
  if (!on) return;
  try {
    signedIn = localStorage.getItem("kj-jit-mock-signedout") !== "1";
  } catch {
    signedIn = true;
  }
  const real = window.fetch.bind(window);
  window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url, window.location.origin);
    if (!url.pathname.startsWith("/api/v1/")) return real(input, init);
    const path = url.pathname.slice("/api/v1".length);
    const method = (init?.method ?? "GET").toUpperCase();
    await new Promise((r) => setTimeout(r, 150));
    try {
      let reqBody: Record<string, unknown> | null = null;
      try {
        reqBody = typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : null;
      } catch {
        reqBody = null;
      }
      const out = answer(method, path, url.searchParams, reqBody);
      return new Response(JSON.stringify(out), { status: 200, headers: { "Content-Type": "application/json", Date: new Date(Date.now() + skewMs).toUTCString() } });
    } catch (thrown) {
      // A number is a status with the generic stale answer; an object carries its own status, message, and code.
      const t = typeof thrown === "object" && thrown ? (thrown as { status: number; error: string; code?: string }) : null;
      const body = t ? { error: t.error, code: t.code } : { error: "This request changed since it was loaded.", code: "stale_version" };
      return new Response(JSON.stringify(body), { status: t?.status ?? (Number(thrown) || 500), headers: { "Content-Type": "application/json", Date: new Date(Date.now() + skewMs).toUTCString() } });
    }
  };
  console.info("[dev] Admin access API mock is on (localStorage kj-jit-mock = 1).");
}
