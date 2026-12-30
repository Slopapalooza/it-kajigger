// Admin access (just-in-time administrator rights): the request queue and request records, admin sessions (leases),
// rules, the catalog, the blocklist, the audit chain, settings, signing keys, VirusTotal, and each device's Admin
// Access tab, in the shapes of docs/api/jit.md. The story: three requests wait for a technician (a tax software update
// at Summit Ridge, a receipt printer driver at Harborview's front desk, a label printer utility for a Bluewater
// dispatcher), with a few days of approved, denied, and expired history behind them. UAC prompts (the native route) are
// off by policy in this demo, so no native records appear. Approve, deny, and claim are kept in memory for the visit;
// anything that needs the device answers unavailable(), and other writes answer notSaved().

import { clientName, deviceByName, devices, users, type DemoDevice } from "./base";
import { DemoError, daysAgo, get, iso, list, minutesAgo, notSaved, on, unavailable, type Ctx } from "../server";

type R = Record<string, any>;

const MIN = 60;
const HOUR = 3600;
const DAY = 86400;
/** A timestamp `s` seconds before the demo loaded. */
const ago = (s: number) => iso(-s);
const userName = (id: number) => users.find((u) => u.id === id)!.name;

/** Deterministic hex for digests, hashes, and ids. Not a hash of anything: the demo only needs stable, distinct values. */
function fakeHex(seed: string, len = 64): string {
  let h = 2166136261;
  for (let i = 0; i < seed.length; i++) h = Math.imul(h ^ seed.charCodeAt(i), 16777619);
  let out = "";
  while (out.length < len) {
    h = Math.imul(h ^ (h >>> 13), 1597334677) + out.length;
    out += (h >>> 0).toString(16).padStart(8, "0");
  }
  return out.slice(0, len);
}

const dev = (name: string) => deviceByName(name);
/** The Windows user behind a request: the device's last user, with a made-up SID per client. */
function requester(d: DemoDevice) {
  return { requester_name: d.last_user.split("\\")[1]!, requester_sid: `S-1-5-21-1000000${d.client_id}-2000000${d.client_id}-3000000${d.client_id}-${1100 + d.id}` };
}

// File digests used across requests, catalog items, rules, and reputation answers.
const SHA = {
  tax: fakeHex("tax-suite-2026.3-update"),
  receipt: fakeHex("receipt-printer-driver-5.1"),
  labels32: fakeHex("label-utility-3.2"),
  labels33: fakeHex("label-utility-3.3"),
  pdf: fakeHex("free-pdf-converter-setup"),
  addin: fakeHex("spreadsheet-add-in-installer"),
  imaging: fakeHex("imaging-bridge-8.4"),
  firmware: fakeHex("scanner-firmware-tool-2.7"),
};
const SIGNERS = {
  tax: "CN=Example Tax Software Co., O=Example Tax Software Co., L=Austin, S=Texas, C=US",
  printer: "CN=Example Printer Works Inc., O=Example Printer Works Inc., L=Portland, S=Oregon, C=US",
  labels: "CN=Example Labels Inc., O=Example Labels Inc., L=Atlanta, S=Georgia, C=US",
  imaging: "CN=Example Dental Imaging LLC, O=Example Dental Imaging LLC, L=Seattle, S=Washington, C=US",
  scanner: "CN=Example Handheld Devices Corp., O=Example Handheld Devices Corp., L=Charlotte, S=North Carolina, C=US",
  addin: "CN=Example Spreadsheet Tools Ltd., O=Example Spreadsheet Tools Ltd., L=Boston, S=Massachusetts, C=US",
};
const POLICY_REV = 1765400000;

// ---------------------------------------------------------------- catalog

const categoryOf = (c: { kind: string; adapter?: string | null }) =>
  c.kind === "app" ? "applications" : c.adapter === "software.install" ? "software" : c.adapter === "network.set_dns" ? "settings" : c.adapter === "diagnostics.collect" ? "diagnostics" : "tasks";

type CatalogSeed = [itemId: string, clientId: number | null, kind: "task" | "app", title: string, adapter: string | null, allowed: R, auto: boolean, techmodeOnly: boolean, createdBy: number, daysOld: number];
const catalogSeeds: CatalogSeed[] = [
  ["c-101", null, "task", "Restart the print spooler", "print.restart_spooler", {}, true, false, 1, 120],
  ["c-102", null, "task", "Clear the DNS cache", "network.flush_dns", {}, true, false, 1, 120],
  ["c-103", null, "task", "Renew the network address", "network.renew_dhcp", { adapters: ["*"] }, true, false, 1, 120],
  ["c-104", null, "task", "Collect diagnostics for IT", "diagnostics.collect", {}, false, false, 2, 90],
  ["c-105", null, "task", "Restart a Windows service", "service.restart", { services: ["Spooler", "W32Time", "BITS", "Dnscache"] }, false, true, 1, 90],
  ["c-201", 1, "app", "Tax suite 2026.3 update", null,
    { sha256: SHA.tax, arguments: "/quiet /norestart", display_name: "Tax suite 2026.3 update", path: "C:\\ProgramData\\Brightline\\Packages\\TaxSuite-2026.3-Update.exe" }, false, false, 1, 1],
  ["c-202", 2, "task", "Install the receipt printer driver 5.1", "software.install",
    { path: "C:\\ProgramData\\Brightline\\Packages\\ReceiptPrinterDriver-5.1.msi", sha256: SHA.receipt, type: "msi", properties: ["ALLUSERS=1"], timeout_s: 900 }, false, false, 2, 30],
  ["c-203", 2, "task", "Restart the imaging bridge service", "service.restart", { services: ["ImagingBridge"] }, false, false, 2, 60],
  ["c-204", 2, "task", "Clear a print queue", "print.clear_queue", { printers: ["Front Desk Receipt", "Front Desk Laser", "Operatory 2 Label"] }, false, false, 2, 60],
  ["c-301", 3, "app", "Label printer utility 3.2", null,
    { sha256: SHA.labels32, arguments: "", display_name: "Label printer utility", path: "C:\\Program Files\\Example Labels\\LabelUtility.exe" }, false, false, 4, 75],
  ["c-302", 3, "task", "Switch DNS servers", "network.set_dns",
    { adapters: ["Ethernet", "Wi-Fi"], server_sets: [{ name: "Bluewater DNS", servers: ["10.10.20.10"] }, { name: "Automatic (DHCP)", servers: [] }] }, false, false, 4, 45],
];
const catalog: R[] = catalogSeeds.map(([item_id, client_id, kind, title, adapter, allowed, auto, techmode_only, createdBy, daysOld], i) => ({
  id: i + 1, item_id, client_id, client_name: client_id ? clientName(client_id) : null, kind, title, adapter, allowed, auto, techmode_only, enabled: true,
  revision: daysOld > 60 ? 2 : 1, created_by: createdBy, created_at: daysAgo(daysOld), updated_at: daysAgo(Math.max(1, Math.floor(daysOld / 3))),
  category: categoryOf({ kind, adapter }),
}));

// ---------------------------------------------------------------- the audit chain

/** Every JIT event, in the audit's shape. Request and lease records show their own slice of it. */
const audit: R[] = [];
type Actor = { type: "technician" | "broker" | "system" | "rule"; id?: number | null; name?: string | null };
const BROKER: Actor = { type: "broker" };
const SYSTEM: Actor = { type: "system" };
const tech = (id: number): Actor => ({ type: "technician", id, name: userName(id) });

function event(d: DemoDevice | null, kind: string, at: string, actor: Actor, data: R = {}, requestId: number | null = null, leaseUid: string | null = null) {
  audit.push({
    id: 0, device_id: d?.id ?? 0, seq: 0, client_id: d?.client_id ?? data.client_id ?? null, request_id: requestId, kind, created_at: at,
    device_name: d?.hostname ?? null, chain_ok: true,
    body: {
      device_id: d?.id ?? 0, at, kind, client_id: d?.client_id ?? null, request_id: requestId, actor_type: actor.type, actor_id: actor.id ?? null,
      actor_name: actor.name ?? null, data, ...(leaseUid ? { lease_id: leaseUid } : {}),
    },
  });
}

/** Numbers each device's events in time order and links them into a hash chain. Run after all events exist. */
function sealAudit() {
  audit.sort((a, b) => a.created_at.localeCompare(b.created_at));
  const last = new Map<number, string | null>();
  const seq = new Map<number, number>();
  audit.forEach((r, i) => {
    r.id = i + 1;
    const n = (seq.get(r.device_id) ?? (r.device_id ? 40 : 300)) + 1;
    seq.set(r.device_id, n);
    r.seq = n;
    r.body.seq = n;
    r.prev_hash = last.get(r.device_id) ?? fakeHex(`genesis-${r.device_id}`);
    r.hash = fakeHex(`${r.device_id}-${n}-${r.kind}`);
    last.set(r.device_id, r.hash);
  });
}

const toEvent = (r: R) => ({ id: r.id, device_id: r.device_id, seq: r.seq, kind: r.kind, body: r.body, created_at: r.created_at });

// Every device registered Admin Access when the policy turned it on, about two months ago.
for (const d of devices) {
  event(d, "broker.registered", ago(58 * DAY + d.id * 600), BROKER, { key_id: keyId(d), broker_version: "0.1.4" });
  event(d, "broker.key_approved", ago(58 * DAY + d.id * 600 - 30), SYSTEM, { key_id: keyId(d), note: "First key of a newly registered device" });
}
function keyId(d: DemoDevice) {
  return `dec0de${String(d.id).padStart(10, "0")}`;
}

// ---------------------------------------------------------------- requests

type Evidence = R;
function appEvidence(o: {
  path: string; size: number; sha: string; signer: string | null; product: string; company: string; file: string; version: string; description: string;
  scan: "no_detection" | "unavailable"; realtime: boolean; writable: boolean; fromInternet?: string; reputation: R | null; args: string; type: "exe" | "msi"; at: string;
}): Evidence {
  const dir = o.path.slice(0, o.path.lastIndexOf("\\"));
  return {
    path_requested: o.path, path_resolved: o.path, path_final: `\\\\?\\${o.path}`,
    file_id: { volume_serial: "5ea1d00d", file_id: fakeHex(o.path, 16) }, size: o.size, sha256: o.sha,
    location: o.writable ? { protected: false, staged: true, reasons: ["user_writable_parent"], owner_allowance: false } : { protected: true, staged: false, reasons: [], owner_allowance: false },
    signature: o.signer
      ? { state: "trusted", subject: o.signer, thumbprint: fakeHex(o.signer, 40).toUpperCase(), issuer: "CN=Example Code Signing CA 2024, O=Example Trust Services, C=US", timestamp: daysAgo(40), revocation: "good", source: "embedded" }
      : { state: "unsigned" },
    version: { product_name: o.product, company_name: o.company, original_filename: o.file, file_version: o.version, description: o.description },
    origin: o.fromInternet ? { zone_id: 3, host_url: o.fromInternet, referrer_url: null } : null,
    scan: o.scan === "no_detection"
      ? { engine: "defender", result: "no_detection", threat: null, engine_version: "1.1.24090.11", signatures_version: "1.421.1802.0", at: o.at }
      : { engine: "defender", result: "unavailable", threat: null, engine_version: null, signatures_version: null, at: o.at },
    posture: { defender_active: o.realtime, realtime: o.realtime, quarantined: false },
    reputation: o.reputation,
    arguments: { exact: o.args, display: o.args, exact_hidden: false, redacted: 0, truncated: false, exact_length: o.args.length },
    working_dir: dir, file_type: o.type, collected_at: o.at,
  };
}
const vt = (malicious: number, suspicious: number, undetected: number, analyzedDaysAgo: number, fetched: string) => ({
  source: "virustotal", state: "found", reason: null, malicious, suspicious, harmless: 0, undetected, last_analysis_at: daysAgo(analyzedDaysAgo), fetched_at: fetched, link: null,
});
const vtNotFound = (fetched: string) => ({ source: "virustotal", state: "not_found", reason: null, malicious: null, suspicious: null, harmless: null, undetected: null, last_analysis_at: null, fetched_at: fetched, link: null });

const trace = (o: { rule?: [number, number, string, string]; guardrail?: [string, string, string]; result: string; defaultDetail?: string }) => [
  { step: "identity", subject: null, result: "pass", detail: "Device approved, Admin Access registered, device key accepted." },
  { step: "halt", subject: null, result: "pass", detail: "Emergency stop is off." },
  { step: "hard_deny", subject: "bl-1", result: "no_match", detail: "Not on the Default deny elevation list." },
  ...(o.guardrail ? [{ step: "guardrail", subject: o.guardrail[0], result: o.guardrail[1], detail: o.guardrail[2] }] : []),
  ...(o.rule ? [{ step: "rule", subject: `r-${o.rule[0]}@${o.rule[1]}`, result: o.rule[2], detail: o.rule[3] }] : []),
  ...(o.result === "support_approval" && !o.rule?.[2].startsWith("match") ? [{ step: "default", subject: null, result: "match", detail: o.defaultDetail ?? "No rule decided the request, so a technician decides." }] : []),
  { step: "result", subject: null, result: o.result, detail: null },
];

const requests: R[] = [];
let decisionSeq = 400;
let slotSeq = 0;

type ReqSeed = {
  id: number; device: string; kind: "app" | "task"; title: string; state: string; createdAgo: number; askCount?: number; flags?: string[]; evaluation: string;
  itemId?: string; sha?: string | null; reason?: string | null; ticketRef?: string | null; evidence?: Evidence | null; trace: R[]; source: string; maxSeconds: number;
  claimedBy?: number; reasonCode?: string | null; userMessage?: string | null;
};
function addRequest(s: ReqSeed): R {
  const d = dev(s.device);
  const created = ago(s.createdAgo);
  const open = s.state === "awaiting_approval";
  const route = s.kind === "app" ? "managed_launch" : "fixed_task";
  const r: R = {
    id: s.id, client_id: d.client_id, client_name: d.client_name, device_id: d.id, device_name: d.hostname, device_online: d.online, ...requester(d),
    kind: s.kind, display_name: s.title, state: s.state, version: open ? (s.claimedBy ? 2 : 1) : 3, ask_count: s.askCount ?? 1, created_at: created,
    last_seen_at: ago(Math.max(0, s.createdAgo - ((s.askCount ?? 1) - 1) * 240)), expires_at: open ? iso(30 * MIN - s.createdAgo) : null,
    claimed_by: s.claimedBy ? userName(s.claimedBy) : null, claimed_by_id: s.claimedBy ?? null, flags: s.flags ?? [], reason_code: s.reasonCode ?? null,
    needs_security: false, approve_needs_security: false, sha256: s.sha ?? null, item_id: s.itemId ?? null, evaluation: s.evaluation, route,
    decision_state: null, redeem_until: null, next_action: open ? "wait" : "none", evidence_class: null,
    // Detail fields.
    attempts: [], local_id: fakeHex(`local-${s.id}`, 4), logon_id: `0x00000000000${(s.id * 7919).toString(16).toUpperCase()}`, session_id: 1,
    manifest_digest: fakeHex(`manifest-${s.id}`), params: null, reason: s.reason ?? null, ticket_ref: s.ticketRef ?? null, ticket_id: null, ticket_number: null,
    ticket_subject: null, evidence: s.evidence ?? (s.kind === "task" ? {} : null), trace: s.trace,
    eval_result: {
      action: s.evaluation, reason_code: null, user_message: null, rule_id: null, rule_revision: null, max_seconds: s.maxSeconds, child_policy: "none",
      required_enforcement: "baseline", flags: s.flags ?? [], notices: [],
    },
    local_decision: null, user_message: s.userMessage ?? null, decision_id: null, cooldown_until: null, linked_from: null, updated_at: created,
    device_serial: d.serial, device_folder_id: null, device_folder_name: null, source: s.source, decisions: [], grants: [], leases: [], native: null,
  };
  requests.push(r);
  event(d, "request.created", created, BROKER, { message: s.source === "catalog" ? "Request from the Admin Access app catalog" : "Request from the right-click menu in Explorer", display_name: s.title }, s.id);
  for (let n = 2; n <= (s.askCount ?? 1); n++) event(d, "request.updated", ago(s.createdAgo - (n - 1) * 240), BROKER, { message: "The user asked again; joined to this request", ask_count: n }, s.id);
  return r;
}

/** Records a decision (technician or rule) and its approval, and moves the request on. */
function decide(r: R, o: { actor: Actor; ruleId?: number; ruleRevision?: number; action: "approve" | "deny"; agoS: number; minutes?: number; userNote?: string; internalNote?: string }) {
  const d = devices.find((x) => x.id === r.device_id)!;
  const id = ++decisionSeq;
  const at = ago(o.agoS);
  const approve = o.action === "approve";
  const slot = approve ? `slot-${++slotSeq}` : null;
  r.version += 2;
  r.expires_at = null;
  r.decisions.push({
    id, kind: r.kind, actor_type: o.actor.type, user_id: o.actor.id ?? null, user_name: o.actor.name ?? null,
    action: o.ruleId ? (approve ? "auto_approve" : "deny") : o.action, rule_id: o.ruleId ?? null, rule_revision: o.ruleRevision ?? null,
    minutes: approve ? o.minutes ?? Math.round(r.eval_result.max_seconds / 60) : null, request_version: r.version - 1, user_note: o.userNote ?? null,
    internal_note: o.internalNote ?? null, grant_state: approve ? "issued" : "none", grant_refusal: null, created_at: at,
    state: approve ? "spent" : null, redeem_until: approve ? ago(o.agoS - 5 * MIN) : null, slot_id: slot, route: r.route,
    limits: approve ? { execution_seconds: (o.minutes ?? Math.round(r.eval_result.max_seconds / 60)) * 60, child_policy: "none", child_policy_enforced: r.route === "managed_launch", max_launches: 1 } : null,
    continuation: null,
  });
  r.decision_id = id;
  r.updated_at = at;
  if (o.ruleId) Object.assign(r.eval_result, { rule_id: o.ruleId, rule_revision: o.ruleRevision });
  event(d, "decision.recorded", at, o.actor, { decision_id: id, action: approve ? "approve" : "deny", ...(o.ruleId ? { rule_id: o.ruleId } : {}), ...(o.userNote ? { note: o.userNote } : {}) }, r.id);
  if (!approve) {
    r.state = "denied";
    r.user_message = o.userNote ?? null;
    r.cooldown_until = ago(o.agoS - 5 * MIN);
    return null;
  }
  r.state = "approved";
  r.decision_state = "spent";
  const grantId = `g-${fakeHex(`grant-${r.id}`, 8)}`;
  r.grants.push({
    id: grantId, decision_id: id, type: r.kind === "task" ? "task" : "app", state: "consumed", execution_seconds: (o.minutes ?? Math.round(r.eval_result.max_seconds / 60)) * 60,
    redeem_by: ago(o.agoS - 5 * MIN), redeemed_at: ago(o.agoS - 20), lease_uid: null, created_at: at, attempt_id: `a-${r.id}-1`, slot_id: slot, route: r.route,
  });
  r.attempts.push({
    attempt_id: `a-${r.id}-1`, decision_id: id, route: r.route, state: "released", manifest_digest: r.manifest_digest, intent_id: null, grant_id: grantId,
    lease_uid: null, reason_code: null, created_at: ago(o.agoS - 10), expires_at: ago(o.agoS - 70),
  });
  event(d, "grant.issued", ago(o.agoS - 2), SYSTEM, { grant_id: grantId, decision_id: id }, r.id);
  event(d, "grant.consumed", ago(o.agoS - 20), BROKER, { grant_id: grantId }, r.id);
  return grantId;
}

// Waiting for a technician.
const taxRequest = addRequest({
  id: 1051, device: "SRA-LT-202", kind: "app", title: "Tax suite 2026.3 update", state: "awaiting_approval", createdAgo: 18 * MIN, askCount: 2, flags: ["user_writable"],
  evaluation: "support_approval", sha: SHA.tax, source: "context_menu", maxSeconds: 1800, ticketRef: null,
  reason: "Annual update for the tax software. It has to be installed before e-filing opens for the season, and it asks for administrator rights.",
  evidence: appEvidence({
    path: "C:\\Users\\kokafor\\Downloads\\TaxSuite-2026.3-Update.exe", size: 412_384_920, sha: SHA.tax, signer: SIGNERS.tax, product: "Tax Suite 2026",
    company: "Example Tax Software Co.", file: "TaxSuite-Update.exe", version: "2026.3.0.118", description: "Tax Suite update installer", scan: "no_detection", realtime: true,
    writable: true, fromInternet: "https://downloads.example-taxsoftware.example/2026/TaxSuite-2026.3-Update.exe", reputation: vt(0, 0, 72, 9, ago(18 * MIN - 20)),
    args: "", type: "exe", at: ago(18 * MIN - 15),
  }),
  trace: trace({ rule: [63, 1, "skipped", "Revision 1 is in review, not published yet."], result: "support_approval" }),
});
const receiptRequest = addRequest({
  id: 1052, device: "HVD-LT-202", kind: "app", title: "Receipt printer driver 5.1 setup", state: "awaiting_approval", createdAgo: 7 * MIN, flags: ["scan_unavailable", "user_writable"],
  evaluation: "support_approval", sha: SHA.receipt, source: "context_menu", maxSeconds: 900, claimedBy: 2,
  reason: "The receipt printer at the front desk stopped printing after the last Windows update. The printer company's site says to install this driver.",
  evidence: appEvidence({
    path: "C:\\Users\\frontdesk\\Downloads\\ReceiptPrinterDriver_5.1_Setup.exe", size: 38_912_448, sha: SHA.receipt, signer: SIGNERS.printer, product: "Receipt Printer Driver",
    company: "Example Printer Works Inc.", file: "RPDSetup.exe", version: "5.1.0.4", description: "Receipt printer driver setup", scan: "unavailable", realtime: false,
    writable: true, fromInternet: "https://support.example-printerworks.example/drivers/ReceiptPrinterDriver_5.1_Setup.exe", reputation: vtNotFound(ago(7 * MIN - 20)),
    args: "", type: "exe", at: ago(7 * MIN - 12),
  }),
  trace: trace({ guardrail: ["require_scan", "downgraded", "No scan result: Microsoft Defender real-time protection is off on this device."], result: "support_approval" }),
});
receiptRequest.eval_result.notices = ["No malware scan result: Microsoft Defender real-time protection is off on this device, so the file was not scanned."];
event(dev("HVD-LT-202"), "request.updated", ago(5 * MIN), tech(2), { message: "Claimed by Priya Shah" }, 1052);
addRequest({
  id: 1053, device: "BWL-LT-201", kind: "app", title: "Label printer utility 3.3", state: "awaiting_approval", createdAgo: 3 * MIN, flags: ["user_writable"],
  evaluation: "support_approval", sha: SHA.labels33, source: "context_menu", maxSeconds: 1800, ticketRef: "Carrier label change",
  reason: "The carrier changed its shipping label format. The new templates only open in version 3.3 of the label utility.",
  evidence: appEvidence({
    path: "C:\\Users\\dispatch1\\Downloads\\LabelUtility-3.3-Setup.exe", size: 96_221_184, sha: SHA.labels33, signer: SIGNERS.labels, product: "Label Utility",
    company: "Example Labels Inc.", file: "LabelUtilitySetup.exe", version: "3.3.0.2210", description: "Label Utility setup", scan: "no_detection", realtime: true,
    writable: true, fromInternet: "https://www.example-labels.example/downloads/LabelUtility-3.3-Setup.exe", reputation: vt(0, 0, 70, 3, ago(3 * MIN - 20)),
    args: "", type: "exe", at: ago(3 * MIN - 10),
  }),
  trace: trace({ rule: [62, 1, "no_match", "The file's SHA-256 is not the one the rule allows (version 3.2)."], result: "support_approval" }),
});

// History: approved, denied, expired.
const firmwareRequest = addRequest({
  id: 1050, device: "BWL-LT-202", kind: "app", title: "Handheld scanner firmware tool 2.7", state: "awaiting_approval", createdAgo: 52 * MIN, evaluation: "support_approval", sha: SHA.firmware,
  source: "context_menu", maxSeconds: 3600, reason: "Two of the warehouse handheld scanners need the new firmware before the evening shift.",
  evidence: appEvidence({
    path: "C:\\Program Files\\Example Handheld\\FirmwareTool\\FirmwareTool.exe", size: 22_544_384, sha: SHA.firmware, signer: SIGNERS.scanner, product: "Handheld Firmware Tool",
    company: "Example Handheld Devices Corp.", file: "FirmwareTool.exe", version: "2.7.1.0", description: "Firmware update tool", scan: "no_detection", realtime: true,
    writable: false, reputation: vt(0, 0, 71, 20, ago(52 * MIN - 20)), args: "", type: "exe", at: ago(52 * MIN - 10),
  }),
  trace: trace({ result: "support_approval" }),
});
const firmwareGrant = decide(firmwareRequest, { actor: tech(4), action: "approve", agoS: 41 * MIN, minutes: 60, userNote: "Approved for one hour. Close the tool when both scanners are done.", internalNote: "Vendor tool, signed, installed under Program Files." });
firmwareRequest.next_action = "end_access";

const spoolerRequest = addRequest({
  id: 1049, device: "SRA-WS-101", kind: "task", title: "Restart the print spooler", state: "awaiting_approval", createdAgo: 2 * HOUR + 14 * MIN, evaluation: "auto_approve",
  itemId: "c-101", source: "catalog", maxSeconds: 300, flags: [],
  trace: trace({ rule: [61, 2, "match", "Catalog item c-101 is in the rule."], result: "auto_approve" }),
});
const spoolerGrant = decide(spoolerRequest, { actor: { type: "rule", name: null }, ruleId: 61, ruleRevision: 2, action: "approve", agoS: 2 * HOUR + 14 * MIN - 2, minutes: 5 });

const pdfRequest = addRequest({
  id: 1048, device: "BWL-WS-101", kind: "app", title: "Free PDF converter setup", state: "awaiting_approval", createdAgo: 5 * HOUR + 3 * MIN,
  flags: ["reputation_flagged", "unsigned", "user_writable"], evaluation: "support_approval", sha: SHA.pdf, source: "context_menu", maxSeconds: 1800,
  reason: "Need to combine delivery receipts into one PDF.",
  evidence: appEvidence({
    path: "C:\\Users\\plopez\\Downloads\\free-pdf-converter-setup.exe", size: 5_870_112, sha: SHA.pdf, signer: null, product: "PDF Converter", company: "", file: "setup.exe",
    version: "1.0.0.0", description: "Setup", scan: "no_detection", realtime: true, writable: true, fromInternet: "https://pdf-tools.example/free-pdf-converter-setup.exe",
    reputation: vt(1, 3, 66, 30, ago(5 * HOUR)), args: "", type: "exe", at: ago(5 * HOUR + 2 * MIN),
  }),
  trace: trace({ guardrail: ["deny_unsigned_auto", "info", "Not signed: rules may not approve it automatically."], result: "support_approval" }),
});
decide(pdfRequest, {
  actor: tech(3), action: "deny", agoS: 4 * HOUR + 48 * MIN,
  userNote: "This installer is not signed and antivirus engines flag it. Brightline IT will set up a PDF tool for you; we opened a ticket.",
  internalNote: "Bundles an adware offer. Added a deny rule for this file everywhere.",
});

const addinRequest = addRequest({
  id: 1047, device: "SRA-WS-103", kind: "app", title: "Spreadsheet add-in installer", state: "awaiting_approval", createdAgo: DAY + 3 * HOUR, evaluation: "support_approval", sha: SHA.addin,
  source: "context_menu", maxSeconds: 1800, reason: "Add-in for the new client workbook.",
  evidence: appEvidence({
    path: "C:\\Users\\lbennett\\Downloads\\SpreadsheetAddIn-Setup.msi", size: 14_211_072, sha: SHA.addin, signer: SIGNERS.addin, product: "Spreadsheet Add-in", company: "Example Spreadsheet Tools Ltd.",
    file: "SpreadsheetAddIn-Setup.msi", version: "4.0.3", description: "Add-in installer", scan: "no_detection", realtime: true, writable: true,
    fromInternet: "https://www.example-spreadsheettools.example/downloads/SpreadsheetAddIn-Setup.msi", reputation: vt(0, 0, 69, 60, ago(DAY + 3 * HOUR)),
    args: "/qn", type: "msi", at: ago(DAY + 3 * HOUR - 10),
  }),
  trace: trace({ result: "support_approval" }),
});
Object.assign(addinRequest, { state: "expired", version: 2, next_action: "none", expires_at: ago(DAY + 2 * HOUR + 30 * MIN), updated_at: ago(DAY + 2 * HOUR + 30 * MIN) });
event(dev("SRA-WS-103"), "request.expired", ago(DAY + 2 * HOUR + 30 * MIN), SYSTEM, { message: "No decision within 30 minutes" }, 1047);

const imagingRequest = addRequest({
  id: 1046, device: "HVD-WS-102", kind: "app", title: "Imaging bridge 8.4 update", state: "awaiting_approval", createdAgo: DAY + 6 * HOUR, evaluation: "support_approval", sha: SHA.imaging,
  source: "context_menu", maxSeconds: 1800, reason: "The imaging vendor asked us to update the bridge before tomorrow's appointments.",
  evidence: appEvidence({
    path: "C:\\Users\\sbrooks\\Downloads\\ImagingBridge-8.4-Update.exe", size: 154_009_600, sha: SHA.imaging, signer: SIGNERS.imaging, product: "Imaging Bridge", company: "Example Dental Imaging LLC",
    file: "ImagingBridgeUpdate.exe", version: "8.4.0.31", description: "Imaging Bridge update", scan: "no_detection", realtime: true, writable: true,
    fromInternet: "https://support.example-dentalimaging.example/bridge/ImagingBridge-8.4-Update.exe", reputation: vt(0, 0, 71, 14, ago(DAY + 6 * HOUR)),
    args: "/silent", type: "exe", at: ago(DAY + 6 * HOUR - 10),
  }),
  trace: trace({ result: "support_approval" }),
});
const imagingGrant = decide(imagingRequest, { actor: tech(2), action: "approve", agoS: DAY + 5 * HOUR + 50 * MIN, minutes: 30, userNote: "Approved. Restart the PC after the update finishes.", internalNote: "Checked with the imaging vendor's support line." });

const dnsRequest = addRequest({
  id: 1045, device: "HVD-WS-101", kind: "task", title: "Clear the DNS cache", state: "awaiting_approval", createdAgo: 2 * DAY + 4 * HOUR, evaluation: "auto_approve", itemId: "c-102",
  source: "catalog", maxSeconds: 300, trace: trace({ rule: [61, 2, "match", "Catalog item c-102 is in the rule."], result: "auto_approve" }),
});
const dnsGrant = decide(dnsRequest, { actor: { type: "rule" }, ruleId: 61, ruleRevision: 2, action: "approve", agoS: 2 * DAY + 4 * HOUR - 2, minutes: 5 });

const dhcpRequest = addRequest({
  id: 1044, device: "SRA-WS-102", kind: "task", title: "Renew the network address", state: "awaiting_approval", createdAgo: 3 * DAY + 2 * HOUR, evaluation: "auto_approve", itemId: "c-103",
  source: "catalog", maxSeconds: 300, trace: trace({ rule: [61, 1, "match", "Catalog item c-103 is in the rule."], result: "auto_approve" }),
});
dhcpRequest.params = { adapter: "Ethernet" };
const dhcpGrant = decide(dhcpRequest, { actor: { type: "rule" }, ruleId: 61, ruleRevision: 1, action: "approve", agoS: 3 * DAY + 2 * HOUR - 2, minutes: 5 });

// ---------------------------------------------------------------- admin sessions (leases)

const leases: R[] = [];
const closedChecks = (account: boolean) => [
  ...(account ? [{ check: "account_disabled", result: "pass", detail: null }] : []),
  { check: "sessions_ended", result: "pass", detail: null },
  { check: "tokens_closed", result: "pass", detail: null },
];

function addLease(o: {
  id: number; device: string; kind: "app" | "task" | "techmode"; request?: R | null; grantId?: string | null; title: string; startedAgo: number; minutes: number; closedAgo?: number;
  technician?: number; image?: string; techmodeId?: number;
}): R {
  const d = dev(o.device);
  const uid = fakeHex(`lease-${o.id}`, 4);
  const open = o.closedAgo === undefined;
  const account = o.kind === "app" || o.kind === "techmode";
  const accountName = `itkjjit_${fakeHex(`acct-${o.id}`, 8)}`;
  const started = ago(o.startedAgo);
  const closedAt = open ? null : ago(o.closedAgo!);
  const route = o.kind === "app" ? "managed_launch" : o.kind === "task" ? "fixed_task" : null;
  const l: R = {
    id: o.id, lease_uid: uid, client_id: d.client_id, client_name: d.client_name, device_id: d.id, device_name: d.hostname, kind: o.kind, route,
    state: open ? "active" : "access_closed", started_at: started, deadline: iso(o.minutes * MIN - o.startedAgo),
    account: account ? { sid: `S-1-5-21-1000000${d.client_id}-2000000${d.client_id}-3000000${d.client_id}-${2000 + o.id % 1000}`, name: accountName, state: open ? "enabled" : "deleted" } : null,
    request_id: o.request?.id ?? null, display_name: o.title, requester_name: o.request?.requester_name ?? null, technician_id: o.technician ?? null,
    technician_name: o.technician ? userName(o.technician) : null, techmode_id: o.techmodeId ?? null, grant_id: o.grantId ?? null, revoke_requested_at: null,
    presence_lost_at: null, renewed_seconds: 0, renew_max_deadline: iso(Math.min(o.minutes * 2, 120) * MIN - o.startedAgo), created_at: started, updated_at: closedAt ?? started,
    device_online: d.online, closed_at: closedAt, nothing_compared: null, no_record: null, exchange: null,
    workload: o.kind === "app" ? {
      state: open ? "running" : "ended", first_process: { pid: 4000 + (o.id % 900), image: o.image ?? "", created_at: ago(o.startedAgo - 3), matches: true },
      ended_at: open ? null : ago(o.closedAgo! + 15), untracked: [],
    } : null,
    access: { checks: open ? [] : closedChecks(account), closed_at: closedAt },
    disposal: account
      ? open ? { state: "not_required", steps: [], updated_at: started } : { state: "complete", steps: [{ step: "delete_account", result: "done", attempts: 1, detail: null }, { step: "delete_profile", result: "done", attempts: 1, detail: null }], updated_at: ago(o.closedAgo! - 40) }
      : { state: "not_required", steps: [], updated_at: closedAt ?? started },
  };
  leases.push(l);
  if (o.request) {
    o.request.leases.push(l);
    const g = o.request.grants.find((x: R) => x.id === o.grantId);
    if (g) g.lease_uid = uid;
    const a = o.request.attempts.find((x: R) => x.grant_id === o.grantId);
    if (a) a.lease_uid = uid;
  }
  const reqId = o.request?.id ?? null;
  if (o.kind === "techmode") event(d, "techmode.started", started, tech(o.technician!), { lease_id: uid, minutes: o.minutes }, null, uid);
  if (!open) {
    event(d, "lease.access_closed", closedAt!, BROKER, { lease_id: uid, reason: o.kind === "task" ? "The task finished" : "The program closed" }, reqId, uid);
    if (account) event(d, "lease.disposal", ago(o.closedAgo! - 40), BROKER, { lease_id: uid, state: "complete" }, reqId, uid);
  }
  return l;
}

addLease({ id: 7010, device: "BWL-LT-202", kind: "app", request: firmwareRequest, grantId: firmwareGrant, title: "Handheld scanner firmware tool 2.7", startedAgo: 41 * MIN - 20, minutes: 60,
  image: "C:\\Program Files\\Example Handheld\\FirmwareTool\\FirmwareTool.exe" });
addLease({ id: 7011, device: "HVD-WS-101", kind: "techmode", title: "Technician Mode", startedAgo: 12 * MIN, minutes: 30, technician: 2, techmodeId: 31 });
addLease({ id: 7009, device: "SRA-WS-101", kind: "task", request: spoolerRequest, grantId: spoolerGrant, title: "Restart the print spooler", startedAgo: 2 * HOUR + 14 * MIN - 25, minutes: 5, closedAgo: 2 * HOUR + 13 * MIN });
addLease({ id: 7008, device: "HVD-WS-102", kind: "app", request: imagingRequest, grantId: imagingGrant, title: "Imaging bridge 8.4 update", startedAgo: DAY + 5 * HOUR + 49 * MIN, minutes: 30,
  closedAgo: DAY + 5 * HOUR + 31 * MIN, image: "C:\\Users\\sbrooks\\Downloads\\ImagingBridge-8.4-Update.exe" });
addLease({ id: 7007, device: "HVD-WS-101", kind: "task", request: dnsRequest, grantId: dnsGrant, title: "Clear the DNS cache", startedAgo: 2 * DAY + 4 * HOUR - 25, minutes: 5, closedAgo: 2 * DAY + 4 * HOUR - 31 });
addLease({ id: 7006, device: "SRA-WS-102", kind: "task", request: dhcpRequest, grantId: dhcpGrant, title: "Renew the network address", startedAgo: 3 * DAY + 2 * HOUR - 25, minutes: 5, closedAgo: 3 * DAY + 2 * HOUR - 40 });
addLease({ id: 7005, device: "BWL-WS-102", kind: "techmode", title: "Technician Mode", startedAgo: 4 * DAY + 3 * HOUR, minutes: 30, closedAgo: 4 * DAY + 2 * HOUR + 41 * MIN, technician: 3, techmodeId: 29 });
for (const r of [spoolerRequest, imagingRequest, dnsRequest, dhcpRequest]) r.next_action = "none";

/** Technician Mode sessions as the device record lists them. */
const techmode: R[] = [
  { id: 31, lease_uid: leases.find((l) => l.id === 7011)!.lease_uid, client_id: 2, device_id: dev("HVD-WS-101").id, technician_id: 2, technician_name: userName(2), request_id: null,
    items: ["c-101", "c-104", "c-105", "c-203", "c-204"], convenience: false, state: "active", started_at: ago(12 * MIN), deadline: iso(18 * MIN), max_deadline: iso(48 * MIN),
    presence_lost_at: null, ended_at: null, end_reason: null },
  { id: 29, lease_uid: leases.find((l) => l.id === 7005)!.lease_uid, client_id: 3, device_id: dev("BWL-WS-102").id, technician_id: 3, technician_name: userName(3), request_id: null,
    items: ["c-101", "c-104", "c-105"], convenience: false, state: "ended", started_at: ago(4 * DAY + 3 * HOUR), deadline: ago(4 * DAY + 2 * HOUR + 30 * MIN),
    max_deadline: ago(4 * DAY + 2 * HOUR), presence_lost_at: null, ended_at: ago(4 * DAY + 2 * HOUR + 41 * MIN), end_reason: "ended_by_technician" },
];

// ---------------------------------------------------------------- rules

type RuleSeed = {
  id: number; clientId: number | null; name: string; purpose: string; kind: "app" | "task"; action: string; state: "draft" | "in_review" | "published";
  revision: number; publishedRevision: number | null; match: Partial<R>; author: number; approver?: number; createdAgo: number; updatedAgo: number;
  maxSeconds: number; routes: string[]; userMessage?: string; requireScan?: boolean; sourceRequest?: R | null; reviewDate?: string | null;
};
const SCOPE_NAME = (clientId: number | null) => (clientId ? clientName(clientId)! : "All clients");

function ruleBody(s: RuleSeed): R {
  return {
    id: s.id, revision: s.revision, client_id: s.clientId, name: s.name, purpose: s.purpose, owner_id: s.author, scope_type: s.clientId ? "client" : "global",
    scope_id: s.clientId, kind: s.kind,
    match: { sha256: [], signer_subject: [], signer_thumbprint: [], item_ids: [], arguments_exact: null, path: null, ...s.match },
    requester_sids: [], privilege_mode: s.kind === "task" ? "task" : "elevated_app", action: s.action, child_policy: "none", require_scan: s.requireScan ?? s.kind === "app",
    require_strict_descendants: false, offline: false, max_seconds: s.maxSeconds, persistence: "none", effective_from: null, effective_until: null,
    review_date: s.reviewDate ?? null, overrides_rule_id: null, rollout_ring: "all", user_message: s.userMessage ?? "", routes: s.routes,
  };
}

const rules: R[] = [];
function addRule(s: RuleSeed) {
  const body = ruleBody(s);
  const published = s.state === "published";
  // A revision is submitted ten minutes after it was written and approved and published within the hour.
  const rev = (n: number, state: string, createdAgo: number) => {
    const done = state === "published" || state === "superseded";
    return {
      revision: n, state, scope_type: body.scope_type, scope_id: body.scope_id, action: s.action, kind: s.kind, body: { ...body, revision: n }, author_id: s.author,
      author_name: userName(s.author), submitted_at: state === "draft" ? null : ago(Math.max(createdAgo - 10 * MIN, 60)),
      approved_by: done ? s.approver ?? null : null, approved_by_name: done && s.approver ? userName(s.approver) : null, approved_at: done ? ago(Math.max(createdAgo - HOUR, 60)) : null,
      published_by: done ? s.approver ?? null : null, published_by_name: done && s.approver ? userName(s.approver) : null, published_at: done ? ago(Math.max(createdAgo - HOUR, 60)) : null,
      created_at: ago(createdAgo),
    };
  };
  // The newest revision first; the first revision was written when the rule was created.
  const revisions = Array.from({ length: s.revision }, (_, i) => {
    const n = s.revision - i;
    const state = n === s.revision ? (published ? "published" : s.state) : "superseded";
    return rev(n, state, n === 1 ? s.createdAgo : s.updatedAgo + HOUR);
  });
  const latest = revisions[0]!;
  const named = (body.match.item_ids as string[]).map((itemId) => {
    const c = catalog.find((x) => x.item_id === itemId)!;
    return {
      id: c.item_id, title: c.title, kind: c.kind, adapter: c.adapter, category: c.category, client_id: c.client_id, client_name: c.client_name, techmode_only: c.techmode_only,
      allowed: c.allowed, revision: c.revision, updated_at: c.updated_at, content_hash: fakeHex(`item-${c.item_id}-${c.revision}`), changed_since_approval: false,
    };
  });
  rules.push({
    id: s.id, client_id: s.clientId, client_name: s.clientId ? clientName(s.clientId) : null, name: s.name, state: s.state, revision: s.revision,
    published_revision: s.publishedRevision, revision_state: published ? "published" : s.state, scope_type: body.scope_type, scope_id: body.scope_id,
    scope_name: SCOPE_NAME(s.clientId), action: s.action, kind: s.kind, body, author_id: s.author, author_name: userName(s.author),
    submitted_at: latest.submitted_at, approved_by: latest.approved_by, approved_by_name: latest.approved_by_name, approved_at: latest.approved_at,
    published_at: latest.published_at, created_at: ago(s.createdAgo), updated_at: latest.published_at ?? latest.submitted_at ?? ago(s.updatedAgo),
    source_request_id: s.sourceRequest?.id ?? null, pilot_until: null, pilot_expired_at: null, routes: s.routes, items_changed: false,
    // Detail fields.
    revisions, needs_second_person: s.state !== "published" && s.state !== "draft", content_hash: fakeHex(`rule-${s.id}-${s.revision}`),
    editor_ids: s.state === "published" ? [] : [s.author],
    source_request: s.sourceRequest
      ? { id: s.sourceRequest.id, requester_sid: s.sourceRequest.requester_sid, requester_name: s.sourceRequest.requester_name, device_id: s.sourceRequest.device_id, device_name: s.sourceRequest.device_name, client_id: s.sourceRequest.client_id }
      : null,
    named_items: named, missing_item_ids: [],
  });
  if (published) event(null, "rule.changed", latest.published_at!, tech(s.approver ?? s.author), { client_id: s.clientId, rule_id: s.id, revision: s.revision, state: "published", name: s.name });
}

addRule({
  id: 61, clientId: null, name: "Everyday printing and network fixes", purpose: "Users can restart the print spooler, flush DNS, and renew their address without waiting for a technician.",
  kind: "task", action: "auto_approve", state: "published", revision: 2, publishedRevision: 2, match: { item_ids: ["c-101", "c-102", "c-103"], arguments_exact: "" },
  author: 1, approver: 2, createdAgo: 100 * DAY, updatedAgo: 20 * DAY, maxSeconds: 300, routes: ["fixed_task"], reviewDate: "2027-06-30",
});
addRule({
  id: 62, clientId: 3, name: "Bluewater label printer utility", purpose: "Dispatch runs the label utility as administrator to load carrier templates.",
  kind: "app", action: "auto_approve", state: "published", revision: 1, publishedRevision: 1,
  match: { sha256: [SHA.labels32], signer_subject: [SIGNERS.labels], arguments_exact: "", path: "C:\\Program Files\\Example Labels\\LabelUtility.exe" },
  author: 4, approver: 3, createdAgo: 70 * DAY, updatedAgo: 69 * DAY, maxSeconds: 1800, routes: ["managed_launch"], reviewDate: "2027-03-31",
});
addRule({
  id: 63, clientId: 1, name: "Summit Ridge tax suite updates", purpose: "Accountants install the yearly tax suite update when the publisher ships it, without a call to IT.",
  kind: "app", action: "auto_approve", state: "in_review", revision: 1, publishedRevision: null, match: { sha256: [SHA.tax], signer_subject: [SIGNERS.tax], arguments_exact: null },
  author: 1, createdAgo: 12 * MIN, updatedAgo: 10 * MIN, maxSeconds: 1800, routes: ["managed_launch"], sourceRequest: taxRequest, reviewDate: "2027-04-30",
});
addRule({
  id: 64, clientId: null, name: "Never elevate the free PDF converter", purpose: "The installer bundles an adware offer (request #1048). Refuse it on every client.",
  kind: "app", action: "deny", state: "published", revision: 1, publishedRevision: 1, match: { sha256: [SHA.pdf] }, author: 3, approver: 1, createdAgo: 4 * HOUR + 40 * MIN,
  updatedAgo: 4 * HOUR + 30 * MIN, maxSeconds: 900, routes: ["managed_launch"], requireScan: false, sourceRequest: pdfRequest,
  userMessage: "This installer is not allowed. Contact Brightline IT and we will set up a PDF tool for you.",
});
addRule({
  id: 65, clientId: 2, name: "Harborview front desk printer fixes", purpose: "Front desk staff install the receipt printer driver and clear stuck print queues themselves.",
  kind: "task", action: "auto_approve", state: "draft", revision: 1, publishedRevision: null, match: { item_ids: ["c-202", "c-204"], arguments_exact: "" },
  author: 2, createdAgo: 2 * DAY, updatedAgo: 2 * DAY, maxSeconds: 900, routes: ["fixed_task"],
});

// ---------------------------------------------------------------- other events

event(null, "settings.changed", ago(6 * DAY), tech(1), { client_id: null, summary: "Set the support phone and email shown to users" });
event(null, "guardrails.changed", ago(30 * DAY), tech(1), { client_id: null, summary: "Require a malware scan before automatic approval" });
event(dev("BWL-WS-102"), "lease.presence_lost", ago(26 * HOUR), BROKER, { message: "The device went offline; no admin session was open" });
sealAudit();

// ---------------------------------------------------------------- devices

const ROUTE_STATES = (d: DemoDevice): Record<string, { state: string; reason: string | null; adapter_rev?: number }> => {
  const ws = d.role === "workstation";
  return {
    fixed_task: { state: "certified", reason: null, adapter_rev: 1 },
    managed_launch: ws ? { state: "certified", reason: null, adapter_rev: 1 } : { state: "unsupported", reason: "product_type" },
    native_uac: ws ? { state: "off", reason: "policy" } : { state: "unsupported", reason: "product_type" },
    technician_login: { state: "off", reason: "policy" },
  };
};
const withAuto = (routes: ReturnType<typeof ROUTE_STATES>) =>
  Object.fromEntries(Object.entries(routes).map(([k, v]) => [k, {
    ...v, adapter_rev: v.adapter_rev ?? 1, auto_rules: k === "native_uac" ? "off" : null,
    automatic: k === "technician_login" ? { available: false, reason: "not_applicable" } : v.state !== "certified" ? { available: false, reason: v.reason } : { available: true, reason: null },
  }]));

const report = (state: string, reason: string | null, extra: R = {}) => ({ state, adapter_rev: 1, reason, identity: "temp_account", observation: null, continuation: null, auto_rules: null, ...extra });
function capabilities(d: DemoDevice) {
  const ws = d.role === "workstation";
  const rs = ROUTE_STATES(d);
  return {
    v: 2, matrix_rev: "2026-12-08.1",
    os: { build: d.os_build, feature_release: d.os_version, product_type: ws ? "workstation" : "server", arch: "x64" },
    security: {
      admin_protection: false, uac: { enabled: true, user_prompt: "credentials_secure_desktop", secure_desktop: true, enumerate_admins: false },
      app_control: "off", applocker: "off", credential_guard: ws, lsa_protection: true, hvci: ws ? true : null, join: "domain",
      credential_providers: { third_party: 0, unverified: 0, filters: 0 }, logon_rights: { temp_account_interactive: "allowed", smartcard_required: false },
    },
    providers: { scan: { engine: "defender", on_demand: true }, enforcement: { profile: "baseline", rev: 3, strict: false } },
    routes: {
      fixed_task: report(rs.fixed_task!.state, rs.fixed_task!.reason, { identity: "broker_task" }),
      managed_launch: report(rs.managed_launch!.state, rs.managed_launch!.reason, { observation: "path" }),
      native_uac: report(rs.native_uac!.state, rs.native_uac!.reason, { observation: "path", continuation: "user_yes", auto_rules: "off" }),
      technician_login: report(rs.technician_login!.state, rs.technician_login!.reason, { identity: "temp_login" }),
    },
    surfaces: [
      { surface: "context_menu", route: ws ? "managed_launch" : null, detected: "explicit", evidence: "file", exact_binding: ws, broker_launch: ws, native_continuation: false, execution_prevention: false, closure_verified: ws, alternative: ws ? null : "fixed_task" },
      { surface: "catalog", route: "fixed_task", detected: "explicit", evidence: "file", exact_binding: true, broker_launch: true, native_continuation: false, execution_prevention: false, closure_verified: true, alternative: null },
      { surface: "manifest_elevation", route: null, detected: "prompt_only", evidence: "none", exact_binding: false, broker_launch: false, native_continuation: false, execution_prevention: false, closure_verified: false, alternative: "Use Admin Access from the right-click menu" },
    ],
    is_vm: d.is_virtual, offline: true,
  };
}

/** The policy revision a device acknowledged: the offline Bluewater workstation missed the latest one. */
const ackedRevision = (d: DemoDevice) => (d.online ? POLICY_REV : POLICY_REV - 86400);

function deviceRecord(d: DemoDevice): R {
  const ws = d.role === "workstation";
  const acked = ackedRevision(d);
  const recent = Date.now() - DAY * 1000;
  const own = leases.filter((l) => l.device_id === d.id && (l.state !== "access_closed" || Date.parse(l.closed_at ?? l.updated_at) > recent));
  return {
    device_id: d.id, client_id: d.client_id, device_name: d.hostname, registered: true, key_id: keyId(d), key_state: "approved", pending_key_id: null, pending_since: null,
    broker_version: "0.1.4", os: { build: d.os_build, product_type: ws ? "workstation" : "server", arch: "x64" },
    capabilities: capabilities(d), capabilities_readable: true, capabilities_rev: 3, routes: withAuto(ROUTE_STATES(d)),
    policy_revision_sent: POLICY_REV, policy_revision_acked: acked, policy_status: "ok", policy_current: acked >= POLICY_REV,
    last_state: { policy_revision: acked, policy_status: "ok", online: d.online, halted: false, clock: { rollback_detected: false }, supervisor: "running", policy_refused_revision: null },
    last_state_at: d.online ? minutesAgo(1) : d.last_seen_at, last_envelope_at: d.online ? minutesAgo(1) : d.last_seen_at,
    key_approved_at: ago(58 * DAY + d.id * 600 - 30), registered_at: ago(58 * DAY + d.id * 600), first_use_after_retire: null, retired_at: null,
    platform_refused: null, halted: false,
    module: { installed: true, version: "0.1.4", broker: "running", supervisor: "running", credential_provider: false, error: null, elevation_provider: false },
    module_reported_at: d.online ? minutesAgo(10) : d.last_seen_at,
    rmm_policy: { jit_enabled: true, qr_login: false, native_uac: false },
    capabilities_history: [{ changed_at: daysAgo(30), matrix_rev: "2026-12-08.1", routes: { managed_launch: { state: ws ? "certified" : "unsupported", reason: ws ? null : "product_type" } } }],
    module_update_required: false, native_hold: null,
    settings: { qr_login: false, techmode: true, techmode_convenience_ok: false, techmode_default_minutes: 15, techmode_max_minutes: 60 },
    leases: own,
    techmode: techmode.filter((t) => t.device_id === d.id),
    temp_accounts: own.filter((l) => l.account && l.state !== "access_closed").map((l) => ({ lease_uid: l.lease_uid, sid: l.account.sid, name: l.account.name, state: l.account.state, updated_at: l.started_at })),
    pending_requests: requests.filter((r) => r.device_id === d.id && r.state === "awaiting_approval")
      .map((r) => ({ id: r.id, kind: r.kind, display_name: r.display_name, requester_name: r.requester_name, state: r.state, version: r.version, created_at: r.created_at, expires_at: r.expires_at })),
  };
}

// ---------------------------------------------------------------- blocklist, exceptions, settings, keys

const SCRIPT_SIGNER = "40804ba3975caf72add0da32b9d782bd4a01977bdf5ae5042ad77abd8d659575"; // SHA-256 of the Windows signer subject, as the server seeds it
const blockEntries: [string, string, string][] = [
  ["mshta.exe", "legacy_script_host", "HTML application host; rarely needed with administrator rights."],
  ["wscript.exe", "script_host", "Windows Script Host; approve a specific task instead."],
  ["cscript.exe", "script_host", "Windows Script Host (console); approve a specific task instead."],
  ["regsvr32.exe", "proxy_execution", "Registers arbitrary DLLs; approve an exact package instead."],
  ["rundll32.exe", "proxy_execution", "Runs arbitrary DLL exports; approve an exact package instead."],
];
const blockProfile = {
  id: 1, client_id: null, client_name: null, name: "Default deny elevation",
  description: "Programs that are refused administrator rights through admin access. Placeholder entries: review them before relying on this list.",
  enforcement: "deny_elevation", enabled: true, builtin: true, scope: "global",
  entries: blockEntries.map(([name, category, note], i) => ({
    id: i + 1, revision: 1, category, match: { original_filename: [name], signer_subject_sha256: [SCRIPT_SIGNER] },
    user_message: "This program cannot be run with administrator rights. Contact your IT support team if you need it.", note, placeholder: i >= 2, enabled: true,
  })),
};

const exceptions: R[] = [{
  id: 1, scope_type: "device", scope_id: dev("HVD-LT-202").id, client_id: 2, client_name: clientName(2), scope_name: "HVD-LT-202", restriction: "require_scan", sha256: [SHA.receipt],
  justification: "Defender real-time protection is off on the front desk laptop until the imaging vendor's exclusions are fixed. This driver package is pinned by its SHA-256.",
  owner_id: 2, owner_name: userName(2), created_by: 2, expires_at: iso(10 * DAY), revoked_at: null, created_at: ago(3 * DAY), active: true,
}, {
  id: 2, scope_type: "client", scope_id: 3, client_id: 3, client_name: clientName(3), scope_name: null, restriction: "deny_unsigned_auto", sha256: [fakeHex("old-label-template-loader")],
  justification: "Old template loader, unsigned. Allowed while the carrier migration finished.", owner_id: 4, owner_name: userName(4), created_by: 4,
  expires_at: ago(12 * DAY), revoked_at: null, created_at: ago(40 * DAY), active: false,
}];

const DEFAULTS = {
  pending_lifetime_s: 1800, redeem_s: 300, qr_challenge_s: 60, qr_logon_s: 60, app_max_s: 1800, techmode_default_s: 900, techmode_max_s: 3600, login_default_s: 1800,
  login_max_s: 3600, inactivity_s: 300, denial_cooldown_s: 300, closure_grace_s: 60, warn_before_s: [300, 60], qr_login: false, techmode: true,
  techmode_hotkey: "Ctrl+Alt+Shift+F12", request_rate_per_hour: 10, offline_max_policy_age_s: 86400, offline_max_lease_s: 1800, pilot_rule_days: 14, route_overrides: [],
  attempt_grant_s: 60, native_wait_s: 100, native_auth_s: 30, native_quiet_s: 15, native_unidentified: "deny", native_displayed: "technician", native_auto_continue: "off", native_other_providers: false,
  presence_loss_close_techmode_s: 120, presence_loss_close_login_s: 0, evidence_max_age_s: 900, techmode_convenience_ok: false, notify_new_requests: true,
  company_name: "", support_phone: "", support_email: "", request_text: "", denied_text: "", approved_text: "",
};
const GLOBAL_SETTINGS = {
  company_name: "Brightline IT", support_phone: "(720) 555-0100", support_email: "help@brightline-it.example",
  request_text: "Brightline IT reviews requests during business hours, usually within a few minutes.",
  denied_text: "Brightline IT could not approve this. Call (720) 555-0100 if you need it today.",
  approved_text: "Approved by Brightline IT. Administrator rights end when the program closes.",
};
const CLIENT_SETTINGS: Record<number, R> = {
  1: { pending_lifetime_s: 3600 },
  2: { app_max_s: 900, techmode_max_s: 1800 },
};
const LIMITS = {
  app_max_s: { min: 60, max: 3600, stricter: "lower" }, pending_lifetime_s: { min: 60, max: 86400, stricter: "lower" }, request_rate_per_hour: { min: 1, max: 100, stricter: "lower" },
  pilot_rule_days: { min: 1, max: 90, stricter: "lower" }, native_auth_s: { min: 5, max: 60, stricter: "lower" }, native_quiet_s: { min: 5, max: 300, stricter: "lower" },
  native_wait_s: { min: 30, max: 105, stricter: "lower" }, attempt_grant_s: { min: 1, max: 60, stricter: "lower" },
};

const GUARDRAIL_DEFAULTS = { require_scan: false, deny_on_scan_unavailable: false, deny_unsigned_auto: true, require_strict_descendants: false, offline_allow_vm: false };

const signingKeys = [
  { key_id: "5161ed0000000002", purpose: "policy", state: "active", replaces_key_id: "5161ed0000000001", created_at: daysAgo(64), retired_at: null, devices_pinned: devices.length },
  { key_id: "5161ed0000000001", purpose: "policy", state: "retired", replaces_key_id: null, created_at: daysAgo(400), retired_at: daysAgo(57), devices_pinned: 0 },
  { key_id: "9a47ed0000000001", purpose: "grant", state: "active", replaces_key_id: null, created_at: daysAgo(400), retired_at: null, devices_pinned: devices.length },
];

const virustotal = {
  enabled: true, has_api_key: true, tier: "public", per_minute: 4, per_day: 500, deny_at_malicious: 5, review_at_malicious: 1, review_at_suspicious: 2,
  revoke_on_detection: true, deny_on_reputation_unavailable: false,
  usage: { today: 14, minute: 0, last_error: null, last_error_at: null, key_invalid: false },
};

// ---------------------------------------------------------------- route helpers

const DETAIL_ONLY = new Set(["attempts", "local_id", "logon_id", "session_id", "manifest_digest", "params", "reason", "ticket_ref", "ticket_id", "ticket_number", "ticket_subject",
  "evidence", "trace", "eval_result", "local_decision", "user_message", "decision_id", "cooldown_until", "linked_from", "updated_at", "device_serial", "device_folder_id",
  "device_folder_name", "source", "decisions", "grants", "leases", "native"]);
const requestRow = (r: R) => Object.fromEntries(Object.entries(r).filter(([k]) => !DETAIL_ONLY.has(k)));
const requestDetail = (r: R) => ({ ...r, events: audit.filter((e) => e.request_id === r.id).map(toEvent) });

const RULE_DETAIL_ONLY = new Set(["revisions", "needs_second_person", "content_hash", "editor_ids", "source_request", "named_items", "missing_item_ids"]);
const ruleRow = (r: R) => Object.fromEntries(Object.entries(r).filter(([k]) => !RULE_DETAIL_ONLY.has(k)));

/** Rows of one client plus the ones for every client, when a client is selected. */
const inClient = (ctx: Ctx, withGlobal: boolean) => (r: R) => {
  const c = ctx.query.get("client_id");
  return !c || String(r.client_id) === c || (withGlobal && r.client_id === null);
};

const PROBLEM_FLAGS = ["detected", "scan_unavailable", "unsigned", "stale_evidence", "rule_conflict", "local_decision_revoked", "reputation_flagged", "arguments_redacted"];

function summary(ctx: Ctx) {
  const c = ctx.query.get("client_id");
  const mine = (r: R) => !c || String(r.client_id) === c;
  const own = devices.filter(mine);
  return {
    closure_unverified: leases.filter((l) => mine(l) && l.state === "closure_unverified").length,
    disposal_open: leases.filter((l) => mine(l) && ["pending", "retrying", "intervention"].includes(l.disposal?.state)).length,
    awaiting_approval: requests.filter((r) => mine(r) && r.state === "awaiting_approval").length,
    awaiting_security_review: requests.filter((r) => mine(r) && r.state === "awaiting_approval" && r.needs_security).length,
    active_leases: leases.filter((l) => mine(l) && ["starting", "active", "closing"].includes(l.state)).length,
    key_changes: 0, key_change_devices: [],
    policy_unacknowledged: own.filter((d) => ackedRevision(d) < POLICY_REV).length,
    global_halt: false,
  };
}

function settingsDoc(ctx: Ctx) {
  const c = Number(ctx.query.get("client_id") || 0);
  const client = c ? CLIENT_SETTINGS[c] ?? {} : null;
  return { global: GLOBAL_SETTINGS, client, effective: { ...DEFAULTS, ...GLOBAL_SETTINGS, ...(client ?? {}) }, defaults: DEFAULTS, limits: LIMITS };
}

function auditList(ctx: Ctx) {
  const q = ctx.query;
  const c = q.get("client_id");
  const kind = q.get("kind");
  const deviceId = q.get("device_id");
  const requestId = q.get("request_id");
  const rows = [...audit].reverse().filter((r) => (!c || String(r.client_id) === c)
    && (!kind || r.kind === kind || r.kind.startsWith(kind.endsWith(".") ? kind : `${kind}.`))
    && (!deviceId || String(r.device_id) === deviceId) && (!requestId || String(r.request_id) === requestId));
  const offset = Number(q.get("offset") || 0);
  const limit = Number(q.get("limit") || 50);
  const chains: Record<string, boolean> = {};
  for (const r of rows) chains[String(r.device_id)] = true;
  const verifiedAt = q.get("full") === "1" ? iso(0) : ago(6 * HOUR);
  return {
    items: rows.slice(offset, offset + limit), total: rows.length, chains,
    full_verification: Object.fromEntries(Object.keys(chains).map((k) => [k, { verified_at: verifiedAt, ok: true }])),
  };
}

function findRequest(id: string) {
  const r = requests.find((x) => String(x.id) === id);
  if (!r) throw new DemoError(404, "request not found", "not_found");
  return r;
}

/** Approve, deny, or ask for more information, kept in memory for the visit. */
function decideRequest(ctx: Ctx) {
  const r = findRequest(ctx.params.id!);
  const b = (ctx.body ?? {}) as R;
  if (r.state !== "awaiting_approval") throw new DemoError(409, "This request is no longer waiting for a decision.", "stale_state");
  if (typeof b.version === "number" && b.version !== r.version) throw new DemoError(409, "This request changed since it was loaded.", "stale_version");
  const d = devices.find((x) => x.id === r.device_id)!;
  const now = new Date().toISOString();
  const id = ++decisionSeq;
  r.version += 1;
  r.updated_at = now;
  if (b.action === "needs_info") {
    r.flags = [...new Set([...r.flags, "needs_info"])];
    r.decisions.push({ id, kind: r.kind, actor_type: "technician", user_id: 1, user_name: userName(1), action: "needs_info", user_note: b.user_note || null, internal_note: b.internal_note || null, grant_state: "none", created_at: now });
    audit.push({ ...auditStub(d, r.id, "decision.recorded", now), body: { kind: "decision.recorded", actor_type: "technician", actor_id: 1, actor_name: userName(1), data: { decision_id: id, action: "needs_info", note: b.user_note || null } } });
    return { request: requestRow(r), decision_id: id, grant_state: "none", decision: null };
  }
  const approve = b.action === "approve";
  const minutes = typeof b.minutes === "number" ? b.minutes : Math.round(r.eval_result.max_seconds / 60);
  const slot = approve ? `slot-${++slotSeq}` : null;
  r.decisions.push({
    id, kind: r.kind, actor_type: "technician", user_id: 1, user_name: userName(1), action: approve ? "approve" : "deny", rule_id: null, rule_revision: null,
    minutes: approve ? minutes : null, request_version: r.version - 1, user_note: b.user_note || null, internal_note: b.internal_note || null,
    grant_state: approve ? "issued" : "none", grant_refusal: null, created_at: now, state: approve ? "redeemable" : null, redeem_until: approve ? iso(5 * MIN) : null,
    slot_id: slot, route: r.route, limits: approve ? { execution_seconds: minutes * 60, child_policy: "none", child_policy_enforced: r.route === "managed_launch", max_launches: 1 } : null,
    continuation: null,
  });
  r.decision_id = id;
  r.claimed_by = null;
  r.claimed_by_id = null;
  r.expires_at = null;
  audit.push({ ...auditStub(d, r.id, "decision.recorded", now), body: { kind: "decision.recorded", actor_type: "technician", actor_id: 1, actor_name: userName(1), data: { decision_id: id, action: approve ? "approve" : "deny" } } });
  if (approve) {
    const grantId = `g-${fakeHex(`grant-${r.id}-${id}`, 8)}`;
    Object.assign(r, { state: "approved", decision_state: "redeemable", redeem_until: iso(5 * MIN), next_action: "run_now" });
    r.grants.push({ id: grantId, decision_id: id, type: r.kind === "task" ? "task" : "app", state: "issued", execution_seconds: minutes * 60, redeem_by: iso(5 * MIN), redeemed_at: null, lease_uid: null, created_at: now, attempt_id: null, slot_id: slot, route: r.route });
    audit.push({ ...auditStub(d, r.id, "grant.issued", now), body: { kind: "grant.issued", actor_type: "system", data: { grant_id: grantId, decision_id: id } } });
  } else {
    Object.assign(r, { state: "denied", user_message: b.user_note || null, cooldown_until: iso(5 * MIN), next_action: "none" });
  }
  return { request: requestRow(r), decision_id: id, grant_state: approve ? "issued" : "none", grant_refusal: null,
    decision: approve ? { state: "redeemable", redeem_until: r.redeem_until, slot_id: slot, route: r.route } : null, continuation: null };
}

/** A new audit row for a decision made during the visit, chained after the device's last row. */
function auditStub(d: DemoDevice, requestId: number, kind: string, at: string): R {
  const prev = [...audit].reverse().find((x) => x.device_id === d.id);
  const seq = (prev?.seq ?? 40) + 1;
  return {
    id: audit.length + 1, device_id: d.id, seq, client_id: d.client_id, request_id: requestId, kind, created_at: at, device_name: d.hostname, chain_ok: true,
    prev_hash: prev?.hash ?? null, hash: fakeHex(`${d.id}-${seq}-${kind}-live`),
  };
}

// ---------------------------------------------------------------- routes

export function register() {
  get("/jit/summary", summary);

  // Requests.
  get("/jit/requests", (c) => {
    const problems = c.query.get("evidence") === "problem";
    const rows = requests.filter((r) => !problems || r.flags.some((f: string) => PROBLEM_FLAGS.includes(f))).map(requestRow);
    return list(rows, c, { search: ["display_name", "requester_name", "device_name", "client_name"], filters: ["state", "kind", "device_id"], defaultSort: "-created_at" });
  });
  get("/jit/requests/:id", (c) => requestDetail(findRequest(c.params.id!)));
  on("POST", "/jit/requests/:id/claim", (c) => {
    const r = findRequest(c.params.id!);
    if (r.state !== "awaiting_approval") throw new DemoError(409, "This request is no longer waiting for a decision.", "stale_state");
    Object.assign(r, { claimed_by: userName(1), claimed_by_id: 1, version: r.version + 1 });
    return requestRow(r);
  });
  on("POST", "/jit/requests/:id/decide", decideRequest);
  on("POST", "/jit/requests/:id/rule-draft", () => { throw notSaved(); });
  on("POST", "/jit/requests/:id/reputation/refresh", (c) => {
    const r = findRequest(c.params.id!);
    return { request_id: r.id, reputation: r.evidence?.reputation ?? { source: "virustotal", state: "unavailable", reason: "not_looked_up" } };
  });

  // Admin sessions.
  get("/jit/leases", (c) => {
    const access = c.query.get("access");
    const disposal = c.query.get("disposal");
    const rows = leases.filter((l) => (access !== "unverified" || l.state === "closure_unverified") && (disposal !== "open" || ["pending", "retrying", "intervention"].includes(l.disposal?.state)));
    return list(rows, c, { search: ["display_name", "device_name", "requester_name", "technician_name"], filters: ["state", "device_id", "kind"], defaultSort: "-updated_at" });
  });
  get("/jit/leases/:id", (c) => {
    const l = leases.find((x) => String(x.id) === c.params.id || x.lease_uid === c.params.id);
    if (!l) throw new DemoError(404, "lease not found", "not_found");
    const r = requests.find((x) => x.id === l.request_id);
    return {
      ...l, process: l.workload?.first_process ? { pid: l.workload.first_process.pid, image: l.workload.first_process.image, created_at: l.workload.first_process.created_at } : null,
      children: [], revoke_reason: null, local_id: fakeHex(`lease-local-${l.id}`, 4), session_id: 1, temp_account: l.account ? [{ ...l.account, updated_at: l.updated_at }] : [],
      grants: r?.grants ?? [], events: audit.filter((e) => e.body?.lease_id === l.lease_uid || (l.request_id && e.request_id === l.request_id)).map(toEvent),
    };
  });
  on("POST", "/jit/leases/:id/revoke", () => { throw unavailable("Ending an admin session"); });
  on("POST", "/jit/leases/:id/renew", () => { throw unavailable("Renewing an admin session"); });

  // Rules.
  get("/jit/rules", (c) => list(rules.filter(inClient(c, true)).map(ruleRow), { ...c, query: withoutClient(c) }, { search: ["name", "client_name"], filters: ["state", "kind", "action"], defaultSort: "-updated_at" }));
  on("POST", "/jit/rules/simulate", (c) => {
    const rule = ((c.body ?? {}) as R).rule ?? {};
    const scoped = devices.filter((d) => !rule.client_id || d.client_id === rule.client_id);
    return {
      rule, devices: scoped.map((d) => ({ id: d.id, name: d.hostname, client_id: d.client_id, client_name: d.client_name, folder_id: null, jit_registered: true })), device_count: scoped.length,
      requests: [], request_count: 0, changed_count: 0, needs_second_person: rule.action === "auto_approve", in_bundle: rule.action === "auto_approve" || rule.action === "deny",
    };
  });
  get("/jit/rules/:id", (c) => {
    const r = rules.find((x) => String(x.id) === c.params.id);
    if (!r) throw new DemoError(404, "rule not found", "not_found");
    return r;
  });
  on("*", "/jit/rules/:id/:step", () => { throw notSaved(); });

  // Catalog, blocklist, exceptions, guardrails, settings.
  get("/jit/catalog", (c) => {
    const withGlobal = c.query.get("include_global") === "1";
    const wanted = (c.query.get("category") ?? "").split(",").filter(Boolean);
    const rows = catalog.filter(inClient(c, withGlobal)).filter((x) => !wanted.length || wanted.includes(x.category))
      .map((x) => ({ ...x, scope: x.client_id === null ? "global" : "client" }));
    return list(rows, { ...c, query: withoutClient(c) }, { search: ["title", "item_id", "adapter"], filters: ["kind", "enabled"], defaultSort: "title" });
  });
  get("/jit/blocklist", () => ({
    items: [blockProfile], total: 1, blocked_digests: [],
    note: "Deny elevation refuses administrator rights through admin access. It does not block the program from running.",
  }));
  get("/jit/exceptions", (c) => {
    const active = c.query.get("active") === "true";
    return list(exceptions.filter((x) => !active || x.active), c, { search: ["justification", "scope_name"], defaultSort: "-created_at" });
  });
  get("/jit/guardrails", () => ({
    items: [{ id: 1, scope_type: "global", scope_id: null, client_id: null, client_name: null, scope_name: "All clients", guardrails: { require_scan: true, deny_unsigned_auto: true }, updated_by: userName(1), updated_at: ago(30 * DAY) }],
    total: 1, defaults: GUARDRAIL_DEFAULTS, effective: { ...GUARDRAIL_DEFAULTS, require_scan: true },
  }));
  get("/jit/settings", settingsDoc);
  get("/jit/virustotal", () => virustotal);
  on("POST", "/jit/virustotal/test", () => { throw unavailable("Testing the VirusTotal key"); });
  get("/jit/reputation/:sha", (c) => {
    const r = requests.find((x) => x.sha256 === c.params.sha && x.evidence?.reputation);
    return r?.evidence.reputation ?? { source: "virustotal", state: "not_found", reason: null, fetched_at: ago(HOUR) };
  });
  get("/jit/keys", () => ({ items: signingKeys, total: signingKeys.length }));
  on("POST", "/jit/keys/rotate", () => { throw unavailable("Rotating a signing key"); });
  on("POST", "/jit/keys/:id/retire", () => { throw unavailable("Retiring a signing key"); });

  // Devices and capabilities.
  get("/jit/capabilities", (c) => {
    const route = c.query.get("route");
    const state = c.query.get("state");
    const reason = c.query.get("reason");
    const cid = c.query.get("client_id");
    const items = devices.filter((d) => !cid || String(d.client_id) === cid).map((d) => ({
      device_id: d.id, device_name: d.hostname, client_id: d.client_id, client_name: d.client_name, matrix_rev: "2026-12-08.1",
      routes: withAuto(ROUTE_STATES(d)), module_update_required: false, updated_at: d.online ? ago(6 * HOUR) : d.last_seen_at,
    })).filter((row) => {
      const x = route ? (row.routes as R)[route] : null;
      return (!state || x?.state === state) && (!reason || x?.reason === reason);
    });
    return { items, total: items.length, inactive_rules: [] };
  });
  get("/jit/devices/:id", (c) => {
    const d = devices.find((x) => String(x.id) === c.params.id);
    if (!d) throw new DemoError(404, "device not found", "not_found");
    return deviceRecord(d);
  });
  on("POST", "/jit/devices/:id/techmode", () => { throw unavailable("Technician Mode"); });
  on("POST", "/jit/devices/:id/:action", () => { throw unavailable("Changing a device's admin access"); });
  on("POST", "/jit/devices/:id/native-hold/clear", () => { throw unavailable("Resuming UAC prompts"); });
  on("POST", "/jit/techmode/:id/launch", () => { throw unavailable("Starting a program in Technician Mode"); });

  // QR sign-in and emergency controls.
  get("/jit/qr/:id", () => { throw unavailable("QR sign-in"); });
  on("POST", "/jit/qr/:id/:action", () => { throw unavailable("QR sign-in"); });
  on("POST", "/jit/emergency", () => { throw notSaved(); });

  get("/jit/audit", auditList);
}

/** The query without client_id, for lists that already applied the client filter with the global rows kept. */
function withoutClient(c: Ctx) {
  const q = new URLSearchParams(c.query);
  q.delete("client_id");
  return q;
}

// Writes to the catalog, blocklist, exceptions, guardrails, settings, VirusTotal, and rules have no route here: they
// fall through to the default write answer, notSaved().
