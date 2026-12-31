// Compliance: the checks of server/internal/compliance on the demo's devices, worked out from the other fixtures (drives,
// antivirus, updates, Windows builds, configurations), plus one excused device and an excuse that ended. The requirements can be changed until the
// page is reloaded.

import { keptText } from "@/lib/antivirusFacts";
import type { CheckId, CheckResult as Result, CheckState, ComplianceException, ComplianceSettings } from "@/lib/compliance";
import { CONFIG_AGENT } from "@/lib/configurations";
import { fmtDateTime } from "@/lib/format";
import { deviceByName, devices, type DemoDevice } from "./base";
import { configurationStates } from "./configurations";
import { avReport, avStatus, bitlockerState, patches, ratedSeverity } from "./rmm";
import { day, daysAgo, DemoError, get, on, type Ctx } from "../server";

const CHECKS: { id: CheckId; label: string; requirement: string }[] = [
  { id: "encryption", label: "Drive encryption", requirement: "BitLocker protects the Windows drive" },
  { id: "firewall", label: "Firewall", requirement: "Windows Firewall is on for every kind of network, or another firewall is" },
  { id: "antivirus", label: "Antivirus", requirement: "An antivirus is on, and Microsoft Defender's definitions are current" },
  { id: "updates", label: "Updates", requirement: "No critical or important update has been missing for too long (blocked updates do not count)" },
  { id: "windows", label: "Windows version", requirement: "Microsoft still sends updates for this version of Windows" },
  { id: "configurations", label: "Configurations", requirement: "Every configuration for the device is applied, and none differs" },
];
const DEFAULTS: ComplianceSettings = {
  checks: Object.fromEntries(CHECKS.map((c) => [c.id, true])), encryption_for: "workstations", update_days: 14, signature_days: 7, stale_days: 30,
};
let settings: ComplianceSettings = structuredClone(DEFAULTS);

const exceptions = new Map<string, ComplianceException>([
  [`${deviceByName("HVD-WS-102").id}:encryption`, { reason: "Drives the panoramic X-ray; its vendor does not support Secure Boot", until: day(120), created_by_name: "Jordan Ellis", created_at: daysAgo(9) }],
  [`${deviceByName("HVD-APP01").id}:firewall`, { reason: "The vendor of the imaging software asked for it during setup", until: day(-2), created_by_name: "Jordan Ellis", created_at: daysAgo(16) }],
]);
const over = (x: ComplianceException) => !!x.until && x.until < day(0);

const plural = (n: number) => (n === 1 ? "1 day" : `${n} days`);

function encryption(d: DemoDevice): Result {
  if (settings.encryption_for === "laptops" && !["laptop", "tablet"].includes(d.device_type)) return { state: "not_applicable", detail: "Only laptops and tablets must be encrypted" };
  if (settings.encryption_for === "workstations" && !["laptop", "tablet", "desktop"].includes(d.device_type)) return { state: "not_applicable", detail: "Only laptops, tablets, and desktops must be encrypted" };
  const s = bitlockerState(d);
  if (s === "protected") return { state: "pass", detail: "BitLocker is on for C:" };
  if (s === "encrypting") return { state: "fail", detail: "C: is being encrypted (64%)" };
  if (s === "waiting" || s === "suspended") return { state: "fail", detail: "C: is encrypted, but BitLocker does not protect it", fix: "Resume BitLocker, or turn it on, for this drive." };
  return { state: "fail", detail: "C: is not encrypted", fix: "Turn BitLocker on from the device's Encryption tab, or by a configuration." };
}

function firewall(d: DemoDevice): Result {
  if (d.agent_version.localeCompare(CONFIG_AGENT, undefined, { numeric: true }) < 0 || !d.online) return { state: "unknown", detail: "The device has not reported its firewall (needs agent 0.1.44 or later)" };
  return d.hostname === "HVD-APP01"
    ? { state: "fail", detail: "Windows Firewall is off for domain networks", fix: "Turn it on on the device, or keep it on with a configuration." }
    : { state: "pass", detail: "Windows Firewall is on" };
}

function antivirus(d: DemoDevice): Result {
  const r = antivirusReported(d);
  const at = avReport(d).av_last_online_at;
  if (!at) return r;
  const then = r.state === "pass" ? "" : r.detail;
  return { ...r, detail: keptText(fmtDateTime(at), then), as_of: at, then };
}

function antivirusReported(d: DemoDevice): Result {
  const st = avStatus(d);
  const fix = "Open the device's Antivirus tab, or set Microsoft Defender in its policy.";
  if (!st.realtime_enabled) return { state: "fail", detail: "Real-time protection is off", fix };
  if (st.signature_age_days > settings.signature_days) return { state: "fail", detail: `Microsoft Defender's definitions are ${st.signature_age_days} days old`, fix };
  return { state: "pass", detail: "Microsoft Defender is on" };
}

function updates(d: DemoDevice): Result {
  const age = (at: string) => Math.floor((Date.now() - Date.parse(at)) / 86400_000);
  const lacks = patches.filter((p) => p.device_id === d.id && p.kind === "os" && p.status !== "installed" && ["critical", "important"].includes(ratedSeverity(p)));
  const n = lacks.filter((p) => p.status === "rejected").length;
  const blocked = n === 0 ? "" : n === 1 ? " (1 blocked update does not count)" : ` (${n} blocked updates do not count)`;
  const late = lacks.filter((p) => p.status !== "rejected" && age(p.released_at ?? p.detected_at ?? new Date().toISOString()) > settings.update_days);
  if (!late.length) return { state: "pass", detail: `No critical or important update has been missing for more than ${plural(settings.update_days)}${blocked}` };
  const oldest = Math.max(...late.map((p) => age(p.released_at ?? p.detected_at!)));
  return late.length === 1
    ? { state: "fail", detail: `1 critical or important update has been missing for ${plural(oldest)}${blocked}`, fix: "Install it from the device's Patching tab." }
    : { state: "fail", detail: `${late.length} critical or important updates have been missing for up to ${plural(oldest)}${blocked}`, fix: "Install them from the device's Patching tab." };
}

function windows(d: DemoDevice): Result {
  const build = String(d.os_build).split(".")[0]!;
  const ends = d.role === "server"
    ? { 26100: "Windows Server 2025 gets updates until November 14, 2034" }[build] ?? "Windows Server 2022 gets updates until October 14, 2031"
    : { 26200: "Windows 11 25H2 gets updates until October 12, 2027" }[build];
  if (ends) return { state: "pass", detail: ends };
  return { state: "fail", detail: `${build === "19045" ? "Windows 10 22H2" : "Windows 11 24H2"} no longer gets updates`, fix: "Upgrade it to a supported version." };
}

function configurations(d: DemoDevice): Result {
  const all = configurationStates(d);
  const excused = all.flatMap((c) => c.excused);
  const r = configurationsApplied(all);
  return excused.length ? { ...(r.state === "pass" ? { state: "excepted", detail: "All are applied, apart from excused failures" } : r), excused } : r;
}

function configurationsApplied(all: ReturnType<typeof configurationStates>): Result {
  const fix = "The device's Configurations tab shows why.";
  const of = (state: string) => all.filter((c) => c.state === state).map((c) => c.name).join(", ");
  if (!all.length) return { state: "not_applicable", detail: "No configuration applies to the device" };
  if (of("failed")) return { state: "fail", detail: `Failed: ${of("failed")}`, fix };
  if (of("differs")) return { state: "fail", detail: `Differs from: ${of("differs")}`, fix };
  // Waiting for people to sign in counts as applied, as on a real server.
  const waits = all.filter((c) => !["applied", "waiting_sign_in", "not_applicable", "overridden", "acknowledged"].includes(c.state));
  if (waits.length) return { state: "unknown", detail: `Not applied yet: ${waits.map((c) => c.name).join(", ")}`, fix };
  return { state: "pass", detail: "All are applied" };
}

const RUN: Record<CheckId, (d: DemoDevice) => Result> = { encryption, firewall, antivirus, updates, windows, configurations };

function judge(d: DemoDevice) {
  const checks: Record<string, Result> = {};
  const excused: Record<string, ComplianceException> = {};
  const ended: Record<string, ComplianceException> = {};
  let state: "pass" | "fail" | "unknown" = "pass";
  for (const c of CHECKS) {
    const r = RUN[c.id](d);
    const any = exceptions.get(`${d.id}:${c.id}`);
    const x = any && !over(any) ? any : undefined;
    if (x) excused[c.id] = x;
    else if (any) ended[c.id] = any;
    if (x && (r.state === "fail" || r.state === "unknown")) r.state = "excepted";
    checks[c.id] = r;
    if (!settings.checks[c.id]) continue;
    if (r.state === "fail") state = "fail";
    else if (r.state === "unknown" && state !== "fail") state = "unknown";
  }
  return {
    device_id: d.id, device_name: d.hostname, client_id: d.client_id, client_name: d.client_name, device_type: d.device_type, role: d.role, os_name: d.os_name,
    online: d.online, last_seen_at: d.last_seen_at, state, checks, exceptions: excused, ended_exceptions: ended,
  };
}
type Judged = ReturnType<typeof judge>;

const judged = (ctx: Ctx) => devices.filter((d) => !ctx.query.get("client_id") || String(d.client_id) === ctx.query.get("client_id")).map(judge)
  .sort((a, b) => a.client_name.localeCompare(b.client_name) || a.device_name.localeCompare(b.device_name));
const having = (list: Judged[], id: string, state: CheckState) => list.filter((d) => d.checks[id]!.state === state).length;
const inState = (list: Judged[], state: string) => list.filter((d) => d.state === state).length;
const checksWith = <T>(extra: (id: CheckId) => T) => CHECKS.map((c) => ({ ...c, counted: !!settings.checks[c.id], ...extra(c.id) }));

function ofDevice(id: string) {
  const d = devices.find((x) => String(x.id) === id);
  if (!d) throw new DemoError(404, "device not found", "not_found");
  const j = judge(d);
  return { checked: true, state: j.state, checks: checksWith((c) => ({ ...j.checks[c]!, exception: j.exceptions[c] ?? null, ended_exception: j.ended_exceptions[c] ?? null })) };
}

/** `GET /reports/compliance` (server/internal/reports, runCompliance). */
function report(ctx: Ctx) {
  const by = ctx.query.get("group") || "device";
  const list = judged(ctx);
  const counted = CHECKS.filter((c) => settings.checks[c.id]);
  const text = (key: string, label: string) => ({ key, label, kind: "text" });
  const number = (key: string, label: string) => ({ key, label, kind: "number" });
  const pass = inState(list, "pass");
  const notes = [
    `As of ${new Date().toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric" })}: ${pass} of ${list.length} Windows devices meet every requirement, ${inState(list, "fail")} do not, and ${inState(list, "unknown")} have not reported enough to tell.`,
    ...counted.map((c) => `${c.label}: ${c.requirement}.`),
  ];
  const base = { key: "compliance", title: "Security compliance", group: by, notes };
  if (by === "client") {
    const row = (name: string, ds: Judged[]) => ({
      name, devices: ds.length, compliant: inState(ds, "pass"), compliant_pct: ds.length ? Math.round((100 * inState(ds, "pass")) / ds.length) : 0, unknown: inState(ds, "unknown"),
      ...Object.fromEntries(counted.map((c) => [c.id, having(ds, c.id, "fail")])),
    });
    return {
      ...base, totals: row("Total", list), rows: [...new Set(list.map((d) => d.client_name))].map((n) => row(n, list.filter((d) => d.client_name === n))),
      columns: [text("name", "Client"), number("devices", "Devices"), number("compliant", "Compliant"), { key: "compliant_pct", label: "Compliance", kind: "percent" }, number("unknown", "Not known"),
        ...counted.map((c) => number(c.id, `Fails ${c.label.charAt(0).toLowerCase()}${c.label.slice(1)}`))],
    };
  }
  if (by === "check") {
    const states: [CheckState, string][] = [["pass", "Meets it"], ["fail", "Fails"], ["unknown", "Not known"], ["excepted", "Exception"], ["not_applicable", "Not for it"]];
    return {
      ...base, columns: [text("name", "Requirement"), text("requirement", "What a device needs"), ...states.map(([k, label]) => number(k, label))],
      rows: counted.map((c) => ({ name: c.label, requirement: c.requirement, ...Object.fromEntries(states.map(([k]) => [k, having(list, c.id, k)])) })),
    };
  }
  const WORDS: Record<CheckState, string> = { pass: "Yes", fail: "No", unknown: "Not known", excepted: "Exception", not_applicable: "Not needed" };
  return {
    ...base, columns: [text("name", "Device"), ...(ctx.query.get("client_id") ? [] : [text("client", "Client")]), text("state", "Compliant"), ...counted.map((c) => text(c.id, c.label)), text("why", "What is missing")],
    rows: list.map((d) => ({
      name: d.device_name, client: d.client_name, state: WORDS[d.state], ...Object.fromEntries(counted.map((c) => [c.id, WORDS[d.checks[c.id]!.state]])),
      why: counted.flatMap((c) => {
        const r = d.checks[c.id]!;
        const x = d.exceptions[c.id];
        return [
          ...(r.state === "excepted" ? (x ? [`${c.label} excepted: ${x.reason}`] : []) : ["fail", "unknown"].includes(r.state) || r.as_of ? [r.detail] : []),
          ...(r.excused ?? []).map((e) => `${e.configuration_name} (${e.part}) excepted: ${e.reason}`),
        ];
      }).join(". "),
    })),
  };
}

export function register() {
  get("/rmm/compliance/summary", (c) => {
    const list = judged(c);
    return {
      devices: { total: list.length, pass: inState(list, "pass"), fail: inState(list, "fail"), unknown: inState(list, "unknown") }, settings,
      checks: checksWith((id) => Object.fromEntries((["pass", "fail", "unknown", "excepted", "not_applicable"] as CheckState[]).map((s) => [s, having(list, id, s)]))),
    };
  });
  get("/rmm/compliance/devices", (c) => {
    const q = c.query;
    const [state, check, text] = [q.get("state"), q.get("check"), (q.get("q") ?? "").trim().toLowerCase()];
    const rows = judged(c).filter((d) => (!text || `${d.device_name} ${d.client_name}`.toLowerCase().includes(text)) && (!state || (check ? d.checks[check]?.state : d.state) === state));
    const offset = Number(q.get("offset") || 0);
    return { items: rows.slice(offset, offset + Number(q.get("limit") || 100)), total: rows.length };
  });
  get("/rmm/compliance/settings", () => ({ settings, defaults: DEFAULTS, checks: checksWith(() => ({})) }));
  on("PUT", "/rmm/compliance/settings", (c) => {
    settings = { ...settings, ...c.body, checks: { ...settings.checks, ...c.body?.checks } };
    return { settings, defaults: DEFAULTS, checks: checksWith(() => ({})) };
  });
  get("/rmm/devices/:id/compliance", (c) => ofDevice(c.params.id!));
  on("PUT", "/rmm/devices/:id/compliance/:check/exception", (c) => {
    if (!String(c.body?.reason ?? "").trim()) throw new DemoError(400, "reason: say why, in 1 to 500 characters on one line", "bad_request");
    if (c.body.until && c.body.until <= day(0)) throw new DemoError(400, "until is the last day the device is excused, so it must be after today. Leave it empty for no end.", "bad_request");
    exceptions.set(`${c.params.id}:${c.params.check}`, { reason: String(c.body.reason).trim(), until: c.body.until || null, created_by_name: "Alex Morgan", created_at: new Date().toISOString() });
    return ofDevice(c.params.id!);
  });
  on("DELETE", "/rmm/devices/:id/compliance/:check/exception", (c) => {
    exceptions.delete(`${c.params.id}:${c.params.check}`);
    return ofDevice(c.params.id!);
  });
  get("/reports/compliance", report);
}
