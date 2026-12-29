// Display pieces shared by the Admin access pages: state labels, evidence flags, untrusted text, countdowns.
// Every status is shown with words (and an icon), never by color alone.
import {
  AlertTriangle, Ban, CheckCircle2, CircleDashed, CircleHelp, Clock, Copy, Hourglass, Loader2,
  ShieldAlert, UserCheck, XCircle, type LucideIcon,
} from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Badge, cx, Tooltip, useFeedback, type Tone } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { useUser } from "@/lib/scope";
import { copyText } from "@/lib/clipboard";
import { fmtDateTime, fmtDuration, timeAgo } from "@/lib/format";
import type { LeaseState, RequestState, RuleState, ScopeType } from "./api";
import type { RequestSource } from "./contract";
import { eventDetails, unseenWarningText, withReportedProcessName } from "./eventFacts";

type Info = { label: string; tone: Tone; icon: LucideIcon };

export const REQUEST_STATES: Record<RequestState, Info> = {
  captured: { label: "Received", tone: "gray", icon: CircleDashed },
  evaluating: { label: "Checking", tone: "blue", icon: Loader2 },
  awaiting_approval: { label: "Waiting for approval", tone: "yellow", icon: Hourglass },
  awaiting_confirmation: { label: "Waiting for the user to confirm", tone: "yellow", icon: UserCheck },
  approved: { label: "Approved", tone: "blue", icon: CheckCircle2 },
  denied: { label: "Denied", tone: "gray", icon: Ban },
  canceled: { label: "Canceled", tone: "gray", icon: XCircle },
  expired: { label: "Expired", tone: "gray", icon: Clock },
  superseded: { label: "Replaced by a newer request", tone: "gray", icon: CircleDashed },
  revoked: { label: "Taken back", tone: "red", icon: Ban },
};

/**
 * Admin session (lease) states. "Ended" means the device showed that admin rights are gone; "End not confirmed" means it
 * could not, so the temporary account may still work (glossary: side-session-notes glossary.md).
 */
export const LEASE_STATES: Record<LeaseState, Info> = {
  starting: { label: "Starting", tone: "blue", icon: Loader2 },
  active: { label: "Active", tone: "purple", icon: ShieldAlert },
  closing: { label: "Ending", tone: "blue", icon: Clock },
  access_closed: { label: "Ended", tone: "green", icon: CheckCircle2 },
  closure_unverified: { label: "End not confirmed", tone: "red", icon: AlertTriangle },
};

export const RULE_STATES: Record<RuleState, Info> = {
  draft: { label: "Draft", tone: "gray", icon: CircleDashed },
  in_review: { label: "In review", tone: "yellow", icon: Hourglass },
  published: { label: "Published", tone: "green", icon: CheckCircle2 },
  archived: { label: "Archived", tone: "gray", icon: XCircle },
};

function InfoBadge({ info, fallback }: { info?: Info; fallback: string }) {
  const i = info ?? { label: sentence(fallback), tone: "gray" as Tone, icon: CircleHelp };
  const Icon = i.icon;
  return (
    <Badge tone={i.tone}>
      <Icon className="size-3 shrink-0" aria-hidden />
      {i.label}
    </Badge>
  );
}

export const RequestStateBadge = ({ state }: { state: string }) => <InfoBadge info={REQUEST_STATES[state as RequestState]} fallback={state} />;
export const LeaseStateBadge = ({ state }: { state: string }) => <InfoBadge info={LEASE_STATES[state as LeaseState]} fallback={state} />;
export const RuleStateBadge = ({ state }: { state: string }) => <InfoBadge info={RULE_STATES[state as RuleState]} fallback={state} />;

export const OPEN_STATES: RequestState[] = ["captured", "evaluating", "awaiting_approval", "awaiting_confirmation"];

export const KIND_LABELS: Record<string, string> = {
  app: "Program", task: "Catalog task", techmode: "Technician Mode", techmode_launch: "Program in Technician Mode",
  login: "Technician sign-in", unlock: "Technician unlock", native: "UAC prompt",
  elevated_app: "Program as administrator", technician_mode: "Technician Mode", technician_login: "Technician sign-in",
};
/** A code such as "delete_failed" or "no_match" in sentence case: "Delete failed", "No match". */
export const sentence = (code: string | null | undefined): string => {
  const w = (code ?? "").replace(/[._]+/g, " ").trim();
  return w ? w[0]!.toUpperCase() + w.slice(1) : "";
};

export const kindLabel = (k: string | null | undefined) => (k ? KIND_LABELS[k] ?? sentence(k) : "");

export const SCOPE_LABELS: Record<ScopeType, string> = { global: "All clients", client: "Client", folder: "Device folder", device: "Device" };

/** Every request source (REQUEST_SOURCES) in words; an unknown one is shown as text by the caller. */
export const SOURCE_LABELS: Record<RequestSource, string> & Record<string, string | undefined> = {
  context_menu: "Right-click menu in Explorer", session_ui: "Admin Access app", techmode_palette: "Technician Mode launcher",
  portal: "Portal", catalog: "Catalog", credential_provider: "Windows sign-in screen", elevation_provider: "UAC prompt",
};

/** Reason codes from the broker and server (contract section 3.1), in words. */
export const REASON_LABELS: Record<string, string> = {
  policy_denied: "Denied by policy", malware_detected: "Malware detected", stale_evidence: "Evidence too old",
  scan_unavailable: "Scan unavailable", authentication_required: "Sign-in required", outside_technician_scope: "Outside the technician's scope",
  changed_artifact: "The file changed", changed_session: "The user's Windows session changed", expired_grant: "Approval expired before use",
  already_consumed: "Approval already used", enforcement_unavailable: "A protection this method needs is not available on the device",
  connectivity_required: "Needs a server connection", launch_failed: "Launch failed", cleanup_pending: "Cleanup pending",
  rate_limited: "Too many requests", cooldown: "Cooling down after a denial", unsupported_artifact: "Unsupported file",
  halted: "Emergency stop is on", journal_unavailable: "The device's admin access records are unavailable", bad_request: "Bad request", internal: "Internal error",
  // Design v2 (docs/jit-admin.md section 7.3).
  stale_attempt: "The device's try no longer matches the approval", unsupported_route: "This method is not supported on this device",
  execution_unconfirmed: "Never confirmed whether it ran", access_closure_unverified: "End of admin access not confirmed",
  disposal_pending: "Cleanup not finished", scan_pending: "Scan still running", approval_expired: "Approval expired unused",
  update_required: "Admin Access on the device needs an update", consumer_unverified: "The UAC prompt window could not be verified",
  program_unidentified: "Unknown program: nothing identifies it", evidence_changed: "The prompt or file changed after approval",
  prompt_closed: "The UAC prompt closed", native_wait_expired: "The UAC prompt is still waiting for IT", credential_unused: "Temporary admin credential given, never used",
  sign_in_failed: "Windows rejected the temporary admin credential", native_mismatch: "A different program started than the one approved",
  credential_dropped: "The UAC prompt did not pass the credential to Windows",
  sign_in_unobserved: "Sign-in not seen", program_unexamined: "The program's file could not be checked, and this client requires that",
  native_route_held: "UAC prompts are paused on this device until someone with admin access security checks it and resumes them",
  grant_reused: "An approval was used out of order, so it was used up and taken back",
  techmode_ended: "Technician Mode ended, so the unused approval was withdrawn",
  device_client_changed: "The device moved to another client",
};
export const reasonLabel = (c: string | null | undefined) => (c ? REASON_LABELS[c] ?? sentence(c) : "");

/**
 * Queue and request flags (the server's `flags`). `risk` is the plain sentence the request page lists before the decision
 * buttons and the queue row shows for its worst flag; `rank` orders them, worst first. Flags without `risk` need no thought
 * from an approver (informational, or said elsewhere on the page, such as the program's identity) and are listed only
 * under Technical details. A flag the server sends that is not listed here still shows, as a risk of the lowest rank.
 */
export type FlagInfo = { label: string; risk?: string; rank?: number; hint?: string };
export const FLAGS: Record<string, FlagInfo> = {
  detected: { label: "Malware found", rank: 1, risk: "Malware found: the device's scan detected a threat in this file." },
  reputation_flagged: { label: "Flagged on VirusTotal", rank: 2, risk: "Flagged on VirusTotal: antivirus engines there report this file as harmful. It is never approved automatically." },
  unidentified: { label: "Unknown program", rank: 3, risk: "Unknown program: nothing identifies what this prompt will run." },
  native_unidentified: { label: "Unknown program", rank: 3, risk: "Unknown program: nothing identifies what this prompt will run." },
  local_decision_revoked: { label: "Device's own approval taken back", rank: 4, risk: "The device approved this by itself, and the server took that approval back." },
  arguments_redacted: { label: "Command line partly hidden", rank: 5, risk: "Part of the command line is hidden or shortened, so you cannot see everything it will do." },
  unsigned: { label: "Not signed", rank: 6, risk: "Not signed: nothing proves who made this program." },
  scan_unavailable: { label: "No malware scan", rank: 7, risk: "No malware scan result: the scanner was off, missing, or timed out." },
  rule_conflict: { label: "Rules disagree", rank: 8, risk: "Rules that apply to this disagree, so the stricter one was used." },
  revocation_unconfirmed: { label: "Certificate not confirmed", rank: 9, risk: "The device could not confirm that the publisher's certificate is still valid (not revoked)." },
  stale_evidence: { label: "Checks out of date", rank: 10, risk: "The file checks are older than policy allows. The device checks again before anything runs." },
  // Informational: no risk line.
  user_writable: { label: "In a folder the user can change", hint: "Copied to a protected folder and checked there, so it cannot be swapped after approval." },
  auto_blocked: { label: "Rule approval blocked", hint: "A rule would have approved it, but a safety limit or a check that could not be confirmed sent it to a technician." },
  security_review: { label: "Needs security review" },
  local_decision: { label: "Decided on the device" },
  convenience: { label: "Started from a Technician Mode session" },
  techmode: { label: "Technician Mode" },
  needs_info: { label: "More information asked" },
  native: { label: "UAC prompt" },
  displayed: { label: "Name only, not verified" },
  identified: { label: "Invalid record", hint: "UAC prompt requests are never identified; a record that says so cannot be approved." },
  native_displayed: { label: "Name only, not verified" },
  native_auto_rules_off: { label: "Rules do not approve UAC prompts", hint: "Automatic rules never approve a UAC prompt; a technician decides." },
  handoff: { label: "Sent to the Admin Access app", hint: "The UAC prompt sent the user to the Admin Access app; no credential is given to Windows." },
  device_client_changed: { label: "Device moved to another client", hint: "The device moved to another client, so this request was ended and anything it approved was taken back." },
};

const UNKNOWN_RANK = 99;

/** The flags that are risks an approver must weigh, worst first. Unknown flags count, last. */
export function riskFlags(flags: string[] | null | undefined): string[] {
  const rank = (f: string) => (FLAGS[f] ? FLAGS[f]!.rank ?? Infinity : UNKNOWN_RANK);
  const list = [...new Set(flags ?? [])].filter((f) => rank(f) !== Infinity);
  return list.sort((a, b) => rank(a) - rank(b));
}

/** A flag's risk sentence, or for an unknown flag its code in words. */
export const riskText = (f: string): string => FLAGS[f]?.risk ?? `Flagged: ${sentence(f).toLowerCase()}.`;
export const flagLabel = (f: string): string => FLAGS[f]?.label ?? sentence(f);

/** Every flag as a quiet badge, for Technical details. Risks carry a warning icon. */
export function FlagBadges({ flags, onlyProblems }: { flags: string[] | null | undefined; onlyProblems?: boolean }) {
  const risks = new Set(riskFlags(flags));
  // One badge per label: the server sends "displayed" and "native_displayed" for the same fact.
  const labels = new Set<string>();
  const list = [...new Set(flags ?? [])].filter((f) => (!onlyProblems || risks.has(f)) && !labels.has(flagLabel(f)) && !!labels.add(flagLabel(f)));
  if (!list.length) return null;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {list.map((f) => {
        const info = FLAGS[f];
        const problem = risks.has(f);
        const badge = (
          <Badge tone={problem ? "yellow" : "gray"} className="cursor-default">
            {problem && <AlertTriangle className="size-3 shrink-0" aria-hidden />}
            {flagLabel(f)}
          </Badge>
        );
        const tip = info?.risk ?? info?.hint;
        return tip ? <Tooltip key={f} content={tip}><span tabIndex={0}>{badge}</span></Tooltip> : <span key={f}>{badge}</span>;
      })}
    </span>
  );
}

// ---------------------------------------------------------------- untrusted text

// Characters that do not show: they can hide or reorder what an approver reads ("invoice‮fdp.exe" shows as
// "invoiceexe.pdf"). They are shown as their code points instead (docs/jit-admin.md section 11.3): control
// characters, the soft hyphen, the combining grapheme joiner, format characters (Arabic number signs and letter mark,
// zero-width characters, direction marks, embeddings, overrides and isolates, line and paragraph separators, invisible
// operators, the byte order mark, interlinear annotations, and the supplementary-plane format characters), fillers
// (Hangul, Khmer, braille blank), variation selectors (Mongolian, standard, and supplement), and tags.
const HIDDEN_CLASS =
  "\\u0000-\\u0008\\u000B-\\u001F\\u007F-\\u009F\\u00AD\\u034F\\u0600-\\u0605\\u061C\\u06DD\\u070F\\u0890\\u0891\\u08E2" +
  "\\u115F\\u1160\\u17B4\\u17B5\\u180B-\\u180F\\u200B-\\u200F\\u2028-\\u202E\\u2060-\\u206F\\u2800\\u3164" +
  "\\uFE00-\\uFE0F\\uFEFF\\uFFA0\\uFFF9-\\uFFFB\\u{110BD}\\u{110CD}\\u{13430}-\\u{1343F}\\u{1BCA0}-\\u{1BCA3}" +
  "\\u{1D173}-\\u{1D17A}\\u{E0000}-\\u{E007F}\\u{E0100}-\\u{E01EF}";
const HIDDEN = new RegExp(`[${HIDDEN_CLASS}]`, "gu");
/** Also tab and line feed: for a command line exactly as read, where every character must be accounted for. */
const HIDDEN_EXACT = new RegExp(`[\\u0009\\u000A${HIDDEN_CLASS}]`, "gu");

export function hasHiddenChars(v: string, exact = false): boolean {
  const re = exact ? HIDDEN_EXACT : HIDDEN;
  re.lastIndex = 0;
  return re.test(v);
}

/**
 * Text that came from a file, the user, or the endpoint. Rendered as plain text (React escapes it; never HTML),
 * isolated from the surrounding text direction, with hidden characters made visible and flagged. `exact` also marks
 * tabs and line breaks, for text that must be shown exactly as read (a command line's `exact`).
 *
 * `path`, `command` and `exact` also keep the order of the parts as read. One left-to-right isolate is not enough: a
 * backslash between two right-to-left folder names takes their direction, so "C:\Users\<Persian>\<Persian>\x.exe" would
 * show its two folders swapped. Each run between separators (backslash and slash; for `command` and `exact` also spaces
 * and quotes) is its own isolate, so a right-to-left name reads right to left in its own place and the parts stay left
 * to right.
 */
export function PlainText({ value, mono, className, empty, exact, path, command }: {
  value: string | null | undefined; mono?: boolean; className?: string; empty?: ReactNode; exact?: boolean; path?: boolean; command?: boolean;
}) {
  if (value === null || value === undefined || value === "") return <>{empty ?? <span className="text-ink-300">—</span>}</>;
  const parts: ReactNode[] = [];
  let last = 0;
  let hidden = false;
  const sep = exact || command ? /([\\/\s"']+)/ : path ? /([\\/]+)/ : null;
  const text = (s: string, at: number) => {
    if (!sep) return parts.push(s);
    s.split(sep).forEach((piece, i) => {
      if (!piece) return;
      // Odd indexes are the separators split() captured; they stay in the left-to-right isolate around them.
      parts.push(i % 2 ? piece : <bdi key={`${at}-${i}`}>{piece}</bdi>);
    });
  };
  const re = exact ? HIDDEN_EXACT : HIDDEN;
  re.lastIndex = 0;
  for (let m = re.exec(value); m; m = re.exec(value)) {
    hidden = true;
    if (m.index > last) text(value.slice(last, m.index), last);
    const code = m[0].codePointAt(0)!.toString(16).toUpperCase().padStart(4, "0");
    parts.push(<span key={m.index} className="mx-px rounded bg-red-100 px-0.5 font-mono text-[11px] text-red-800">U+{code}</span>);
    last = m.index + m[0].length;
  }
  if (last < value.length) text(value.slice(last), last);
  return (
    <span className={cx("break-words", mono && "font-mono text-[12.5px] break-all", className)}>
      <bdi dir="ltr" className="whitespace-pre-wrap">{parts}</bdi>
      {hidden && (
        <Badge tone="red" className="ml-1.5 align-middle">
          <AlertTriangle className="size-3" aria-hidden />Hidden characters shown
        </Badge>
      )}
    </span>
  );
}

/** A SHA-256 or other digest: monospace, wraps anywhere, with a copy button. */
export function Digest({ value, short }: { value: string | null | undefined; short?: boolean }) {
  const { toast } = useFeedback();
  if (!value) return <span className="text-ink-300">—</span>;
  const shown = short && value.length > 20 ? `${value.slice(0, 12)}…${value.slice(-6)}` : value;
  return (
    <span className="inline-flex max-w-full items-start gap-1">
      <span className="font-mono text-[12px] break-all text-ink-800" title={short ? value : undefined}>{shown}</span>
      <button
        type="button"
        aria-label="Copy digest"
        className="mt-px shrink-0 rounded p-0.5 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
        onClick={async () => toast((await copyText(value)) ? "Copied" : "Could not copy", "info")}
      >
        <Copy className="size-3.5" />
      </button>
    </span>
  );
}

// ---------------------------------------------------------------- time

/** The current time, updated every `ms` milliseconds while mounted. */
export function useNow(ms = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

export function fmtLeft(ms: number): string {
  if (ms <= 0) return "0s";
  const s = Math.ceil(ms / 1000);
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m ${String(sec).padStart(2, "0")}s`;
  return `${sec}s`;
}

/** "12m 04s left" until a deadline. Past the deadline it says so; it never claims anything was removed. */
export function Countdown({ to, pastLabel = "Deadline passed", className }: { to: string | null | undefined; pastLabel?: string; className?: string }) {
  const now = useNow(1000);
  if (!to) return <span className="text-ink-300">—</span>;
  const left = new Date(to).getTime() - now;
  return (
    <Tooltip content={fmtDateTime(to)}>
      <span role="timer" tabIndex={0} className={cx("tabular-nums whitespace-nowrap", left <= 0 ? "text-ink-500" : left < 60_000 ? "font-semibold text-red-700" : "text-ink-800", className)}>
        {left > 0 ? `${fmtLeft(left)} left` : pastLabel}
      </span>
    </Tooltip>
  );
}

export function When({ ts, className }: { ts: string | null | undefined; className?: string }) {
  if (!ts) return <span className="text-ink-300">—</span>;
  return (
    <Tooltip content={fmtDateTime(ts)}>
      <span tabIndex={0} className={cx("whitespace-nowrap", className)}>{timeAgo(ts)}</span>
    </Tooltip>
  );
}

// ---------------------------------------------------------------- errors

export const CONFLICT_TEXT = "This request changed; reload to see the current state.";

export const isConflict = (e: unknown) => e instanceof ApiError && e.status === 409;

/** Yes / no / not reported, in words with an icon. */
export function YesNo({ value, yes = "Yes", no = "No", good = true }: { value: boolean | null | undefined; yes?: string; no?: string; good?: boolean }) {
  if (value === null || value === undefined) {
    return <span className="inline-flex items-center gap-1 text-ink-500"><CircleHelp className="size-3.5" aria-hidden />Not reported</span>;
  }
  const ok = value === good;
  const Icon = ok ? CheckCircle2 : XCircle;
  return (
    <span className={cx("inline-flex items-center gap-1", ok ? "text-emerald-700" : "text-red-700")}>
      <Icon className="size-3.5" aria-hidden />{value ? yes : no}
    </span>
  );
}

/** One evidence row: a label, the value, and an explicit problem note when the value needs attention. */
export function EvidenceRow({ label, children, problem }: { label: ReactNode; children: ReactNode; problem?: string | null }) {
  return (
    <div className={cx("grid gap-1 border-b border-ink-100 py-2 last:border-0 sm:grid-cols-[11rem_1fr] sm:gap-3", problem && "bg-amber-50/60 -mx-4 px-4")}>
      <dt className="text-[13px] text-ink-500">{label}</dt>
      <dd className="min-w-0 text-[13px] text-ink-900">
        {children}
        {problem && (
          <div className="mt-1 flex items-start gap-1.5 text-[12.5px] font-medium text-amber-900">
            <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />
            <span>{problem}</span>
          </div>
        )}
      </dd>
    </div>
  );
}

/**
 * A device whose admin access module is too old to register (module_update_required), in the words of the server's
 * update_required refusal.
 */
export const MODULE_UPDATE_TEXT = "Admin Access on this device needs an update.";
export const MODULE_UPDATE_EFFECT = "It is too old to register, so nothing on this device can be approved until it is updated.";

export const NO_RECORD_TEXT = "The device had no record of this admin session when it was taken back, so its end could not be confirmed.";

/** An admin session (lease) the device had no record of (its journal was lost): its end could not be confirmed. */
export function NoRecordBadge() {
  return (
    <Tooltip content={NO_RECORD_TEXT}>
      <span tabIndex={0} aria-label={`No device record. ${NO_RECORD_TEXT}`}><Badge tone="red"><AlertTriangle className="size-3" aria-hidden />No device record</Badge></span>
    </Tooltip>
  );
}

/**
 * Event kinds in words, keyed by the server's exact kinds (server/internal/jit on WS1's branch; its hand-over at 3c107a0
 * lists the 16 native kinds). Every native kind the server emits has a label; so do the other kinds whose
 * generated wording would mislead. Any other kind reads from the kind itself.
 */
export const EVENT_LABELS: Record<string, string> = {
  // The native route (attempts.go, leases.go, gateway.go): "UAC prompt" in words.
  "native.attempt": "A UAC prompt was seen",
  "native.attempt_conflict": "A UAC prompt report did not match the try already recorded, so it was ignored",
  "native.exchange_conflict": "The device took back an earlier report about the administrator credential; the earlier report stays",
  "native.attempt_malformed": "A UAC prompt report from the device could not be read, so it was refused",
  "native.ungranted": "A credential left Admin Access on the device without an approval for its try",
  "native.released": "The temporary admin credential was given to the UAC prompt",
  "native.credential_dropped": "The UAC prompt did not pass the credential to Windows; the approval can be used again",
  "native.sign_in_failed": "Windows rejected the temporary admin credential",
  "native.credential_unused": "The temporary admin credential was not used in time, so it was closed",
  "native.sign_in_unobserved": "Windows took the credential, but no sign-in was seen; the work may have run",
  "native.exchange": "The sign-in moved on",
  "native.first_process_unseen": "The program was not seen starting, so it was not compared with the file Admin Access checked",
  // ND-L1, the broker's warning that nothing will be compared (WS1 29bbe30; NOT_COMPARED_EVENT in leaseFacts.ts).
  "native.first_process_not_compared": "No file was checked for this prompt, so the program Windows started is not compared with anything",
  "native.foreign_sign_in_failure": "A failed sign-in to the temporary account came from outside the prompt; it changed nothing",
  "native.sign_in_after_failure": "A sign-in was seen after Windows had rejected the credential; access ends as after any sign-in",
  "native.mismatch": "A different program ran as administrator on this device before it was ended. Check the device.",
  "native.hold_set": "UAC prompts were paused on this device",
  "native.hold_cleared": "UAC prompts were resumed on this device",
  // Kinds the generated wording would misread.
  "decision.unconfirmed": "The approval is used up, but whether the work ran was never confirmed",
  "lease.grant_mismatch": "An admin session report named an approval for another method, so it was kept unlinked",
  "broker.update_required": "Admin Access on this device needs an update: the device is stopped and gets no approvals",
  "lease.update_required": "Admin Access that needs an update reported this admin session; an open one is taken back",
  // Kinds whose generated wording would use the code's names (glossary.md).
  "lease.access_closed": "Admin rights removed",
  "lease.child_process": "A program started inside the admin session",
  "lease.closure_unverified": "Admin session ended, but the device did not confirm that admin rights are gone",
  "lease.disposal": "Cleanup of the temporary account reported",
  "lease.malformed": "An admin session report from the device could not be read",
  "lease.presence_lost": "The device lost contact during an admin session",
  "lease.renew_requested": "Renewal requested",
  "lease.revoke_requested": "End requested",
  "lease.unaccounted": "The device reported an admin session the server does not know",
  "broker.clock_rollback": "The device's clock moved backward",
  "broker.clock_behind": "The device's clock is behind the server's, so Admin Access approves nothing offline until it is corrected",
  "broker.rate_dropped": "Admin Access sent more reports than the server takes; the extra ones were dropped (requests among them were refused)",
  "broker.event": "Admin Access reported an event",
  "broker.key_approved": "New device key accepted",
  "broker.key_changed": "Device key changed",
  "broker.key_rejected": "New device key rejected",
  "broker.key_revoked": "Device key revoked",
  "broker.registered": "Admin Access registered",
  "broker.retired": "Admin Access removed",
  "broker.retire_refused": "Removing Admin Access was refused",
  "broker.unretired": "Admin Access registered again after it was removed",
  "broker.seq_gap": "Events from the device are missing (a gap in their numbering)",
  "grant.issued": "Approval sent to the device",
  "grant.consumed": "The device used the approval",
  "grant.expired": "Approval expired unused",
  "grant.refused": "Approval refused",
  "guardrails.changed": "Safety limits changed",
  "techmode.revoked": "Technician Mode ended",
  "rule.pilot_expired": "Trial rule expired",
  "emergency.block_digest": "Admin rights blocked for a file by its SHA-256",
};

/** The first part of an event kind, for kinds without a label: the glossary's words, not the code's. */
const EVENT_AREAS: Record<string, string> = {
  lease: "Admin session", broker: "Admin Access", grant: "Approval", guardrails: "Safety limits", techmode: "Technician Mode",
  qr: "QR sign-in", native: "UAC prompt", decision: "Decision", emergency: "Emergency controls",
};

/** The exchange states of a native.exchange event, in words. */
const EXCHANGE_WORDS: Record<string, string> = {
  prepared: "account prepared", released: "credential given to Windows", authenticated: "signed in", started: "started",
  failed: "sign-in rejected", unused: "not used", dropped: "not handed to Windows", unconfirmed: "not confirmed",
};

/** An audit or request event in words: "Lease closed", plus a short reason or message from its data when present. */
/**
 * Why the device's native route is held (`native_hold.reason`, and the reason on native.hold_set): a native_mismatch,
 * or contract item 86's `first_process_unseen_repeated` (native_first_process_unseen twice on the device within 7
 * days). `why` finishes "The route is held: …"; `text` is the sentence the device page shows.
 */
export const HOLD_REASONS: Record<string, { why: string; text: string }> = {
  native_mismatch: {
    why: "a different program ran as administrator on it",
    text: "A different program ran as administrator on this device before it was ended. Check the device.",
  },
  first_process_unseen_repeated: {
    why: "twice within 7 days, the program a technician approved was not seen starting on it",
    text: "The program a technician approved was not seen starting, twice within 7 days. Check the device before resuming UAC prompts.",
  },
};

/** The device page's sentence for a pause (hold) of UAC prompts. An unknown reason still shows it; only its cause is unnamed. */
export function holdReasonText(reason: string | null | undefined): string {
  const known = reason ? HOLD_REASONS[reason] : undefined;
  if (known) return known.text;
  return reason ? `Admin Access paused UAC prompts for a reason this page does not know (${reason.slice(0, 60)}). Check the device before resuming them.`
    : "Admin Access paused UAC prompts without giving a reason. Check the device before resuming them.";
}

/**
 * An event in words. A `process_name` in its details (the unseen warning's, contract item 92) is appended with its label:
 * the name Windows reported, never checked, never the program that ran.
 */
export function eventText(kind: string, body?: { lease_id?: unknown; data?: Record<string, unknown> | null } | null): string {
  // A broker warning's details are in body.data.data (WS1 29bbe30); eventDetails reads them there.
  const d = eventDetails(body);
  return withReportedProcessName(eventSentence(kind, d), d);
}

function eventSentence(kind: string, d: Record<string, unknown>): string {
  const words = kind.replace(/[._]+/g, " ").trim();
  const dot = kind.indexOf(".");
  const area = dot > 0 ? EVENT_AREAS[kind.slice(0, dot)] : undefined;
  const head = EVENT_LABELS[kind]
    ?? (area ? `${area}: ${kind.slice(dot + 1).replace(/[._]+/g, " ").trim()}` : words ? words[0]!.toUpperCase() + words.slice(1) : "Event");
  // The mismatch shows the path of what ran (`path`; `image` before WS1 3c107a0); the exchange shows its new state.
  // Both are the device's untrusted text, and callers render the result as plain text.
  const ran = typeof d.path === "string" && d.path ? d.path : typeof d.image === "string" && d.image ? d.image : null;
  if (kind === "native.mismatch" && ran) return `${head} Path: ${ran.slice(0, 300)}`;
  // Which field of the report could not be read (for example native.evidence_class).
  if (kind === "native.attempt_malformed" && typeof d.why === "string" && d.why) return `${head} (${d.why.slice(0, 100)})`;
  if (kind === "native.hold_set" && typeof d.reason === "string" && HOLD_REASONS[d.reason]) return `${head}: ${HOLD_REASONS[d.reason]!.why}`;
  if (kind === "native.first_process_unseen") return unseenWarningText(head, d);
  // A technician accepted a changed key that registered without the current contract: the device was halted at once.
  if (kind === "broker.update_required" && d.on === "key_approved") {
    return "A changed device key from Admin Access that needs an update was accepted, so the device is stopped and gets no approvals";
  }
  if (kind === "broker.update_required" && typeof d.broker_version === "string" && d.broker_version) {
    return `${head} (version ${d.broker_version.slice(0, 40)})`;
  }
  // The broker's own message would repeat the label; how far behind the clock was is the detail (review B-32).
  if (kind === "broker.clock_behind") {
    const behind = Number(d.behind_s);
    return Number.isFinite(behind) && behind > 0 ? `${head} (behind by ${fmtDuration(behind)})` : head;
  }
  if (kind === "native.exchange" && typeof d.state === "string" && d.state) return `${head}: ${EXCHANGE_WORDS[d.state] ?? sentence(d.state).toLowerCase()}`;
  // A native broker warning this page names (WS1 29bbe30 stores the broker's category, severity and message with it):
  // the label says what happened, so the broker's own message, which would repeat it, is not appended.
  if (kind.startsWith("native.") && EVENT_LABELS[kind] && typeof d.category === "string") return head;
  const detail = ["message", "reason", "note", "detail", "summary"].map((k) => d[k]).find((v) => typeof v === "string" && v.trim());
  return detail ? `${head}: ${String(detail).slice(0, 300)}` : head;
}

/**
 * Whether the technician can act for every client. The server requires it for anything without a client: global
 * rules, settings, guardrails, and catalog items, blocklist writes, global halts, and suspending a technician.
 */
export function useAllClients(): boolean {
  const user = useUser();
  return user.role === "admin" || user.all_clients;
}

export const ALL_CLIENTS_NOTE = "Changes that apply to every client need access to all clients.";

export const SECOND_FACTOR_TEXT =
  "This needs a portal sign-in that used a second factor: an authenticator code, or single sign-on whose identity provider reports a multifactor sign-in. " +
  "Sign out and sign in again that way, then try again.";

/**
 * The plain reason for a refusal from the grant rules (D21): API keys never produce grants, and some actions need a
 * second factor. Matched on the server's code or message (403 "Two-factor sign-in is required", "…API keys cannot do it").
 */
export function secondFactorProblem(e: unknown, what = "This"): string | null {
  if (!(e instanceof ApiError) || (e.status !== 401 && e.status !== 403)) return null;
  const text = `${e.code ?? ""} ${e.message}`.toLowerCase();
  if (/api[ _-]?key/.test(text)) return `${what} cannot be done with an API key. Sign in to the portal as yourself.`;
  if (/second[ _-]?factor|two[ _-]?factor|2fa|mfa|totp|multi[ _-]?factor/.test(text)) return SECOND_FACTOR_TEXT;
  return null;
}
