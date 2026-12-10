// One admin access request, decision first: what is asked for, who asks, on which device and client, why, how long,
// what is risky about it in a few plain sentences (worst first), and the decision buttons. What was checked follows;
// everything else (how policy decided, tries, history, raw identifiers) is in one collapsed Technical details section.
// Every string from the file, the user, or the endpoint is rendered as plain text. A decision names the record version
// it was made on; a stale one gets 409 and is never resent.
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle, ArrowLeft, Ban, Check, ChevronRight, CircleCheck, FilePlus2, Hand, MessageCircleQuestion, RefreshCcw, ShieldUser, Wrench, XCircle,
} from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { Badge, Button, Card, Checkbox, cx, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, Modal, PageHeader, Select, Textarea, useFeedback } from "@/components/ui";
import { ApiError, errorMessage } from "@/lib/api";
import { fmtBytes, fmtDateTime, fmtDuration } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope, useUser } from "@/lib/scope";
import { Banner, ClientLink, DeviceLink } from "@/pages/rmm/parts";
import {
  attemptList, idempotencyKey, isStale, jitApi, jitKey, PERM, secondsToMinutes, type DecideBody, type Evidence,
  type RequestDetail as Detail,
} from "./api";
import {
  ArgumentsText, ATTEMPT_STATES, DecisionStateBadge, FileChecks, LeaseLines, NativePromptCard, NativePromptDetails, nativeApproval, nextStepText,
  OWNER_ALLOWANCE_TEXT, routeLabel, TRACE_DETAILS, type AcknowledgmentField, type NativeApproval,
} from "./native";
import type { Continuation } from "./contract";
import { DETAILS_NOT_READ } from "./detailsFacts";
import { leaseContextFrom } from "./leaseFacts";
import { publisherState } from "./publisherFacts";
import { actionLabel } from "./ruleParts";
import { ReputationValue, reputationProblem } from "./reputation";
import {
  CONFLICT_TEXT, Countdown, REQUEST_STATES, Digest, eventText, EvidenceRow, FlagBadges, hasHiddenChars, HOLD_REASONS, kindLabel, FLAGS, LeaseStateBadge, OPEN_STATES,
  PlainText, reasonLabel, RequestStateBadge, riskFlags, riskText, secondFactorProblem, sentence, SOURCE_LABELS, When, YesNo,
} from "./shared";

const SIGNATURE_TEXT: Record<string, string> = {
  trusted: "Signed, chain trusted", untrusted_root: "Signed, but the certificate chain is not trusted", unsigned: "Not signed", invalid: "Signature invalid", error: "Could not check",
};
const SCAN_TEXT: Record<string, string> = {
  no_detection: "Nothing found", detected: "Malware found", unavailable: "No result (scanner off or missing)", timeout: "Timed out", error: "Error",
};
const HEX64 = /^[0-9a-f]{64}$/;

const CHILD_POLICY: Record<string, string> = {
  none: "Allowed, and they end with the admin session", each_needs_rule: "Each needs its own rule", manifest: "Only those in the package manifest",
};
const ZONES: Record<number, string> = { 0: "This computer", 1: "Local intranet", 2: "Trusted sites", 3: "Internet", 4: "Restricted sites" };

/** Suggested user-visible denial reasons (design 11). Choosing one fills the note; the technician can edit it. */
const DENY_REASONS: { label: string; text: string }[] = [
  { label: "Unapproved source", text: "Administrative access was declined because this file did not come from an approved source. Please contact IT for an approved copy." },
  { label: "Incompatible version", text: "Administrative access was declined because this version is not supported. Please contact IT for the supported version." },
  { label: "Elevation not needed", text: "Administrative access was declined because this program does not need administrator rights. Try running it normally." },
  { label: "More detail needed", text: "Administrative access was declined because the request did not say enough about why it is needed. Please request again with more detail." },
  { label: "Threat detected", text: "Administrative access was declined because a security check flagged this file. Please do not run it, and contact IT." },
  { label: "Supported alternative", text: "Administrative access was declined. Please use the approved alternative from Company Software instead." },
];

const MINUTE_CHOICES = [5, 10, 15, 30, 45, 60];

/** How many risk lines show before "more": the brief's "aim for 3, never more than 5". */
const RISKS_SHOWN = 3;

/** An evidence row label with a help tip. */
const Term = ({ children, help }: { children: ReactNode; help: ReactNode }) => (
  <span className="inline-flex items-center gap-1">{children}<HelpTip>{help}</HelpTip></span>
);

type DialogKind = null | "approve" | "deny" | "needs_info";

/** Whether the broker hid or shortened part of the argument text (then approving needs jit.security, D21). */
export function argsHidden(e: Evidence | null | undefined): boolean {
  return (e?.arguments?.redacted ?? 0) > 0 || !!e?.arguments?.truncated;
}

/**
 * The same for the whole request: the file's arguments, and for the native route the command line the prompt showed.
 * An approval there covers any prompt that shows "this command line", so the approver must be able to see all of it.
 */
export function requestArgsHidden(r: Pick<Detail, "evidence" | "native">): boolean {
  const a = r.native?.observation?.arguments;
  return argsHidden(r.evidence) || (!!a && ((a.redacted ?? 0) > 0 || !!a.truncated));
}

/** Requests without a file answer `evidence: {}`: treat an empty object as no evidence. */
function hasEvidence(e: Evidence | null | undefined): e is Evidence {
  return !!e && Object.keys(e).length > 0;
}

// ---------------------------------------------------------------- risk in plain words

/**
 * One thing an approver must weigh, in a sentence that says what it means for this decision. `rank` orders them, worst
 * first. `required` lines are the warnings the contract requires before approval (unidentified program, details not
 * read, hidden or shortened command line, no verified publisher, mismatched publisher, invalid record): they always
 * show, never behind "more".
 */
type Risk = { key: string; text: string; rank: number; severe?: boolean; required?: boolean };

/** What is risky about this request, worst first: the server's flags plus what the record itself shows. */
export function requestRisks(r: Detail): Risk[] {
  const out = new Map<string, Risk>();
  const add = (k: Risk) => { if (!out.has(k.key)) out.set(k.key, k); };
  const n = r.native;
  const e = hasEvidence(r.evidence) ? r.evidence : null;

  if (r.route === "native_uac" && !n) {
    add({ key: "invalid", rank: 0, severe: true, required: true, text: "Invalid record: what the UAC prompt showed is missing, so this cannot be approved. Reload; if it stays, deny it." });
  }
  if (n) {
    const o = n.observation;
    if (n.evidence_class === "identified" || !n.class_reason) {
      add({ key: "invalid", rank: 0, severe: true, required: true, text: "Invalid record: this cannot be approved. Deny it and ask the user to try again." });
    }
    if (n.evidence_class === "unidentified") {
      add({
        key: "unidentified", rank: 3, severe: true, required: true,
        text: n.class_reason === DETAILS_NOT_READ
          ? "Unknown program: Admin Access could not read the prompt's details, so where it runs from and its command line are unknown."
          : "Unknown program: nothing read from the prompt identifies what it will run.",
      });
    }
    if (o.kind === "com_class") add({ key: "com", rank: 0, severe: true, required: true, text: "COM elevation: this cannot be approved from a UAC prompt, because which program gets administrator rights is unknown." });
    if (n.class_reason === "publisher_inconsistent") {
      add({ key: "pub-mismatch", rank: 3, severe: true, required: true, text: "Publisher mismatch: the file at the prompt's location is signed by someone other than the publisher Windows showed, so it is not the program Windows will start." });
    }
    if (n.evidence_class === "displayed") {
      const pub = publisherState(o);
      if (pub !== "verified") {
        add({
          key: "publisher", rank: 6, required: true,
          text: pub === "not_checked"
            ? "Publisher not confirmed: Admin Access could not read whether Windows verified it, so the name is only a file name."
            : "No verified publisher: Windows could not confirm who made it, so the name is only a file name.",
        });
      }
      if (!e) add({ key: "not-checked", rank: 7, text: "Not checked: Admin Access could not open the program's file, so no malware scan or blocklist check ran." });
      else if (n.class_reason === "location_user_writable" || (n.class_reason === "location_from_requester" && e.location && (!e.location.protected || e.location.owner_allowance))) {
        add({ key: "writable", rank: 8, text: "The user can change the file or its folder, so Windows may start a different file than the one Admin Access checked." });
      } else if (n.class_reason === "file_unreadable") {
        add({ key: "unconfirmed-path", rank: 8, text: "Admin Access could not confirm the checked file is the one the user's prompt names, so Windows may start a different file." });
      }
    }
    if (o.kind === "installer_package") add({ key: "msi", rank: 11, text: "Installer package: its work runs in the Windows Installer service, which does not end with the admin session." });
  }

  const texts = [r.display_name, n?.observation.program_name, n?.observation.publisher, n?.observation.path, e?.path_requested, e?.version?.product_name];
  if (texts.some((t) => typeof t === "string" && hasHiddenChars(t))) {
    add({ key: "hidden-chars", rank: 2, severe: true, text: "Hidden characters in the name or path: they can make a file look like something else, such as a program that reads as a PDF. They are shown as U+ codes." });
  }
  if (requestArgsHidden(r)) add({ key: "arguments_redacted", rank: 5, required: true, text: riskText("arguments_redacted") });
  for (const f of riskFlags(r.flags)) {
    // On a UAC prompt, "no verified publisher" already says what "not signed" would.
    if (f === "unsigned" && out.has("publisher")) continue;
    const key = f === "native_unidentified" ? "unidentified" : f;
    // The prompt's own sentence about an unknown program says more than the flag; the flag counts only without it.
    add({ key, rank: FLAGS[f]?.rank ?? 99, severe: f === "detected" || f === "reputation_flagged", required: f === "unidentified" || f === "native_unidentified", text: riskText(f) });
  }
  if (e?.scan?.result === "detected") add({ key: "detected", rank: 1, severe: true, text: riskText("detected") });
  if (e && reputationProblem(e.reputation) && e.reputation?.state === "found") add({ key: "reputation_flagged", rank: 2, severe: true, text: riskText("reputation_flagged") });
  if (r.eval_result?.required_enforcement === "strict") {
    add({ key: "strict", rank: 12, text: "The device will refuse this: the strict control of child processes it requires is not available." });
  }
  if (r.device_online === false && OPEN_STATES.includes(r.state)) {
    add({ key: "offline", rank: 20, text: "The device is offline: an approval waits until it reconnects, and may expire first." });
  }
  return [...out.values()].sort((a, b) => a.rank - b.rank);
}

function RiskList({ risks }: { risks: Risk[] }) {
  const [all, setAll] = useState(false);
  if (risks.length === 0) {
    return (
      <p className="flex items-start gap-2 text-[13px] text-ink-700">
        <CircleCheck className="mt-0.5 size-4 shrink-0 text-ink-400" aria-hidden />
        The checks found nothing unusual. That does not prove the program is harmless.
      </p>
    );
  }
  // Required warnings always show; the rest fill up to RISKS_SHOWN, then "more".
  let room = RISKS_SHOWN - risks.filter((x) => x.required).length;
  const shown = all ? risks : risks.filter((x) => x.required || room-- > 0);
  const hidden = risks.length - shown.length;
  return (
    <ul className="space-y-1.5">
      {shown.map((x) => (
        <li key={x.key} className={cx("flex items-start gap-2 text-[13px]", x.severe ? "font-medium text-red-800" : "text-amber-950")}>
          {x.severe ? <XCircle className="mt-0.5 size-4 shrink-0 text-red-600" aria-hidden /> : <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-600" aria-hidden />}
          <span>{x.text}</span>
        </li>
      ))}
      {hidden > 0 && (
        <li>
          <button type="button" className="ml-6 text-[12.5px] font-medium text-brand-700 hover:underline" onClick={() => setAll(true)}>
            Show {hidden} more
          </button>
        </li>
      )}
    </ul>
  );
}

// ---------------------------------------------------------------- the page

export default function RequestDetail() {
  const { id: idParam } = useParams();
  const id = Number(idParam);
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const canApprove = useCanEdit(PERM.approve);
  const canPolicy = useCanEdit(PERM.policy);
  const canSecurity = useCanEdit(PERM.security);
  const canTech = useCanEdit(PERM.technician);
  const [dialog, setDialog] = useState<DialogKind>(null);
  const [conflict, setConflict] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);

  const q = useQuery({
    queryKey: jitKey("request", id),
    queryFn: () => jitApi.request(id),
    enabled: Number.isFinite(id) && id > 0,
    // Keep the screen current while it is open, but never while the technician is in a decision dialog: the
    // decision is made on the version they read, and a newer version is reported as a conflict instead.
    refetchInterval: dialog || conflict ? false : 10_000,
  });
  const r = q.data;

  if (!Number.isFinite(id) || id <= 0) return <EmptyState icon={ShieldUser} title="Request not found" />;
  if (q.isLoading) return <Loading />;
  if (q.error || !r) {
    return (
      <EmptyState icon={ShieldUser} title={q.error instanceof ApiError && q.error.status === 404 ? "Request not found" : "Could not load the request"}
        action={<Link to={scope.to("/jit")}><Button icon={ArrowLeft}>Back to requests</Button></Link>}>
        {q.error instanceof ApiError && q.error.status !== 404 ? errorMessage(q.error) : undefined}
      </EmptyState>
    );
  }

  const open = OPEN_STATES.includes(r.state) && r.state !== "evaluating" && r.state !== "captured";
  const reload = () => {
    setConflict(false);
    void q.refetch();
  };
  const onError = (e: unknown) => {
    if (isStale(e)) {
      setConflict(true);
      setDialog(null);
    } else {
      toast(errorMessage(e), "error");
    }
  };

  const claim = async () => {
    setBusy("claim");
    try {
      await jitApi.claim(r.id, r.version);
      toast("Claimed. Other technicians see that you are on it.");
      invalidate("jit", "list");
    } catch (e) {
      onError(e);
    } finally {
      setBusy(null);
    }
  };

  const ruleDraft = async () => {
    setBusy("rule");
    try {
      const draft = await jitApi.ruleDraft(r.id);
      toast("Draft rule saved from this request. Check the scope, match, and dates before submitting it.");
      navigate(scope.to(`/jit/rules/${draft.id}`));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };

  // The server enforces both; the buttons say so before anyone tries (D21).
  const canDecide = !r.needs_security || canSecurity;
  const techmode = r.kind === "techmode" || r.kind === "techmode_launch";
  // A draft rule copies the exact arguments, which may hold secrets: the server needs jit.security when there are any.
  // The native route's command line is what the prompt showed (native.observation.arguments), not evidence.arguments.
  const args = r.evidence?.arguments;
  const nativeArgs = r.native?.observation?.arguments ?? null;
  const draftNeedsSecurity = !!(args?.display || args?.exact || args?.exact_hidden || argsHidden(r.evidence) || nativeArgs?.display || nativeArgs?.exact);
  // Approving needs jit.security when part of the command line is hidden or cut (D21), when the server says so
  // (approve_needs_security), and for every unidentified native prompt, details_not_read included (item 107).
  const detailsNotRead = r.native?.class_reason === DETAILS_NOT_READ;
  const unidentifiedNative = r.route === "native_uac" && (r.native?.evidence_class ?? r.evidence_class) === "unidentified";
  const approveNeedsSecurity = requestArgsHidden(r) || r.approve_needs_security === true || unidentifiedNative || detailsNotRead;
  const canApproveThis = !approveNeedsSecurity || canSecurity;
  const decided = !!(r.decision_state || (r.decisions?.length ?? 0) > 0 || (r.leases?.length ?? 0) > 0 || r.reason_code || r.user_message);
  const reachUntil = r.state === "approved" && unidentifiedNative ? r.redeem_until ?? null : null;

  const buttons = (
    <div className="flex flex-wrap items-center gap-2">
      {open && techmode ? (
        <>
          {/* Technician Mode is started, and its launches confirmed, on the device's tab, not decided here. */}
          <Link to={scope.forClient(r.client_id, `/devices/${r.device_id}?tab=admin-access`)}>
            <Button variant="primary" icon={Wrench}>{r.kind === "techmode" ? "Start Technician Mode on the device's tab" : "Confirm the launch on the device's tab"}</Button>
          </Link>
          {(canApprove || canTech) && <Button variant="danger" icon={Ban} disabled={conflict || !canDecide} onClick={() => setDialog("deny")}>Deny</Button>}
        </>
      ) : open && canApprove ? (
        <>
          <Button variant="primary" icon={Check} disabled={conflict || !canDecide || !canApproveThis} onClick={() => setDialog("approve")}>Approve once</Button>
          <Button variant="danger" icon={Ban} disabled={conflict || !canDecide} onClick={() => setDialog("deny")}>Deny</Button>
          <Button icon={MessageCircleQuestion} disabled={conflict || !canDecide} onClick={() => setDialog("needs_info")}>Ask for more information</Button>
          {!r.claimed_by && <Button icon={Hand} variant="ghost" loading={busy === "claim"} disabled={conflict} onClick={claim}>Claim</Button>}
        </>
      ) : open ? (
        <span className="text-[13px] text-ink-600">Your role cannot approve admin access.</span>
      ) : (
        <span className="text-[13px] text-ink-600">No decision is needed: this request is {(REQUEST_STATES[r.state as keyof typeof REQUEST_STATES]?.label ?? sentence(r.state)).toLowerCase()}.</span>
      )}
      {/* A rule from a request that nobody decided (canceled, expired, replaced) is noise: offered only while it waits or once decided. */}
      {canPolicy && (r.kind === "app" || r.kind === "task") && !NO_RULE_STATES.has(r.state) && (
        draftNeedsSecurity && !canSecurity
          ? <span className="ml-auto text-[12.5px] text-ink-500">Only the admin access security role can make a rule from this request, because it would copy the command line.</span>
          : <Button className="ml-auto" icon={FilePlus2} variant="ghost" loading={busy === "rule"} onClick={ruleDraft}>Create rule from this request</Button>
      )}
      {open && r.needs_security && (
        <p className={cx("basis-full text-[12.5px]", canDecide ? "text-ink-600" : "font-medium text-amber-900")}>
          {canDecide ? "Needs security review: you can decide it because you have the admin access security role." : "Needs security review: only someone with the admin access security role can decide this request."}
        </p>
      )}
      {open && !techmode && canApprove && canDecide && !canApproveThis && (
        <p className="basis-full text-[12.5px] font-medium text-amber-900">
          {detailsNotRead
            ? "Only the admin access security role can approve this, because the prompt's details were not read."
            : unidentifiedNative
              ? "Only the admin access security role can approve this, because nothing identifies the program."
              : requestArgsHidden(r)
                ? "Only the admin access security role can approve this, because part of the command line is hidden or shortened."
                : "Only the admin access security role can approve this request."}{" "}
          You can still deny it or ask for more information.
        </p>
      )}
    </div>
  );

  return (
    <>
      <PageHeader
        icon={ShieldUser}
        title={<PlainText value={r.display_name} empty="Unnamed request" />}
        subtitle={
          <>
            <RequestStateBadge state={r.state} />
            <span>Request #{r.id}</span>
            <span>Asked <When ts={r.created_at} />{r.ask_count > 1 ? `, ${r.ask_count} times` : ""}</span>
            {r.claimed_by && <span>Claimed by {r.claimed_by}</span>}
          </>
        }
        actions={<Link to={scope.to("/jit")}><Button icon={ArrowLeft} variant="ghost">Requests</Button></Link>}
      />

      {conflict && (
        <Banner tone="yellow" icon={RefreshCcw} action={<Button size="sm" icon={RefreshCcw} onClick={reload}>Reload</Button>}>
          <strong className="font-semibold">{CONFLICT_TEXT}</strong> Nothing was sent again.
        </Banner>
      )}
      {r.state === "revoked" && (
        <Banner tone="yellow" icon={Ban}>
          The server took this approval back (an emergency stop, a device key change, a blocked file, a suspended technician, or an approval the device made by itself that the server did not accept). It can no longer be used; the user can ask again.
        </Banner>
      )}

      <section className="mb-4 rounded-xl border border-ink-200 bg-white shadow-card">
        <div className="grid gap-x-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
          <RequestFacts r={r} open={open} />
          <div className="border-t border-ink-100 px-4 py-3 lg:border-t-0 lg:border-l">
            <h2 className="mb-2 text-[12px] font-semibold tracking-wide text-ink-600 uppercase">What to weigh</h2>
            <RiskList risks={requestRisks(r)} />
          </div>
        </div>
        <div className="border-t border-ink-100 bg-ink-50/40 px-4 py-3">{buttons}</div>
      </section>

      {decided && <StatusCard r={r} />}

      <div className="mb-4">
        {r.native ? <NativePromptCard r={r} canSeeExact={canSecurity} reachUntil={reachUntil} /> : <ChecksCard r={r} />}
      </div>

      <TechnicalDetails r={r} />

      {dialog && <DecisionDialog r={r} kind={dialog} onClose={() => setDialog(null)} onConflict={() => { setConflict(true); setDialog(null); }} />}
    </>
  );
}

/** One fact of the request: a label and its value, in a two-column row. */
function Fact({ label, children, problem }: { label: ReactNode; children: ReactNode; problem?: string | null }) {
  return <EvidenceRow label={label} problem={problem}>{children}</EvidenceRow>;
}

/** Where a request came from, as the end of "Program · from …". */
const FROM_SOURCE: Record<string, string> = {
  context_menu: "from the right-click menu in Explorer", session_ui: "from the Admin Access app", techmode_palette: "from the Technician Mode launcher",
  portal: "from the portal", catalog: "from the catalog", credential_provider: "from the Windows sign-in screen", elevation_provider: "from a UAC prompt",
};

/** What is asked for, who asks, on which device and client, why, and for how long. */
function RequestFacts({ r, open }: { r: Detail; open: boolean }) {
  const scope = useScope();
  const e = hasEvidence(r.evidence) ? r.evidence : null;
  const maxMinutes = secondsToMinutes(r.eval_result?.max_seconds);
  const from = r.source ? FROM_SOURCE[r.source] ?? `from: ${SOURCE_LABELS[r.source] ?? sentence(r.source)}` : null;
  return (
    <dl className="px-4 py-1">
      <Fact label="Asks for">
        <span className="font-medium">{kindLabel(r.kind)}</span>
        {r.route === "native_uac" ? <span className="text-ink-600"> · from a UAC prompt</span> : from ? <span className="text-ink-600"> · {from}</span> : null}
        {r.native ? null : e?.path_requested ? <div className="mt-0.5"><PlainText value={e.path_requested} mono path /></div> : null}
        {!r.native && e && (e.arguments?.display || argsHidden(e)) ? (
          <div className="mt-0.5 text-[12.5px]">
            <span className="text-ink-500">Command line: </span>
            <ArgumentsText a={{ display: e.arguments?.display ?? "", exact: e.arguments?.exact ?? "", redacted: e.arguments?.redacted ?? 0, truncated: !!e.arguments?.truncated, exact_length: e.arguments?.exact_length ?? 0 }} />
          </div>
        ) : null}
        {r.params && Object.keys(r.params).length > 0 && (
          <pre className="mt-1 overflow-x-auto rounded bg-ink-50 px-2 py-1 font-mono text-[12px] whitespace-pre-wrap text-ink-800">{JSON.stringify(r.params, null, 2)}</pre>
        )}
      </Fact>
      <Fact label="Requested by"><PlainText value={r.requester_name} /></Fact>
      <Fact label="Device" problem={r.device_online === false && open ? "Offline" : null}>
        <span className="inline-flex flex-wrap items-center gap-x-2">
          <DeviceLink id={r.device_id} clientId={r.client_id} name={r.device_name} online={r.device_online ?? undefined} tab="admin-access" />
          <span className="text-ink-400">·</span>
          <ClientLink id={r.client_id} name={r.client_name} />
        </span>
      </Fact>
      <Fact label="Why" problem={!r.reason ? "The user gave no reason." : null}>
        {r.reason ? <PlainText value={r.reason} /> : null}
        {r.ticket_id ? (
          <div className="mt-0.5 text-[12.5px]">
            <Link className="font-medium text-brand-700 hover:underline" to={scope.forClient(r.client_id, `/tickets/${r.ticket_id}`)}>
              Ticket #{r.ticket_number ?? r.ticket_id}{r.ticket_subject ? <> · <PlainText value={r.ticket_subject} /></> : null}
            </Link>
          </div>
        ) : r.ticket_ref ? (
          <div className="mt-0.5 text-[12.5px] text-ink-600">Ticket typed by the user: <PlainText value={r.ticket_ref} /> (not linked)</div>
        ) : null}
      </Fact>
      {open && (
        <Fact label="How long">
          {maxMinutes ? `Up to ${maxMinutes} minutes` : "The policy default"}
          {r.expires_at && <span className="text-ink-600"> · request expires in <Countdown to={r.expires_at} pastLabel="expired" /></span>}
        </Fact>
      )}
    </dl>
  );
}

/** After a decision: the approval's state, the user's next step, the limits, the reason, and each admin session. */
function StatusCard({ r }: { r: Detail }) {
  const scope = useScope();
  const last = [...(r.decisions ?? [])].reverse().find((d) => d.state);
  const limits = last?.limits;
  const leases = r.leases ?? [];
  const leaseContext = leaseContextFrom(r);
  return (
    <Card title="Status" pad={false} className="mb-4">
      <dl className="px-4 py-1">
        {r.decision_state && (
          <EvidenceRow label="Approval">
            <DecisionStateBadge state={r.decision_state} />
            {r.redeem_until && r.decision_state === "redeemable" && <span className="ml-2 text-[12.5px] text-ink-600">usable until {fmtDateTime(r.redeem_until)}</span>}
          </EvidenceRow>
        )}
        {r.next_action && r.next_action !== "none" && <EvidenceRow label="The user's next step">{nextStepText(r)}</EvidenceRow>}
        {limits && (
          <EvidenceRow label="Approved for">
            {Math.round(limits.execution_seconds / 60)} minutes{limits.max_launches > 1 ? `, up to ${limits.max_launches} launches` : ""}
          </EvidenceRow>
        )}
        {r.reason_code && <EvidenceRow label="Reason">{reasonLabel(r.reason_code)}</EvidenceRow>}
        {r.user_message && <EvidenceRow label="Message to the user"><PlainText value={r.user_message} /></EvidenceRow>}
        {r.cooldown_until && <EvidenceRow label="Can ask again">{fmtDateTime(r.cooldown_until)}</EvidenceRow>}
      </dl>
      {leases.length > 0 && (
        <ul className="divide-y divide-ink-100 border-t border-ink-100">
          {leases.map((l) => (
            <li key={String(l.id)} className="space-y-1 px-4 py-2.5 text-[13px]">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium text-ink-800">Admin session</span>
                <LeaseStateBadge state={l.state} />
                {l.state === "active" || l.state === "starting" ? <Countdown to={l.deadline} /> : null}
                <Link className="ml-auto text-brand-700 hover:underline" to={scope.to(`/jit/leases?open=${encodeURIComponent(String(l.id))}`)}>Open admin session</Link>
              </div>
              <LeaseLines lease={l} state={l.state} context={leaseContext} />
              {l.account?.name && <div className="text-[12px] text-ink-500">Temporary account {l.account.name}{l.account.state ? ` (${sentence(l.account.state).toLowerCase()})` : ""}</div>}
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** The file's checks for a program request (not a UAC prompt): each stands on its own, never merged into "safe". */
function ChecksCard({ r }: { r: Detail }) {
  const e = hasEvidence(r.evidence) ? r.evidence : null;
  const canRefresh = useCanEdit(PERM.approve);
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [refreshing, setRefreshing] = useState(false);
  if (r.kind !== "app" && !e) return null;
  const refresh = async () => {
    setRefreshing(true);
    try {
      await jitApi.refreshReputation(r.id);
      invalidate("jit");
    } catch (err) {
      toast(errorMessage(err), "error");
    } finally {
      setRefreshing(false);
    }
  };
  if (!e) {
    return (
      <Card title="File checks">
        <EvidenceRow label="Checks" problem="The device has not reported any checks for this file.">Not reported</EvidenceRow>
      </Card>
    );
  }
  const sig = e.signature;
  const scan = e.scan;
  return (
    <Card title="File checks" pad={false}
      help="What the device found about the file. Each check stands on its own: a signature says who signed the file; a clean scan or VirusTotal result means only that nothing was found.">
      <dl className="px-4 py-1">
        <CheckRow label="Malware scan" warn={!scan || scan.result !== "no_detection"} severe={scan?.result === "detected"}>
          {scan ? <>{SCAN_TEXT[scan.result] ?? sentence(scan.result)}{scan.threat ? <>: <PlainText value={scan.threat} /></> : null}{scan.engine === "defender" ? <span className="text-ink-500"> · Microsoft Defender</span> : null}</> : "Not reported"}
        </CheckRow>
        <CheckRow label={<Term help="How many antivirus engines on VirusTotal flagged this file's SHA-256. Only the hash is looked up, never the file.">VirusTotal</Term>} warn={!!reputationProblem(e.reputation)} noIcon>
          <ReputationValue r={e.reputation} sha256={e.sha256} />
          {canRefresh && e.reputation && e.reputation.state !== "not_configured" && HEX64.test(e.sha256 ?? "") && (
            <Button size="sm" variant="ghost" icon={RefreshCcw} className="mt-1" loading={refreshing} onClick={refresh}>Look up again</Button>
          )}
        </CheckRow>
        <CheckRow label="Signature" warn={!sig || sig.state !== "trusted"}>
          {sig ? <>{SIGNATURE_TEXT[sig.state] ?? sentence(sig.state)}{sig.subject ? <>: <PlainText value={sig.subject} /></> : null}</> : "Not reported"}
        </CheckRow>
        <CheckRow label="Downloaded from" warn={e.origin?.zone_id === 3 || e.origin?.zone_id === 4}>
          {e.origin ? (
            <>
              {e.origin.zone_id !== null && e.origin.zone_id !== undefined ? ZONES[e.origin.zone_id] ?? `Zone ${e.origin.zone_id}` : "No download zone recorded"}
              {/* Shown as text, never as a link: the address came from the file's metadata. */}
              {e.origin.host_url && <div className="text-[12.5px]"><PlainText value={e.origin.host_url} mono /></div>}
            </>
          ) : "Not reported"}
        </CheckRow>
        <CheckRow label={<Term help="A file in a folder the user can change is copied to a protected folder and checked there, so it cannot be swapped after approval.">Location</Term>} warn={!e.location}>
          {e.location ? (
            <>
              {e.location.protected ? (e.location.owner_allowance ? "Protected: its owner is an administrator, who can change the file or a folder above it" : "Protected folder (only administrators can change it)") : "A folder the user can change"}
              {e.location.staged && <span className="text-ink-600">; copied to a protected folder before the checks</span>}
            </>
          ) : "Not reported"}
        </CheckRow>
      </dl>
    </Card>
  );
}

/** A check's row: a warning tints the row and marks the value with an icon instead of repeating it in words. */
function CheckRow({ label, children, warn, severe, noIcon }: { label: ReactNode; children: ReactNode; warn?: boolean; severe?: boolean; noIcon?: boolean }) {
  return (
    <div className={cx("grid gap-1 border-b border-ink-100 py-2 last:border-0 sm:grid-cols-[11rem_1fr] sm:gap-3", warn && "-mx-4 bg-amber-50/60 px-4")}>
      <dt className="text-[13px] text-ink-500">{label}</dt>
      <dd className={cx("flex min-w-0 items-start gap-1.5 text-[13px]", severe ? "font-medium text-red-800" : warn ? "text-amber-950" : "text-ink-900")}>
        {warn && !noIcon && (severe ? <XCircle className="mt-0.5 size-3.5 shrink-0 text-red-600" aria-label="Problem" /> : <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-amber-600" aria-label="Warning" />)}
        <div className="min-w-0">{children}</div>
      </dd>
    </div>
  );
}

// ---------------------------------------------------------------- technical details

function SubHead({ children }: { children: ReactNode }) {
  return <h4 className="border-y border-ink-100 bg-ink-50/60 px-4 py-1.5 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{children}</h4>;
}

/**
 * Everything a security reviewer may need and an approver does not: how policy decided, the tries to use the
 * approval, the history, the prompt's details, the file's details, and raw identifiers. Collapsed by default.
 */
function TechnicalDetails({ r }: { r: Detail }) {
  const e = hasEvidence(r.evidence) ? r.evidence : null;
  return (
    <details className="group mb-4 rounded-xl border border-ink-200 bg-white shadow-card">
      <summary className="flex cursor-pointer list-none items-center gap-2 px-4 py-2.5 text-[13px] font-semibold tracking-wide text-ink-700 uppercase select-none [&::-webkit-details-marker]:hidden">
        <ChevronRight className="size-4 transition-transform group-open:rotate-90" aria-hidden />
        Technical details
        <span className="text-[12px] font-normal tracking-normal text-ink-500 normal-case">How policy decided, tries, history, and identifiers</span>
      </summary>
      <div className="border-t border-ink-100">
        <SubHead>How policy decided</SubHead>
        <PolicyRows r={r} />
        <TraceList r={r} />
        <Tries r={r} />
        <SubHead>History</SubHead>
        <History r={r} />
        {r.native && (
          <>
            <SubHead>UAC prompt details</SubHead>
            <div className="px-4 py-1"><NativePromptDetails r={r} /></div>
          </>
        )}
        {e && (
          <>
            <SubHead>The file</SubHead>
            <FileDetails r={r} e={e} />
          </>
        )}
        <SubHead>Identifiers</SubHead>
        <Identifiers r={r} />
      </div>
    </details>
  );
}

/** What policy made of the request: the result, its limits, and the evaluation's notices in the server's words. */
function PolicyRows({ r }: { r: Detail }) {
  const scope = useScope();
  const ev = r.eval_result;
  const maxMinutes = secondsToMinutes(ev?.max_seconds);
  // The evaluation's notices, as the server words them. The page says each in plain words above (the risk lines, the
  // program's identity, and what an approval covers); here they are kept as sent, for a reviewer.
  const notices = (Array.isArray(ev?.notices) ? ev.notices : []).filter((n): n is string => typeof n === "string" && n !== "");
  return (
    <dl className="px-4 py-1">
      <EvidenceRow label="Result">
        <strong className="font-semibold">{ev?.action ? actionLabel(ev.action) : r.evaluation ? actionLabel(r.evaluation) : <span className="font-normal text-ink-400">Not evaluated yet</span>}</strong>
        {ev?.rule_id ? <span className="text-ink-500"> · rule <Link className="text-brand-700 hover:underline" to={scope.to(`/jit/rules/${ev.rule_id}`)}>#{ev.rule_id}</Link>{ev.rule_revision ? ` revision ${ev.rule_revision}` : ""}</span> : null}
      </EvidenceRow>
      <EvidenceRow label={<Term help="The most an approval can grant, from the matching rule or the client's settings.">Longest allowed</Term>}>{maxMinutes ? `${maxMinutes} minutes` : <span className="text-ink-400">Policy default</span>}</EvidenceRow>
      <EvidenceRow label={<Term help={r.route === "native_uac"
        ? "Programs the elevated program starts. From a UAC prompt Windows starts the program, so this is watched and reported, not enforced."
        : "Programs the elevated program starts. They always end with the admin session; this says which may start at all."}>Programs it starts</Term>}>
        {ev?.child_policy ? CHILD_POLICY[ev.child_policy] ?? sentence(ev.child_policy) : <span className="text-ink-400">Policy default</span>}
        {r.route === "native_uac" && <span className="text-ink-600"> (watched, not enforced)</span>}
      </EvidenceRow>
      {ev?.required_enforcement === "strict" && <EvidenceRow label="Enforcement">Strict</EvidenceRow>}
      {notices.length > 0 && (
        <EvidenceRow label="Notices (server's words)">
          <ul className="space-y-1">{notices.map((n, i) => <li key={i}><PlainText value={n} /></li>)}</ul>
        </EvidenceRow>
      )}
      {r.local_decision && (
        <EvidenceRow label={<Term help="The device decided from its signed policy (an automatic or offline rule) and reported it afterward.">Decided on the device</Term>}>
          {sentence(r.local_decision.action)} by rule <span className="font-mono">{r.local_decision.rule_id}</span> revision {r.local_decision.rule_revision}
        </EvidenceRow>
      )}
      {(r.flags?.length ?? 0) > 0 && <EvidenceRow label="Flags"><FlagBadges flags={r.flags} /></EvidenceRow>}
    </dl>
  );
}

/** States where "Create rule from this request" is not offered: nothing was decided. */
const NO_RULE_STATES = new Set(["canceled", "expired", "superseded"]);

/** A recorded decision's action, in words (a rule's actions read from actionLabel). */
const DECISION_ACTIONS: Record<string, string> = {
  approve: "Approved", deny: "Denied", needs_info: "More information asked", auto_approve: "Approved automatically", user_confirm: "Approved after the user confirmed",
};

const TRACE_RESULT_TONE: Record<string, "green" | "red" | "gray" | "yellow" | "blue" | "purple"> = {
  pass: "green", deny: "red", match: "blue", no_match: "gray", skipped: "gray", waived: "yellow", conflict: "yellow", downgraded: "yellow", info: "gray",
};

const TRACE_STEPS: Record<string, string> = {
  identity: "Device identity", halt: "Emergency stop", hard_deny: "Blocklist", guardrail: "Safety limit", exception: "Exception",
  rule: "Rule", default: "Default", result: "Result", native: "UAC prompts on this device", evidence: "Program identity",
};

/** A trace subject: rules (`r-<id>@<revision>`) link to the rule; anything else is plain text. */
function TraceSubject({ subject }: { subject: string }) {
  const scope = useScope();
  const m = /^r-(\d+)@(\d+)$/.exec(subject);
  if (m) return <Link className="text-brand-700 hover:underline" to={scope.to(`/jit/rules/${m[1]}`)}>Rule #{m[1]} revision {m[2]}</Link>;
  if (/^bl-\d+$/.test(subject)) return <Link className="text-brand-700 hover:underline" to={scope.to("/jit/blocklist")}>Blocklist entry {subject.slice(3)}</Link>;
  if (/^bd-\d+$/.test(subject)) return <span>Emergency block {subject.slice(3)}</span>;
  return <PlainText value={subject} mono />;
}

function TraceList({ r }: { r: Detail }) {
  const trace = r.trace ?? [];
  if (trace.length === 0) return <p className="border-t border-ink-100 px-4 py-3 text-[13px] text-ink-500">No checks recorded yet.</p>;
  return (
    <ol className="divide-y divide-ink-100 border-t border-ink-100">
      {trace.map((t, i) => (
        <li key={i} className="flex gap-3 px-4 py-2 text-[13px]">
          <span className="w-5 shrink-0 text-right text-ink-400 tabular-nums">{i + 1}.</span>
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium text-ink-900">{TRACE_STEPS[t.step] ?? sentence(t.step)}</span>
              {t.subject && <TraceSubject subject={t.subject} />}
              <Badge tone={TRACE_RESULT_TONE[t.result] ?? "purple"}>{t.step === "result" ? actionLabel(t.result) : t.step === "evidence" ? FLAGS[t.result]?.label ?? sentence(t.result) : sentence(t.result)}</Badge>
            </div>
            {t.detail && <div className="text-[12.5px] text-ink-700">{TRACE_DETAILS[t.detail] ?? <PlainText value={t.detail} />}</div>}
          </div>
        </li>
      ))}
    </ol>
  );
}

/** Each time the device tried to use the approval. */
function Tries({ r }: { r: Detail }) {
  const attempts = attemptList(r);
  if (!attempts.length) return null;
  return (
    <>
      <SubHead>Tries to use the approval</SubHead>
      <ul className="divide-y divide-ink-100">
        {attempts.map((a) => {
          const s = ATTEMPT_STATES[a.state];
          return (
            <li key={a.attempt_id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2 text-[13px]">
              <Badge tone={s?.tone ?? "gray"}>{s?.label ?? sentence(a.state)}</Badge>
              <span className="text-ink-600">{routeLabel(a.route)}</span>
              <span className="text-ink-500"><When ts={a.created_at} /></span>
              {a.reason_code && <span className="text-amber-900">{reasonLabel(a.reason_code)}</span>}
              <span className="ml-auto font-mono text-[11.5px] text-ink-400">{a.attempt_id}</span>
            </li>
          );
        })}
      </ul>
    </>
  );
}

function History({ r }: { r: Detail }) {
  const items: { ts: string; node: ReactNode }[] = [];
  for (const d of r.decisions ?? []) {
    items.push({
      ts: d.created_at,
      node: (
        <>
          <span className="font-medium">{DECISION_ACTIONS[d.action] ?? actionLabel(d.action)}</span> by {d.actor_type === "technician" ? d.user_name ?? "a technician" : d.actor_type === "rule" ? `rule #${d.rule_id ?? "?"}` : "the system"}
          {d.minutes ? ` for ${d.minutes} minutes` : ""}{d.request_version ? <span className="text-ink-500"> (version {d.request_version})</span> : null}
          {d.state && <span className="ml-1.5"><DecisionStateBadge state={d.state} /></span>}
          {d.redeem_until && d.state === "redeemable" && <div className="mt-0.5 text-[12.5px] text-ink-600">Usable until {fmtDateTime(d.redeem_until)}</div>}
          {d.continuation === "auto" && <div className="mt-0.5 text-[12.5px] text-amber-900">The approver was told the work starts without a second Yes.</div>}
          {d.grant_state === "refused" && <div className="mt-0.5 text-[12.5px] font-medium text-red-700">The server refused to send the approval to the device{d.grant_refusal ? <>: <PlainText value={d.grant_refusal} /></> : null}</div>}
          {d.user_note && <div className="mt-0.5 text-[12.5px]"><span className="text-ink-500">To the user:</span> <PlainText value={d.user_note} /></div>}
          {d.internal_note && <div className="mt-0.5 text-[12.5px]"><span className="text-ink-500">Internal:</span> <PlainText value={d.internal_note} /></div>}
        </>
      ),
    });
  }
  for (const g of r.grants ?? []) {
    items.push({
      ts: g.created_at,
      node: <>Approval sent to the device ({sentence(g.type).toLowerCase()}), use by {fmtDateTime(g.redeem_by)}{g.redeemed_at ? `, used ${fmtDateTime(g.redeemed_at)}` : g.state ? `, ${sentence(g.state).toLowerCase()}` : ""}</>,
    });
  }
  for (const ev of r.events ?? []) {
    items.push({
      ts: ev.created_at,
      node: (
        <>
          <PlainText value={eventText(ev.kind, ev.body)} />
          {ev.body?.actor_name && <span className="text-ink-500"> · <PlainText value={ev.body.actor_name} /></span>}
        </>
      ),
    });
  }
  items.sort((a, b) => new Date(b.ts).getTime() - new Date(a.ts).getTime());
  if (items.length === 0) return <p className="px-4 py-3 text-[13px] text-ink-500">Nothing recorded yet.</p>;
  return (
    <ul className="divide-y divide-ink-100">
      {items.map((it, i) => (
        <li key={i} className="flex gap-3 px-4 py-2 text-[13px]">
          <span className="w-24 shrink-0 text-[12px] text-ink-500"><When ts={it.ts} /></span>
          <div className="min-w-0 flex-1 text-ink-800">{it.node}</div>
        </li>
      ))}
    </ul>
  );
}

function evidenceAge(e: Evidence | null | undefined): string | null {
  if (!e?.collected_at) return null;
  const s = (Date.now() - new Date(e.collected_at).getTime()) / 1000;
  return isFinite(s) ? fmtDuration(Math.max(0, s)) : null;
}

/** The file's identity and the device's protection: for a reviewer, not for the decision. */
function FileDetails({ r, e }: { r: Detail; e: Evidence }) {
  const native = r.route === "native_uac" || !!r.native;
  const v = e.version;
  const sig = e.signature;
  const scan = e.scan;
  const age = evidenceAge(e);
  return (
    <dl className="px-4 py-1">
      <EvidenceRow label="Product"><PlainText value={v?.product_name} /></EvidenceRow>
      <EvidenceRow label="Company (from the file)"><PlainText value={v?.company_name} /></EvidenceRow>
      <EvidenceRow label="Description"><PlainText value={v?.description} /></EvidenceRow>
      <EvidenceRow label="Version"><PlainText value={v?.file_version} /></EvidenceRow>
      <EvidenceRow label={<Term help="The name in the file's version resource. Renaming the file on disk does not change it.">Original file name</Term>}><PlainText value={v?.original_filename} mono /></EvidenceRow>
      <EvidenceRow label="Path requested"><PlainText value={e.path_requested} mono path /></EvidenceRow>
      {e.path_final && e.path_final !== e.path_requested && <EvidenceRow label="Final path"><PlainText value={e.path_final} mono path /></EvidenceRow>}
      <EvidenceRow label="File type and size">{e.file_type ? e.file_type.toUpperCase() : "—"}{e.size ? ` · ${fmtBytes(e.size)}` : ""}</EvidenceRow>
      <EvidenceRow label="SHA-256" problem={e.sha256 ? null : "Not reported."}><Digest value={e.sha256} /></EvidenceRow>
      {sig && (sig.issuer || sig.thumbprint || sig.timestamp || sig.revocation) && (
        <EvidenceRow label="Signature details">
          {sig.issuer && <div className="text-[12.5px]">Issuer: <PlainText value={sig.issuer} /></div>}
          {sig.thumbprint && <div className="text-[12.5px]">Thumbprint: <Digest value={sig.thumbprint} short /></div>}
          {sig.timestamp && <div className="text-[12.5px]">Signed {fmtDateTime(sig.timestamp)}</div>}
          {sig.revocation && <div className="text-[12.5px]">Revocation: {sentence(sig.revocation).toLowerCase()}</div>}
        </EvidenceRow>
      )}
      {scan && (scan.engine_version || scan.signatures_version || scan.at) && (
        <EvidenceRow label="Scan details">
          <span className="text-[12.5px]">Engine {scan.engine_version ?? "?"} · signatures {scan.signatures_version ?? "?"}{scan.at ? ` · scanned ${fmtDateTime(scan.at)}` : ""}</span>
        </EvidenceRow>
      )}
      {e.origin?.referrer_url && <EvidenceRow label="Referrer"><PlainText value={e.origin.referrer_url} mono /></EvidenceRow>}
      {native && e.location && <EvidenceRow label="Location">{e.location.protected ? (e.location.owner_allowance ? OWNER_ALLOWANCE_TEXT : "Protected folder") : "A folder the user can change"}</EvidenceRow>}
      {!native && e.arguments?.exact_hidden && <EvidenceRow label="Exact command line">Visible to the admin access security role only (it may hold secrets).</EvidenceRow>}
      {!native && e.arguments?.exact !== undefined && e.arguments?.exact !== null && e.arguments.exact !== e.arguments.display && (
        <EvidenceRow label="Exact command line">
          <span className="block rounded border border-violet-200 bg-violet-50 px-2 py-1">
            <span className="block text-[11.5px] font-semibold text-violet-800">Visible to admin access security only; may contain secrets</span>
            <PlainText value={e.arguments.exact} mono exact />
          </span>
        </EvidenceRow>
      )}
      <EvidenceRow label="Checks collected">{age ? `${age} ago` : "—"}{e.collected_at && <span className="text-ink-500"> · {fmtDateTime(e.collected_at)}</span>}</EvidenceRow>
      <EvidenceRow
        label="Device protection"
        problem={e.posture?.defender_active === false ? "Microsoft Defender is not active on the device." : e.posture?.realtime === false ? "Real-time protection is off." : e.posture?.quarantined ? "The device is quarantined." : null}
      >
        <div className="grid gap-0.5 text-[12.5px]">
          <span>Defender active: <YesNo value={e.posture?.defender_active} /></span>
          <span>Real-time protection: <YesNo value={e.posture?.realtime} yes="On" no="Off" /></span>
          <span>Quarantined: <YesNo value={e.posture?.quarantined} good={false} /></span>
        </div>
      </EvidenceRow>
      {r.manifest_digest && (
        <EvidenceRow label={<Term help={native
          ? "One digest over what the prompt showed and the file Admin Access checked. The working folder and any file the command line names are the requesting program's choice and are not bound."
          : "One digest over the file, its command line, working folder, and task parameters. An approval is bound to it: if any of them changes, the approval no longer applies."}>Request fingerprint</Term>}>
          <Digest value={r.manifest_digest} short />
        </EvidenceRow>
      )}
      {native
        ? <EvidenceRow label="Working folder"><span className="text-ink-600">Chosen by the program that asked Windows; not reported and not checked.</span></EvidenceRow>
        : <EvidenceRow label="Working folder"><PlainText value={e.working_dir} mono /></EvidenceRow>}
    </dl>
  );
}

function Identifiers({ r }: { r: Detail }) {
  const scope = useScope();
  return (
    <dl className="px-4 py-1">
      <EvidenceRow label="Request">#{r.id}, version {r.version}{r.local_id ? <span className="ml-2 font-mono text-[12px] text-ink-500">device ID {r.local_id}</span> : null}</EvidenceRow>
      {r.route && <EvidenceRow label="Method">{routeLabel(r.route)}</EvidenceRow>}
      <EvidenceRow label="Asked from">{r.source ? SOURCE_LABELS[r.source] ?? sentence(r.source) : <span className="text-ink-500">Not reported</span>}</EvidenceRow>
      {r.item_id && <EvidenceRow label="Catalog item"><span className="font-mono text-[12px]">{r.item_id}</span></EvidenceRow>}
      <EvidenceRow label="User's SID"><span className="font-mono text-[12px] break-all">{r.requester_sid}</span></EvidenceRow>
      <EvidenceRow label={<Term help="The Windows session and sign-in the request came from. An approval applies to them only.">Windows session</Term>}>
        {r.session_id ?? "—"}{r.logon_id && <span className="ml-2 font-mono text-[12px] text-ink-500">logon {r.logon_id}</span>}
      </EvidenceRow>
      {r.device_serial && <EvidenceRow label="Device serial"><PlainText value={r.device_serial} mono /></EvidenceRow>}
      <EvidenceRow label="Device folder">{r.device_folder_name ? <PlainText value={r.device_folder_name} /> : <span className="text-ink-500">Client root</span>}</EvidenceRow>
      {r.native && <EvidenceRow label="Prompt and try IDs"><span className="font-mono text-[12px] break-all">{r.native.prompt_id} · {r.native.attempt_id}</span></EvidenceRow>}
      {r.linked_from && (
        <EvidenceRow label="Retry of"><Link className="text-brand-700 hover:underline" to={scope.to(`/jit/requests/${r.linked_from}`)}>Request #{r.linked_from}</Link></EvidenceRow>
      )}
    </dl>
  );
}

/** 409 native_route_held, and the dialog's refusal on a held device (docs/api/jit.md, "Native route hold"). */
function routeHeldText(reason: string | null | undefined): string {
  const why = reason ? HOLD_REASONS[reason]?.why : undefined;
  return `UAC prompts are paused on this device${why ? `: ${why}` : ""}. ` +
    "None can be approved until someone with admin access security checks the device and resumes them.";
}

function DecisionDialog({ r, kind, onClose, onConflict }: { r: Detail; kind: Exclude<DialogKind, null>; onClose: () => void; onConflict: () => void }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const user = useUser();
  // One key per opened dialog: a double click or a retry after a network error is applied once by the server.
  const [key] = useState(idempotencyKey);
  const max = secondsToMinutes(r.eval_result?.max_seconds) || 60;
  const choices = MINUTE_CHOICES.filter((m) => m <= max);
  const [minutes, setMinutes] = useState<number>(() => (choices.includes(max) ? max : choices[choices.length - 1] ?? max));
  const [userNote, setUserNote] = useState("");
  const [internalNote, setInternalNote] = useState("");
  const [ticket, setTicket] = useState(r.ticket_id ? String(r.ticket_id) : "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const noteRequired = kind !== "approve";
  const noteOk = !noteRequired || userNote.trim().length >= 10;
  const ticketId = ticket.trim() ? Number(ticket.trim()) : null;
  const ticketOk = ticketId === null || (Number.isInteger(ticketId) && ticketId > 0);
  // Native route: the wording depends on the client's settings and on the server's continuation_if_approved, which the
  // approval sends back (a missing or unknown value counts as user_yes, so the dialog never promises more).
  const native = kind === "approve" ? r.native ?? null : null;
  const settingsQ = useQuery({ queryKey: jitKey("settings", { client_id: r.client_id }), queryFn: () => jitApi.settings({ client_id: r.client_id }), enabled: !!native });
  const eff = settingsQ.data?.effective;
  // A held native route (409 native_route_held, after a native_mismatch or a repeated "not seen"): say so before the technician fills in
  // the dialog. If the device cannot be read, the server still refuses.
  const deviceQ = useQuery({ queryKey: jitKey("device", r.device_id), queryFn: () => jitApi.device(r.device_id), enabled: !!native, retry: false });
  const held = !!native && !!deviceQ.data?.native_hold;
  const continuation: Continuation = native?.continuation_if_approved === "auto" ? "auto" : "user_yes";
  const autoContinue = continuation === "auto";
  // A native_uac request without its prompt block: never fall back to the managed-launch wording; refuse instead.
  const nativeMissing = kind === "approve" && r.route === "native_uac" && !r.native;
  const nativeWording = native ? nativeApproval(native, r.evidence, eff, autoContinue) : null;
  const wording: NativeApproval | null = nativeWording ? { ...nativeWording, blocked: held ? routeHeldText(deviceQ.data?.native_hold?.reason) : nativeWording.blocked }
    : nativeMissing ? {
        lines: [{ text: "This request came from a UAC prompt, but what the prompt showed is missing from the record." }],
        acks: [],
        blocked: "It cannot be approved without what the prompt showed. Reload the request; if this stays, deny it and ask the user to try again.",
      }
    : null;
  // Each acknowledgment the server requires (rerun ruling of 2026-12-08, section 3) must be ticked; each is sent as true.
  const [acknowledged, setAcknowledged] = useState<Partial<Record<AcknowledgmentField, boolean>>>({});
  const nativeOk = !wording || (!wording.blocked && wording.acks.every((a) => acknowledged[a.field]));
  const nativeLoading = !!native && (settingsQ.isLoading || deviceQ.isLoading);

  const submit = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    const body: DecideBody = {
      version: r.version,
      action: kind,
      user_note: userNote.trim(),
      internal_note: internalNote.trim(),
      minutes: kind === "approve" ? minutes : null,
      ticket_id: ticketId,
      idempotency_key: key,
      ...Object.fromEntries((wording?.acks ?? []).map((a) => [a.field, acknowledged[a.field] === true])),
      ...(native ? { continuation } : {}),
    };
    try {
      const res = await jitApi.decide(r.id, body);
      if (native && res?.continuation === "auto") {
        toast("Approved. The work starts on the device without a second Yes.");
      } else if (native) {
        toast("Approved. The user chooses Yes on the prompt to continue; if it closed, they start the program again.");
      } else if (res?.grant_state === "refused") {
        toast(`The approval is recorded, but the server refused to issue the grant${res.grant_refusal ? `: ${res.grant_refusal}` : "."}`, "error");
      } else {
        toast(kind === "approve" ? "Approved once." : kind === "deny" ? "Denied. The user sees your note." : "Sent to the user.");
      }
      invalidate("jit", "list", "nav-counts");
      onClose();
    } catch (e) {
      if (isStale(e)) onConflict();
      else if (e instanceof ApiError && e.code === "native_route_held") {
        setError(new Error(routeHeldText(deviceQ.data?.native_hold?.reason)));
        invalidate("jit");
      } else setError(new Error(secondFactorProblem(e, "Deciding admin access requests") ?? errorMessage(e)));
      setBusy(false);
    }
  };

  const title = kind === "approve" ? "Approve once" : kind === "deny" ? "Deny the request" : "Ask the user for more information";
  return (
    <Modal
      open
      onClose={onClose}
      title={title}
      description={<>Request #{r.id}, version {r.version}, as shown on this screen. Signed in as {user.name}.</>}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant={kind === "deny" ? "danger" : "primary"} loading={busy} disabled={!noteOk || !ticketOk || !nativeOk || nativeLoading} onClick={submit}>
            {kind === "approve" ? `Approve for ${minutes} minutes` : kind === "deny" ? "Deny" : "Send"}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {kind === "approve" && (
          <>
            {wording ? (
              <div className="space-y-1.5 rounded-lg border border-ink-200 bg-ink-50/60 px-3 py-2.5 text-[13px] text-ink-800">
                {wording.lines.map((l, i) => (
                  <div key={i}>
                    <p>
                      {l.source && <span className="mr-1.5 inline-block rounded bg-ink-200/70 px-1.5 py-px text-[11px] font-semibold tracking-wide text-ink-700 uppercase">{l.source}</span>}
                      {l.text}
                    </p>
                    {l.checks && <div className="mt-1"><FileChecks evidence={r.evidence} trace={r.trace} /></div>}
                    {l.after && <p className="mt-1">{l.after}</p>}
                  </div>
                ))}
                <p className="text-ink-600">An approval is not evidence that the program is harmless. It releases a credential to Windows; it does not confine what runs.</p>
              </div>
            ) : (
              <p className="text-[13px] text-ink-700">
                This allows one launch of this exact file with these arguments, by this user, in this session, on this device. If anything changes, the approval no longer applies. An approval is not evidence that the program is harmless.
              </p>
            )}
            {wording?.blocked && <p className="text-[13px] font-medium text-red-700">{wording.blocked}</p>}
            {held && (
              <p className="text-[13px] text-ink-700">
                Open the device's <DeviceLink id={r.device_id} clientId={r.client_id} name={r.device_name} tab="admin-access" /> Admin access tab to see what ran and to resume UAC prompts.
              </p>
            )}
            {wording && !wording.blocked && wording.acks.length > 0 && (
              <div className="space-y-2">
                {wording.acks.map((a) => (
                  <Checkbox key={a.field} checked={acknowledged[a.field] === true} onChange={(v) => setAcknowledged((m) => ({ ...m, [a.field]: v }))} label={a.text} />
                ))}
              </div>
            )}
            <Field label="How long the program may run with administrator rights" hint={`At most ${max} minutes by policy. The endpoint ends the access at the deadline.`}>
              <Select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
                {(choices.length ? choices : [max]).map((m) => <option key={m} value={m}>{m} minutes</option>)}
              </Select>
            </Field>
          </>
        )}
        {kind === "deny" && (
          <div>
            <p className="mb-1.5 text-[13px] font-medium text-ink-700">Suggested reasons</p>
            <div className="flex flex-wrap gap-1.5">
              {DENY_REASONS.map((d) => (
                <Button key={d.label} size="sm" variant="subtle" onClick={() => setUserNote(d.text)}>{d.label}</Button>
              ))}
            </div>
          </div>
        )}
        <Field
          label={kind === "approve" ? "Note to the user (optional)" : kind === "deny" ? "Note to the user" : "What do you need from the user?"}
          required={noteRequired}
          hint={`The user sees this on the device. Plain text${noteRequired ? ", at least 10 characters" : ""}.`}
        >
          <Textarea rows={3} maxLength={500} value={userNote} onChange={(e) => setUserNote(e.target.value)} />
        </Field>
        <Field label="Internal note (optional)" hint="Technicians only. Never shown to the user.">
          <Textarea rows={2} maxLength={2000} value={internalNote} onChange={(e) => setInternalNote(e.target.value)} />
        </Field>
        <Field label="Ticket ID (optional)" hint="The decision is added to this ticket as an internal note." error={ticketOk ? undefined : "Enter a ticket ID number."}>
          <Input inputMode="numeric" className="w-40" value={ticket} onChange={(e) => setTicket(e.target.value)} />
        </Field>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}
