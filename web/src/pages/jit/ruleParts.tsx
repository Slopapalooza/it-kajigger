// Rule labels shared by the rule list and editor, and the plain phrases that read a rule as a sentence.
import { AlertTriangle, CheckCircle2, CircleDashed, Clock, XCircle, Zap, type LucideIcon } from "lucide-react";
import { Badge, type Tone } from "@/components/ui";
import { fmtDate, plural } from "@/lib/format";
import type { Rule, RuleAction, RuleRow, ScopeType } from "./api";
import { kindLabel, SCOPE_LABELS } from "./shared";

export const ACTIONS: Record<RuleAction, { label: string; tone: Tone; hint: string; verb: string }> = {
  deny: { label: "Deny elevation", tone: "gray", hint: "The request is refused with the rule's message.", verb: "Deny" },
  support_approval: { label: "Technician approval", tone: "blue", hint: "A technician decides each request.", verb: "Send to a technician" },
  user_confirm: { label: "User confirms", tone: "yellow", hint: "Approved after the user confirms on the device; no technician involved. Needs an exact match.", verb: "Approve once the user confirms" },
  auto_approve: { label: "Automatic approval", tone: "purple", hint: "Approved without anyone looking. Needs exact digests with exact arguments, or catalog items.", verb: "Approve automatically" },
  security_review: { label: "Security review", tone: "red", hint: "Routed to someone with admin access security.", verb: "Send to security review" },
};

export const actionLabel = (a: string | null | undefined) => (a ? ACTIONS[a as RuleAction]?.label ?? a.replace(/_/g, " ") : "");

/** Automatic decisions: nobody at the help desk looks at the request. */
export const isAutomatic = (a: RuleAction | string) => a === "auto_approve" || a === "user_confirm";

/** How a rule identifies programs. Derived from which match lists are filled; not stored. */
export type MatchStrength = "exact_digest" | "publisher" | "catalog";

export const MATCHES: Record<MatchStrength, { label: string; broad: boolean; hint: string }> = {
  exact_digest: { label: "Exact file (SHA-256)", broad: false, hint: "Only files with these exact digests. Any update needs a new digest." },
  publisher: { label: "Publisher (broad)", broad: true, hint: "Anything this publisher signs with a trusted signature, including future versions. Never approved automatically." },
  catalog: { label: "Catalog items", broad: false, hint: "The typed tasks and approved programs named here." },
};

export function matchStrength(r: Pick<Rule, "match" | "kind">): MatchStrength {
  if (r.match.item_ids?.length || r.kind === "task") return "catalog";
  if ((r.match.signer_subject?.length || r.match.signer_thumbprint?.length) && !r.match.sha256?.length) return "publisher";
  return "exact_digest";
}

export function ActionBadge({ action }: { action: RuleAction | string }) {
  const a = ACTIONS[action as RuleAction];
  if (!a) return <Badge>{action}</Badge>;
  return <Badge tone={a.tone}>{isAutomatic(action) && <Zap className="size-3" aria-hidden />}{a.label}</Badge>;
}

export function MatchBadge({ rule }: { rule: Pick<Rule, "match" | "kind"> }) {
  const m = MATCHES[matchStrength(rule)];
  const anyArgs = rule.kind !== "task" && rule.match.arguments_exact === null && !rule.match.item_ids?.length;
  return (
    <span className="inline-flex flex-wrap gap-1">
      {m.broad ? <Badge tone="yellow"><AlertTriangle className="size-3" aria-hidden />{m.label}</Badge> : <Badge tone="gray">{m.label}</Badge>}
      {anyArgs && <Badge tone="yellow"><AlertTriangle className="size-3" aria-hidden />Any arguments</Badge>}
    </span>
  );
}

export function scopeText(r: { scope_type: ScopeType; scope_id: number | null; client_name?: string | null; scope_name?: string | null }): string {
  if (r.scope_type === "global") return SCOPE_LABELS.global;
  if (r.scope_name) return r.scope_type === "client" ? `Client: ${r.scope_name}` : `${SCOPE_LABELS[r.scope_type]}: ${r.scope_name}${r.client_name && r.client_name !== r.scope_name ? ` (${r.client_name})` : ""}`;
  if (r.scope_type === "client") return r.client_name ? `Client: ${r.client_name}` : SCOPE_LABELS.client;
  const what = r.scope_type === "folder" ? "Folder" : "Device";
  return `${what} #${r.scope_id ?? "?"}${r.client_name ? ` (${r.client_name})` : ""}`;
}

/**
 * What a rule matches, in a few words: "Program: 1 exact file, no arguments". `broad` marks the parts that reach
 * further than one exact file (a publisher, any arguments), which the list and editor show as warnings.
 */
export function matchPhrase(r: Pick<Rule, "match" | "kind">): { text: string; broad: string[] } {
  const m = r.match;
  const kind = kindLabel(r.kind);
  const strength = matchStrength(r);
  if (strength === "catalog") {
    const n = m.item_ids?.length ?? 0;
    return { text: `${kind}: ${n ? plural(n, "catalog item") : "no catalog items chosen"}`, broad: [] };
  }
  const broad: string[] = [];
  let what: string;
  if (strength === "publisher") {
    what = "anything a publisher signs";
    broad.push("any version from the publisher");
  } else {
    const n = m.sha256?.length ?? 0;
    what = n ? plural(n, "exact file") : "no files chosen";
  }
  const args = m.arguments_exact === null ? "any arguments" : m.arguments_exact === "" ? "no arguments" : "fixed arguments";
  if (m.arguments_exact === null) broad.push("any arguments");
  return { text: `${kind}: ${what}, ${args}`, broad };
}

/** Who a rule covers: everyone signed in on the devices in scope, or the users it lists. */
export const whoPhrase = (r: Pick<Rule, "requester_sids">) => (r.requester_sids?.length ? `For ${plural(r.requester_sids.length, "listed user")}` : "For anyone");

/**
 * Whether the rule decides requests today, and why not. A rule is in force once a revision is published, until it is
 * archived, a catalog item it names changes, its trial ends, or its dates leave it out (dates are read from the
 * working revision only when that revision is the published one).
 */
export type ForceState = { on: boolean; label: string; tone: Tone; icon: LucideIcon; why?: string };

export function forceState(r: Pick<RuleRow, "state" | "revision" | "published_revision" | "revision_state" | "items_changed" | "pilot_until" | "pilot_expired_at" | "body">, now = Date.now()): ForceState {
  if (r.state === "archived") return { on: false, label: "Archived", tone: "gray", icon: XCircle };
  if (!r.published_revision) {
    const why = r.revision_state === "in_review" ? "Waiting for review" : r.revision_state === "approved" ? "Approved, not published yet" : "Draft: not submitted for review";
    return { on: false, label: "Not in force", tone: "gray", icon: CircleDashed, why };
  }
  if (r.items_changed) return { on: false, label: "Not in force", tone: "red", icon: AlertTriangle, why: "A catalog item it names changed" };
  if (r.pilot_expired_at || (r.pilot_until && Date.parse(r.pilot_until) <= now)) return { on: false, label: "Not in force", tone: "red", icon: AlertTriangle, why: "Its trial ended" };
  const live = r.revision === r.published_revision ? r.body : null;
  if (live?.effective_until && Date.parse(live.effective_until) <= now) return { on: false, label: "Not in force", tone: "gray", icon: XCircle, why: `Ended ${fmtDate(live.effective_until)}` };
  if (live?.effective_from && Date.parse(live.effective_from) > now) return { on: false, label: "Not in force yet", tone: "gray", icon: Clock, why: `Starts ${fmtDate(live.effective_from)}` };
  if (r.pilot_until) return { on: true, label: "In force as a trial", tone: "yellow", icon: Clock, why: `Until ${fmtDate(r.pilot_until)}, unless reviewed` };
  return { on: true, label: "In force", tone: "green", icon: CheckCircle2 };
}

/** The revision being worked on, when it is not the one in force. */
export function pendingRevision(r: Pick<RuleRow, "revision" | "published_revision" | "revision_state" | "state">): string | null {
  if (r.state === "archived" || !r.published_revision || r.revision === r.published_revision) return null;
  const what = r.revision_state === "in_review" ? "waiting for review" : r.revision_state === "approved" ? "approved, not published" : "a draft";
  return `A change is ${what}`;
}
