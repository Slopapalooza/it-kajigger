// Admin sessions (leases): administrator access in use and recently ended. The page opens with what needs a technician:
// "End not confirmed" (closure_unverified) is the urgent case, where the device could not show that admin rights are
// gone. A timer reaching zero is not proof; a confirmed end is. The list keeps what a technician acts on; the rest is in
// the row's drawer.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Ban, Clock, KeyRound, TimerReset } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, Checkbox, DL, Drawer, EmptyState, ErrorNote, Field, HelpTip, Loading, Modal, PageHeader, Select, Textarea, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { ApiError, errorMessage } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { serverNow } from "@/lib/serverTime";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { useParam } from "@/pages/rmm/lists";
import { Banner, clientColumn, ClientLink, DeviceWithClient, TabBar } from "@/pages/rmm/parts";
import { jitApi, jitKey, PERM, type Lease } from "./api";
import { LeaseLines, RouteBadge } from "./native";
import { leaseContextFrom } from "./leaseFacts";
import { fallbackMinutes, initialPick, keepPick, refusalReason, RENEW_MINUTES, renewChoices, type RenewBlock } from "./renewFacts";
import { EmergencyButton } from "./Emergency";
import { JitNav, useSummary } from "./JitNav";
import { Countdown, kindLabel, LeaseStateBadge, PlainText, secondFactorProblem, sentence, When } from "./shared";

const TABS = [
  { id: "active", label: "Running now", states: "starting,active,closing" },
  // Ending and cleanup apart (D25): an end that is not confirmed is a security problem, unfinished cleanup is not.
  { id: "incidents", label: "End not confirmed", states: "" },
  { id: "disposal", label: "Cleanup unfinished", states: "" },
  { id: "closed", label: "Ended", states: "access_closed" },
  { id: "all", label: "All", states: "" },
];

/** What "End not confirmed" means and what to do (the tile's tip and the tab's banner). */
export const END_NOT_CONFIRMED_HELP =
  "The admin session ended, but the device could not confirm that admin rights are gone: that the temporary account has no program running, is not signed in, is disabled, and is out of Administrators. Treat the account as possibly usable. Choose End again; if it stays unconfirmed, check the device.";
/** What to do about an end that is not confirmed, under the device's own lines (which already say what happened). */
export const END_NOT_CONFIRMED_TODO =
  "What to do: choose End again. If it stays unconfirmed, check the device: the temporary account should be disabled, signed out, and out of Administrators.";
/** What "Cleanup unfinished" means and what to do. */
export const CLEANUP_HELP =
  "Admin rights are removed, but deleting the temporary account, its profile, and its files is not finished. This is maintenance, not a security problem: the device keeps retrying. Only a session marked \"needs a technician\" needs someone to delete the account by hand.";

/** The state in the list, with one line under it only when it changes what a technician does. */
function StateCell({ l }: { l: Lease }) {
  const d = l.disposal?.state;
  const note = l.state === "closure_unverified" ? null
    : l.state !== "access_closed" ? (l.exchange && !l.exchange.released_at ? { text: "Credential not given to Windows yet", tone: "text-ink-600" } : null)
    : d === "intervention" ? { text: "Cleanup needs a technician", tone: "font-medium text-red-700" }
    : d && d !== "complete" && d !== "not_required" ? { text: "Cleanup unfinished", tone: "text-ink-600" }
    : l.workload?.state === "no_process" ? { text: "Completion unknown", tone: "text-amber-800" }
    : null;
  return (
    <span className="inline-flex flex-col items-start gap-0.5 text-[12.5px]">
      <LeaseStateBadge state={l.state} />
      {note && <span className={note.tone}>{note.text}</span>}
    </span>
  );
}

/**
 * Renewal extends only the deadline of work already running (native leases included): it never re-enables the account
 * or releases a credential. The server refuses it once the lease is closing or its workload has ended.
 */
const renewable = (l: Lease) => l.state === "active" && l.workload?.state !== "ended";
const live = (l: Lease) => l.state === "starting" || l.state === "active" || l.state === "closing";
/** Access may still be usable: the lease can be revoked again. */
const unclosed = (l: Lease) => l.state === "closure_unverified";

export function LeaseActions({ lease, size = "sm" }: { lease: Lease; size?: "sm" | "md" }) {
  const canAct = useCanEdit(PERM.approve);
  const canTech = useCanEdit(PERM.technician);
  // Renewing a technician sign-in or Technician Mode lease extends a technician's own access: that needs jit.technician.
  const canRenew = lease.kind === "login" || lease.kind === "techmode" ? canTech : canAct;
  const [dialog, setDialog] = useState<null | "revoke" | "renew">(null);
  if (!(canAct || canRenew) || !(live(lease) || unclosed(lease))) return null;
  return (
    <span className="inline-flex gap-1.5" data-noclick>
      {renewable(lease) && canRenew && <Button size={size} icon={TimerReset} onClick={() => setDialog("renew")}>Renew</Button>}
      {(live(lease) || unclosed(lease)) && canAct && <Button size={size} variant="danger" icon={Ban} onClick={() => setDialog("revoke")}>{unclosed(lease) ? "End again" : "End"}</Button>}
      {dialog === "revoke" && <RevokeDialog lease={lease} onClose={() => setDialog(null)} />}
      {dialog === "renew" && <RenewDialog lease={lease} onClose={() => setDialog(null)} />}
    </span>
  );
}

function RevokeDialog({ lease, onClose }: { lease: Lease; onClose: () => void }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [reason, setReason] = useState("");
  const [urgent, setUrgent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await jitApi.revoke(lease.id, reason.trim(), urgent);
      toast("End sent. The admin session shows as ended once the device confirms admin rights are removed.");
      invalidate("jit", "list", "nav-counts");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title={unclosed(lease) ? "End this admin session again" : "End this admin session"}
      size="sm"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="danger" loading={busy} disabled={reason.trim().length < 5} onClick={submit}>{urgent ? "End now" : unclosed(lease) ? "End again" : "End"}</Button>
        </>
      }
    >
      <div className="space-y-4 text-[13px] text-ink-700">
        {lease.state === "closure_unverified" ? (
          <p>
            The device could not confirm that admin rights are gone, so treat the temporary account as possibly usable.
            Ending again asks the device to remove them and report each check. If the device is offline it acts when it
            reconnects.
          </p>
        ) : (
          <p>
            The device ends the program or session and removes the temporary account. If the device is offline it acts
            when it reconnects, or when the admin session runs out, whichever comes first. It shows as ended only when the
            device confirms it.
          </p>
        )}
        {!unclosed(lease) && (
          <Checkbox checked={urgent} onChange={setUrgent} label="Urgent: no grace period (the user gets no time to save work)" />
        )}
        <Field label="Reason" required hint="Recorded in the audit log. At least 5 characters.">
          <Textarea rows={2} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <p className="text-[12.5px] text-ink-500">Ending it cannot undo changes already made with administrator rights, and a program that already has those rights can act outside Admin Access.</p>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

/** How a blocked length reads in the list, after its minutes. */
const BLOCKED: Record<RenewBlock, string> = { ends_earlier: "ends before the current end time", past_maximum: "past the most this session may last" };

/**
 * Offers the lengths the server can accept (issuer buildRenewal): the new deadline counts from now, never ends the
 * access before its current deadline, and never runs past the maximum the access may last. The current deadline is on
 * the lease, the maximum in renew_max_deadline; both are compared with the server's clock as the page reads it. The
 * server decides every renewal, so when nothing seems to fit one length stays sendable. A refusal shows the server's
 * own reason.
 */
function RenewDialog({ lease, onClose }: { lease: Lease; onClose: () => void }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const choicesAt = (t: number) => renewChoices(t, lease.deadline, lease.renew_max_deadline);
  const [now, setNow] = useState(() => serverNow());
  const [picked, setPicked] = useState<number | null>(() => initialPick(choicesAt(serverNow())));
  useEffect(() => {
    const t = setInterval(() => setNow(serverNow()), 5_000);
    return () => clearInterval(t);
  }, []);
  const choices = choicesAt(now);
  const valid = choices.some((c) => !c.block);
  // A pick that stops fitting steps down to a shorter length that fits, or clears: never up (time moves on while open).
  const minutes = keepPick(choices, picked);
  useEffect(() => {
    if (minutes !== picked) setPicked(minutes);
  }, [minutes, picked]);
  const fallback = fallbackMinutes(choices);
  const send = minutes ?? fallback;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  // A refusal: the server's reason (null when it gave none), shown with hidden characters marked.
  const [refusal, setRefusal] = useState<{ reason: string | null } | null>(null);
  const refused = (reason: string | null) => {
    setRefusal({ reason });
    invalidate("jit", "list");
  };
  const submit = async () => {
    if (send === null) return;
    setBusy(true);
    setError(null);
    setRefusal(null);
    try {
      const res = await jitApi.renew(lease.id, send);
      if (res?.grant_state === "refused") {
        refused(refusalReason(res.grant_refusal));
        setBusy(false);
        return;
      }
      toast("Renewal sent; the device applies it when it next reports.");
      invalidate("jit", "list");
      onClose();
    } catch (e) {
      // Every refusal says why (a policy limit, the lease ending, its route): show the server's reason.
      if (e instanceof ApiError && e.status === 409 && e.code === "grant_refused") refused(refusalReason(e.message));
      else setError(new Error(secondFactorProblem(e, "Renewing this access") ?? errorMessage(e)));
      setBusy(false);
    }
  };
  const deadline = lease.deadline ? fmtDateTime(lease.deadline) : null;
  const maxDeadline = lease.renew_max_deadline && Number.isFinite(Date.parse(lease.renew_max_deadline)) ? fmtDateTime(lease.renew_max_deadline) : null;
  const noneWhy = valid ? null
    : choices.every((c) => c.block === "ends_earlier")
      ? `This admin session already lasts until ${deadline ?? "its end time"}, more than ${RENEW_MINUTES.at(-1)} minutes from now. A renewal counts from now and never ends it earlier.`
      : choices.every((c) => c.block === "past_maximum")
        ? `This admin session has reached the most it may last${maxDeadline ? ` (until ${maxDeadline})` : ""}.`
        : `No renewal length fits between the current end time${deadline ? ` (${deadline})` : ""} and the most this admin session may last${maxDeadline ? ` (${maxDeadline})` : ""}.`;
  return (
    <Modal
      open
      onClose={onClose}
      title="Renew this admin session"
      size="sm"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" loading={busy} disabled={send === null} onClick={submit}>{send === null ? "Renew" : `Renew for ${send} minutes`}</Button>
        </>
      }
    >
      <div className="space-y-4 text-[13px] text-ink-700">
        <p>
          The new end time counts from now and is never earlier than the current one{deadline ? ` (${deadline})` : ""}.{" "}
          {maxDeadline ? `This admin session may last until ${maxDeadline} at most` : "The total length of this admin session can never exceed the policy maximum"}
          {lease.renewed_seconds ? ` (already renewed by ${Math.round(lease.renewed_seconds / 60)} minutes)` : ""}.
        </p>
        {noneWhy ? (
          <p className="flex items-start gap-1.5 rounded-md bg-amber-50 px-2.5 py-2 text-amber-900">
            <Clock className="mt-0.5 size-3.5 shrink-0" aria-hidden />
            <span>{noneWhy} The server decides each renewal, so you can still ask for {fallback} minutes; if it refuses, it says why.</span>
          </p>
        ) : (
          <Field label="Extend by">
            <Select value={minutes ?? ""} onChange={(e) => setPicked(Number(e.target.value))}>
              {minutes === null && <option value="" disabled>Pick a length</option>}
              {choices.map((c) => <option key={c.minutes} value={c.minutes} disabled={!!c.block}>{c.minutes} minutes{c.block ? ` (${BLOCKED[c.block]})` : ""}</option>)}
            </Select>
          </Field>
        )}
        {refusal && (
          <div className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-[13px] text-red-800">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
            <span>The renewal was refused: {refusal.reason ? <PlainText value={refusal.reason} /> : "the admin session is already ending, or the program it covered has ended."}</span>
          </div>
        )}
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

function LeaseDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const scope = useScope();
  const q = useQuery({ queryKey: jitKey("lease", id), queryFn: () => jitApi.lease(id!), enabled: !!id, refetchInterval: 10_000 });
  const l = q.data;
  // A native lease's lines need its request's facts: whether a file was held (nothing compared otherwise, ND-L1), the
  // prompt's kind, and the device's warnings. Without them nothing is claimed.
  const nativeRequest = l?.route === "native_uac" && l.request_id ? l.request_id : null;
  const rq = useQuery({ queryKey: jitKey("request", nativeRequest), queryFn: () => jitApi.request(nativeRequest!), enabled: nativeRequest !== null, staleTime: 30_000 });
  const context = l && rq.data ? leaseContextFrom({ ...rq.data, events: [...(rq.data.events ?? []), ...(l.events ?? [])] }) : undefined;
  return (
    <Drawer open={!!id} onClose={onClose} title={l ? <PlainText value={l.display_name} empty={kindLabel(l.kind) || "Admin session"} /> : "Admin session"}
      subtitle={l && <span className="inline-flex flex-wrap items-center gap-2"><LeaseStateBadge state={l.state} />{kindLabel(l.kind)}<RouteBadge route={l.route} /></span>}
      footer={l && <LeaseActions lease={l} size="md" />}>
      {q.isLoading ? <Loading /> : q.error ? <ErrorNote error={q.error} /> : l && (
        <div className="space-y-5">
          <div className="rounded-lg border border-ink-200 px-3 py-2.5 text-[13px]">
            <p className="mb-1 font-medium text-ink-800">{l.exchange ? "Credential and ending" : "Ending"}</p>
            <LeaseLines lease={l} state={l.state} context={context} />
            {live(l) && <p className="mt-1 text-[12.5px] text-ink-500">Ends in <Countdown to={l.deadline} />. Running out of time is not proof that admin rights are gone: they count as removed only when the device reports every check.</p>}
            {unclosed(l) && <p className="mt-1 text-[12.5px] font-medium text-red-700">{END_NOT_CONFIRMED_TODO}</p>}
          </div>
          <DL items={[
            ["Device", <DeviceWithClient id={l.device_id} clientId={l.client_id} name={l.device_name ?? null} online={l.device_online ?? undefined} tab="admin-access" />],
            ["Client", <ClientLink id={l.client_id} name={l.client_name} />],
            ["Requested by", <PlainText value={l.requester_name} />],
            ["Technician", l.technician_name],
            ["Request", l.request_id ? <Link className="text-brand-700 hover:underline" to={scope.to(`/jit/requests/${l.request_id}`)}>#{l.request_id}</Link> : null],
            ["Started", fmtDateTime(l.started_at)],
            ["Ends", fmtDateTime(l.deadline)],
            ["Ended", l.closed_at ? fmtDateTime(l.closed_at) : null],
            ["Renewed by", l.renewed_seconds ? `${Math.round(l.renewed_seconds / 60)} minutes` : null],
            ["End requested", l.revoke_requested_at ? <>{fmtDateTime(l.revoke_requested_at)}{l.revoke_reason ? <> · <PlainText value={l.revoke_reason} /></> : null}</> : null],
            ["Lost contact", fmtDateTime(l.presence_lost_at)],
          ]} />
          <div>
            <h4 className="mb-1.5 text-[13px] font-semibold text-ink-800">Temporary account</h4>
            <DL items={[
              ["Name", <PlainText value={l.account?.name} mono />],
              ["SID", <PlainText value={l.account?.sid} mono />],
              ["State", l.account?.state ? (
                <span className={l.account.state === "delete_failed" ? "font-medium text-red-700" : ""}>
                  {l.account.state === "delete_failed" && <AlertTriangle className="mr-1 inline size-3.5" aria-hidden />}
                  {sentence(l.account.state)}
                </span>
              ) : null],
            ]} />
          </div>
          <div>
            <h4 className="mb-1.5 text-[13px] font-semibold text-ink-800">Program</h4>
            <DL items={[
              ["File", <PlainText value={l.process?.image} mono path />],
              ["Process ID", l.process?.pid ?? null],
              ["Started", fmtDateTime(l.process?.created_at)],
            ]} />
            {(l.children?.length ?? 0) > 0 && (
              <div className="mt-2">
                <p className="mb-1 text-[12.5px] text-ink-500">Programs it started (inside the admin session; work handed to services, scheduled tasks, WMI, or COM is not captured)</p>
                <ul className="space-y-0.5 text-[12.5px]">
                  {l.children!.map((c, i) => <li key={i}><PlainText value={c.image} mono path /> {c.pid ? <span className="text-ink-500">({c.pid})</span> : null}</li>)}
                </ul>
              </div>
            )}
          </div>
        </div>
      )}
    </Drawer>
  );
}

/** The page at a glance: what is running, and what needs a technician. Zero needs no tile, except "running now". */
function AtAGlance({ running, incidents, cleanup, onTab }: { running: number | null; incidents: number; cleanup: number; onTab: (t: string) => void }) {
  const tile = "flex min-w-0 items-center gap-3 rounded-xl border bg-white px-4 py-3 text-left shadow-card hover:bg-ink-50/60";
  return (
    <div className="mb-4 grid gap-3 sm:grid-cols-3">
      <button className={`${tile} border-ink-200`} onClick={() => onTab("active")}>
        <span className="text-2xl font-semibold text-ink-900 tabular-nums">{running ?? "–"}</span>
        <span className="text-[13px] text-ink-600">running now</span>
      </button>
      {incidents > 0 && (
        <div className={`${tile} border-red-200 bg-red-50/60`}>
          <button className="flex min-w-0 flex-1 items-center gap-3 text-left" onClick={() => onTab("incidents")}>
            <span className="text-2xl font-semibold text-red-700 tabular-nums">{incidents}</span>
            <span className="text-[13px] font-medium text-red-800">end not confirmed</span>
          </button>
          <HelpTip>{END_NOT_CONFIRMED_HELP}</HelpTip>
        </div>
      )}
      {cleanup > 0 && (
        <div className={`${tile} border-amber-200 bg-amber-50/60`}>
          <button className="flex min-w-0 flex-1 items-center gap-3 text-left" onClick={() => onTab("disposal")}>
            <span className="text-2xl font-semibold text-amber-800 tabular-nums">{cleanup}</span>
            <span className="text-[13px] font-medium text-amber-900">cleanup unfinished</span>
          </button>
          <HelpTip>{CLEANUP_HELP}</HelpTip>
        </div>
      )}
    </div>
  );
}

export default function Leases() {
  const scope = useScope();
  const [tabParam, setTab] = useParam("tab", "active");
  const tab = TABS.find((t) => t.id === tabParam) ?? TABS[0]!;
  const [openId, setOpen] = useParam("open");
  const summary = useSummary();
  const list = useList<Lease>(jitApi.leasesPath, {
    ...scope.query, state: tab.states,
    access: tab.id === "incidents" ? "unverified" : undefined, disposal: tab.id === "disposal" ? "open" : undefined,
  }, { refetchInterval: 10_000, sort: tab.id === "active" || tab.id === "incidents" ? "deadline" : "-updated_at", resetSortOn: tab.id });
  const incidents = summary.data?.closure_unverified ?? 0;
  const disposalOpen = summary.data?.disposal_open ?? 0;

  const columns: Column<Lease>[] = [
    {
      key: "display_name", header: <span className="inline-flex items-center gap-1">Admin session<HelpTip>Administrator rights in use on a device, with an end time: one program, a catalog task, Technician Mode, or a technician sign-in.</HelpTip></span>,
      cell: (l) => (
        <div className="max-w-sm min-w-44">
          <div className="font-medium text-ink-900"><PlainText value={l.display_name} empty={kindLabel(l.kind)} /></div>
          <div className="text-[12px] text-ink-500">{kindLabel(l.kind)}{l.account?.name ? ` · ${l.account.name}` : ""}</div>
        </div>
      ),
    },
    { key: "device_name", header: "Device", cell: (l) => <DeviceWithClient id={l.device_id} clientId={l.client_id} name={l.device_name ?? null} online={l.device_online ?? undefined} clientName={scope.clientId ? null : l.client_name} tab="admin-access" /> },
    ...(scope.clientId ? [] : [{ key: "client_name", header: "Client", className: clientColumn, cell: (l: Lease) => <ClientLink id={l.client_id} name={l.client_name} /> } satisfies Column<Lease>]),
    {
      key: "who", header: "Who",
      cell: (l) => <div className="text-[13px]"><PlainText value={l.requester_name} empty="" />{l.technician_name && <div className="text-[12px] text-ink-500">Technician {l.technician_name}</div>}</div>,
    },
    { key: "state", header: <span className="inline-flex items-center gap-1">State<HelpTip>An admin session counts as ended only when the device confirms that the temporary account and its programs are gone. Running out of time is not proof.</HelpTip></span>, cell: (l) => <StateCell l={l} /> },
    {
      key: "deadline", header: tab.id === "active" ? "Time left" : tab.id === "closed" ? "Ended" : "Time", sort: true,
      cell: (l) => (live(l) ? <Countdown to={l.deadline} /> : l.closed_at ? <span>Ended <When ts={l.closed_at} /></span> : <span>Started <When ts={l.started_at} /></span>),
    },
    { key: "actions", header: "", className: "text-right", cell: (l) => <LeaseActions lease={l} /> },
  ];

  return (
    <>
      <PageHeader icon={KeyRound} title="Admin sessions" subtitle={<ScopeNote />} actions={<EmergencyButton />} />
      <JitNav />
      <AtAGlance running={summary.data?.active_leases ?? null} incidents={incidents} cleanup={disposalOpen} onTab={setTab} />
      {incidents > 0 && (
        <Banner tone="red" icon={AlertTriangle} action={tab.id !== "incidents" ? <Button size="sm" onClick={() => setTab("incidents")}>Show them</Button> : undefined}>
          <strong className="font-semibold">{incidents} admin session{incidents === 1 ? "" : "s"} ended, but the device did not confirm that admin rights are gone.</strong>{" "}
          The temporary account may still work. Open each one and choose End again. If it stays unconfirmed, check the device: the
          account should be disabled, signed out, and out of Administrators.
        </Banner>
      )}
      {tab.id === "disposal" && (
        <Banner tone="blue" icon={Clock}>{CLEANUP_HELP}</Banner>
      )}
      <TabBar value={tab.id} onChange={setTab} tabs={TABS.map((t) => ({
        id: t.id, label: t.label, alert: t.id === "incidents",
        count: t.id === "incidents" ? incidents : t.id === "disposal" ? disposalOpen : t.id === "active" ? summary.data?.active_leases : undefined,
      }))} />
      <DataTable
        columns={columns}
        list={list}
        rowKey={(l) => String(l.id)}
        onRowClick={(l) => setOpen(String(l.id))}
        searchPlaceholder="Search admin sessions…"
        empty={<EmptyState icon={KeyRound} title={tab.id === "incidents" ? "Every end is confirmed" : tab.id === "disposal" ? "No cleanup left" : tab.id === "active" ? "No admin session is running" : "No admin sessions here"} />}
      />
      <LeaseDrawer id={openId || null} onClose={() => setOpen("")} />
    </>
  );
}
