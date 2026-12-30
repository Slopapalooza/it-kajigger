// The device page's "Admin access" tab. It opens with what matters: anything stopped or paused (with its action and
// consequence), whether admin access is on and working, what waits and what runs; then Technician Mode. Versions,
// keys, supported methods and safety limits are in "Setup details" at the bottom.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, ChevronRight, KeyRound, OctagonPause, Play, ShieldUser, Wrench } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, Checkbox, cx, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, Modal, Select, Textarea, useFeedback } from "@/components/ui";
import { api, ApiError, errorMessage, type List } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { useDevice } from "@/pages/rmm/device/context";
import { Banner } from "@/pages/rmm/parts";
import { deviceName } from "@/pages/rmm/types";
import { capabilitiesOf, jitApi, jitKey, PERM, type CatalogItem, type DeviceJit, type TechmodeLease } from "./api";
import { DeviceCapabilitiesCard } from "./Capabilities";
import { LeaseLines, MismatchFacts, notAcceptanceTested, NotAcceptanceTestedBadge, ROUTE_STATES, routeReason } from "./native";
import { EmergencyButton } from "./Emergency";
import { DeviceGuardrailsCard } from "./guardrails";
import { END_NOT_CONFIRMED_TODO, LeaseActions } from "./Leases";
import { Countdown, holdReasonText, MODULE_UPDATE_EFFECT, MODULE_UPDATE_TEXT, kindLabel, LeaseStateBadge, PlainText, secondFactorProblem, sentence, When, YesNo } from "./shared";

function Row({ label, help, children }: { label: string; help?: ReactNode; children: ReactNode }) {
  return (
    <div className="grid gap-0.5 py-1.5 text-[13px] sm:flex sm:gap-3">
      <dt className="flex items-start gap-1 text-ink-500 sm:w-44 sm:shrink-0">{label}{help && <HelpTip>{help}</HelpTip>}</dt>
      <dd className="min-w-0 flex-1 text-ink-900">{children}</dd>
    </div>
  );
}

/** The catalog items this device's client may use (for Technician Mode). */
function useDeviceCatalog(clientId: number, enabled: boolean) {
  return useQuery({
    queryKey: ["list", jitApi.catalogPath, "device", clientId],
    queryFn: () => api.get<List<CatalogItem>>(jitApi.catalogPath, { client_id: clientId, include_global: 1, limit: 500 }),
    enabled,
    staleTime: 60_000,
  });
}

export default function AdminAccessTab() {
  const { device } = useDevice();
  const scope = useScope();
  const canSecurity = useCanEdit(PERM.security);
  const canTech = useCanEdit(PERM.technician);
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const [dialog, setDialog] = useState<null | "techmode" | "revoke-key" | "clear-hold">(null);
  const q = useQuery({ queryKey: jitKey("device", device.id), queryFn: () => jitApi.device(device.id), refetchInterval: 10_000, retry: false });
  const d = q.data;
  const catalog = useDeviceCatalog(device.client_id, !!d);
  const name = deviceName(device);

  if (q.isLoading) return <Loading />;
  if (q.error) {
    if (q.error instanceof ApiError && q.error.status === 403) return <EmptyState icon={ShieldUser} title="Your role cannot view admin access" />;
    return <ErrorNote error={q.error} />;
  }
  if (!d) return null;

  const approveKey = async () => {
    if (!d.pending_key_id) return;
    const ok = await confirm({
      title: "Accept the new device key?",
      message: (
        <div className="space-y-2">
          <p>Admin Access on this device presented a key that differs from the one registered. That is expected after reinstalling Admin Access or Windows, and it is also what a copied disk image looks like.</p>
          <p>Accept it only if you know why the key changed. Once accepted, approvals reach the device again. Until then, none do.</p>
          <p className="font-mono text-[12px] text-ink-500">New key {d.pending_key_id}</p>
        </div>
      ),
      confirmLabel: "Accept new key",
      danger: true,
    });
    if (!ok) return;
    try {
      await jitApi.approveKey(device.id, d.pending_key_id);
      toast("New key accepted. Approvals reach this device again.");
      invalidate("jit");
    } catch (e) {
      toast(e instanceof ApiError && e.code === "stale_key" ? "The key changed again since this page loaded. Check the new key before accepting it." : errorMessage(e), "error");
      invalidate("jit");
    }
  };

  const rejectKey = async () => {
    if (!d.pending_key_id) return;
    const ok = await confirm({
      title: "Reject the new device key?",
      message: (
        <div className="space-y-2">
          <p>The server keeps trusting the key it already has{d.key_id ? <> (<span className="font-mono">{d.key_id}</span>)</> : null} and refuses the new one. Use this when you did not expect the change, for example a copied disk image or an unknown reinstall.</p>
          <p>While Admin Access on the device presents the rejected key, no approval reaches the device. If the change was a real reinstall, Admin Access registers again and the new key waits here to be accepted.</p>
          <p className="font-mono text-[12px] text-ink-500">Rejected key {d.pending_key_id}</p>
        </div>
      ),
      confirmLabel: "Reject new key",
    });
    if (!ok) return;
    try {
      await jitApi.rejectKey(device.id, d.pending_key_id);
      toast("New key rejected. The registered key stays trusted.");
      invalidate("jit");
    } catch (e) {
      toast(e instanceof ApiError && e.code === "stale_key" ? "The key changed again since this page loaded. Check the new key first." : errorMessage(e), "error");
      invalidate("jit");
    }
  };

  const policyLink = scope.to(device.effective_policy?.id ? `/policies/${device.effective_policy.id}?section=admin-access` : "/policies");
  const policyOn = d.rmm_policy?.jit_enabled ?? null;

  if (!d.registered) {
    return (
      <div className="space-y-4">
        <EmptyState icon={ShieldUser} title="Admin access is not set up on this device"
          action={<Link to={policyLink}><Button>{policyOn ? "Open the device's policy" : "Turn it on in the device's policy"}</Button></Link>}>
          {policyOn === false || policyOn === null
            ? "The device's RMM policy does not turn admin access on. Turn it on there; the agent then installs Admin Access, which registers with the server on its first start."
            : "The device's RMM policy turns admin access on, but Admin Access has not registered with the server yet. The agent installs it on its next policy check; see below."}
        </EmptyState>
        {d.module && <ModuleCard d={d} policyLink={policyLink} />}
      </div>
    );
  }

  const acked = d.policy_revision_acked ?? null;
  const sent = d.policy_revision_sent ?? null;
  const policyCurrent = d.policy_current ?? (sent !== null && acked !== null && acked >= sent);
  const halted = d.halted || !!d.last_state?.halted;
  // A refused newer policy pauses the device's own approvals. Anything other than null or absent counts as refused
  // (fail closed); only a whole number is shown as the revision.
  const refusedRaw: unknown = d.last_state?.policy_refused_revision;
  const policyRefused = refusedRaw !== undefined && refusedRaw !== null;
  const refusedRevision = typeof refusedRaw === "number" && Number.isSafeInteger(refusedRaw) ? refusedRaw : null;
  const policyStatus = d.policy_status ?? d.last_state?.policy_status ?? null;
  const refusalReason = policyStatus && policyStatus !== "ok" ? sentence(policyStatus.slice(0, 80)) : null;
  // Access not closed yet, and closed access whose removal is not finished (the server also lists leases closed in
  // the last day).
  const live = d.leases.filter((l) => l.state !== "access_closed" || (!!l.disposal && l.disposal.state !== "complete" && l.disposal.state !== "not_required"));
  const techmodeRequests = d.pending_requests.filter((r) => r.kind === "techmode");
  const proposals = d.pending_requests.filter((r) => r.kind === "techmode_launch");
  const activeTechmode = d.techmode.filter((t) => t.state !== "ended");
  const refused = Array.isArray(d.platform_refused) ? d.platform_refused.join(", ") : d.platform_refused;
  const supervisor = d.last_state?.supervisor;
  // The module was removed (its key retired): what it last reported is history, and only a revoke still changes
  // anything (the next installation's key then waits for approval instead of being trusted automatically).
  const removed = d.key_state === "retired";
  // Unless the agent still finds it installed (an uninstall that failed after the retire).
  const gone = removed && d.module?.installed !== true;
  const caps = capabilitiesOf(d);
  const canRevoke = canSecurity && d.key_state !== "revoked" && (!removed || !!d.first_use_after_retire);
  // Why Technician Mode cannot start, in words (the button is disabled).
  const techmodeBlocked = d.key_state !== "approved" ? "Technician Mode can start once the device key is accepted."
    : halted ? "Technician Mode cannot start while emergency stop is on for this device."
    : policyOn === false ? "Technician Mode cannot start: the device's RMM policy turns admin access off."
    : null;

  // The one line that says whether admin access works on this device, worst first.
  const supervisorDown = !gone && !!supervisor && supervisor !== "running" && supervisor !== "starting";
  const headline: { text: string; tone: "red" | "yellow" | "green" | "gray" } = gone ? { text: "Removed from this device", tone: "gray" }
    : d.key_state === "revoked" ? { text: "Not trusted: the device key was revoked", tone: "red" }
    : d.key_state === "changed_pending" ? { text: "Stopped: the device key changed", tone: "red" }
    : halted ? { text: "Stopped: emergency stop is on", tone: "red" }
    : policyOn === false ? { text: "Turned off in the device's policy", tone: "yellow" }
    : d.module_update_required ? { text: "Needs an update", tone: "yellow" }
    : supervisorDown || (d.module?.installed && d.module.broker && d.module.broker !== "running") || d.module?.error ? { text: "Not working: Admin Access reports a problem", tone: "red" }
    : policyRefused ? { text: "Working, but every request goes to a technician", tone: "yellow" }
    : { text: "On and working", tone: "green" };
  const waiting = d.pending_requests.filter((r) => r.kind !== "techmode" && r.kind !== "techmode_launch");
  const running = live.filter((l) => l.state === "starting" || l.state === "active" || l.state === "closing");
  const unconfirmed = live.filter((l) => l.state === "closure_unverified");
  const nativeRoute = d.routes?.native_uac?.state ?? null;
  const nativeReason = d.routes?.native_uac?.reason ?? null;
  const m = d.module;

  return (
    <div className="space-y-4">
      {d.native_hold && (
        <Banner tone="red" icon={OctagonPause} action={canSecurity ? <Button size="sm" variant="danger" onClick={() => setDialog("clear-hold")}>Resume UAC prompts</Button> : undefined}>
          <strong className="font-semibold">UAC prompts are paused on this device</strong> since <When ts={d.native_hold.since} />.
          {" "}{holdReasonText(d.native_hold.reason)} No UAC prompt on this device is approved until someone with admin access security checks the device and resumes them.
          {d.native_hold.request_id ? <> <Link className="underline" to={scope.to(`/jit/requests/${d.native_hold.request_id}`)}>Request #{d.native_hold.request_id}</Link>.</> : null}
          {!canSecurity && " Ask someone with the admin access security permission."}
          {/* What ran instead of the checked file: only a mismatch has it (a repeated "not seen" pause names no program). */}
          {(d.native_hold.reason === "native_mismatch" || d.native_hold.image || d.native_hold.sha256) && (
            <MismatchFacts image={d.native_hold.image} sha256={d.native_hold.sha256} />
          )}
        </Banner>
      )}
      {halted && <Banner tone="red" icon={OctagonPause}><strong className="font-semibold">Emergency stop is on for this device.</strong> No new admin rights are given here, not even by automatic or offline rules, until someone with admin access security resumes it in Emergency controls. Admin sessions already running are not ended by it.</Banner>}
      {d.key_state === "changed_pending" && (
        <Banner tone="red" icon={KeyRound} action={canSecurity && d.pending_key_id ? (
          <span className="flex flex-wrap gap-1.5">
            <Button size="sm" onClick={rejectKey}>Reject new key</Button>
            <Button size="sm" variant="danger" onClick={approveKey}>Accept new key</Button>
          </span>
        ) : undefined}>
          <strong className="font-semibold">The device key changed.</strong> No approval reaches this device until someone with admin access security accepts or rejects the new key.
          {" "}A new key is expected after reinstalling Admin Access or Windows; it is also what a copied disk image looks like.
          {d.pending_since && <> Changed <When ts={d.pending_since} />.</>}
          {!canSecurity && " Ask someone with the admin access security permission."}
        </Banner>
      )}
      {d.key_state === "revoked" && <Banner tone="red" icon={KeyRound}><strong className="font-semibold">The device key was revoked.</strong> No approval reaches this device. When Admin Access registers again, its new key waits here to be accepted.</Banner>}
      {d.key_state === "retired" && (
        <Banner tone="blue" icon={KeyRound}>
          <strong className="font-semibold">Removed.</strong> Admin Access was removed from this device{d.retired_at && <> <When ts={d.retired_at} /></>}.{" "}
          {d.first_use_after_retire
            ? "If its policy turns admin access on again, the new installation is trusted automatically."
            : "A key for this device was rejected since then, so if its policy turns admin access on again, the new installation's key waits here to be accepted."}
        </Banner>
      )}
      {d.module_update_required && !gone && (
        <Banner tone="yellow" icon={AlertTriangle}><strong className="font-semibold">{MODULE_UPDATE_TEXT}</strong> {MODULE_UPDATE_EFFECT}</Banner>
      )}
      {d.capabilities_readable === false && !gone && (
        <Banner tone="yellow" icon={AlertTriangle}>The device's support report could not be read, so no method is supported on it until Admin Access sends a readable one.</Banner>
      )}
      {d.last_state?.clock?.rollback_detected && <Banner tone="yellow" icon={AlertTriangle}>The device's clock moved backward. It refuses high-risk work until it receives the next policy.</Banner>}
      {refused && <Banner tone="yellow" icon={AlertTriangle}>Programs started by Admin Access and technician sign-in are refused on this device: <PlainText value={refused} />. Catalog tasks still work.</Banner>}

      <Card title="Admin access on this device" actions={<EmergencyButton size="sm" device={{ id: device.id, name, clientId: device.client_id }} />}>
        <p className={cx("mb-2 flex items-center gap-1.5 text-[15px] font-semibold",
          headline.tone === "red" ? "text-red-700" : headline.tone === "yellow" ? "text-amber-800" : headline.tone === "green" ? "text-emerald-700" : "text-ink-600")}>
          {headline.tone === "green" ? <CheckCircle2 className="size-4" aria-hidden /> : headline.tone === "gray" ? null : <AlertTriangle className="size-4" aria-hidden />}
          {headline.text}
        </p>
        <dl>
          <Row label="Waiting for approval">
            {waiting.length === 0 ? <span className="text-ink-500">Nothing</span> : (
              <ul className="space-y-0.5">
                {waiting.slice(0, 3).map((r) => (
                  <li key={r.id}>
                    <Link className="font-medium text-brand-700 hover:underline" to={scope.to(`/jit/requests/${r.id}`)}><PlainText value={r.display_name} empty={`Request #${r.id}`} /></Link>
                    {r.requester_name ? <> · <PlainText value={r.requester_name} /></> : null} <When ts={r.created_at} className="text-ink-500" />
                  </li>
                ))}
                {waiting.length > 3 && <li><Link className="text-brand-700 hover:underline" to={scope.to("/jit/requests")}>{waiting.length - 3} more</Link></li>}
              </ul>
            )}
          </Row>
          <Row label="Admin sessions">
            {running.length === 0 && unconfirmed.length === 0 ? <span className="text-ink-500">None running</span> : (
              <>
                {running.length > 0 && <span>{running.length} running</span>}
                {unconfirmed.length > 0 && <span className={cx("font-medium text-red-700", running.length > 0 && "ml-2")}><AlertTriangle className="mr-1 inline size-3.5" aria-hidden />{unconfirmed.length} end not confirmed</span>}
                
              </>
            )}
          </Row>
          <Row label="UAC prompts" help="Whether standard users can ask for administrator rights from Windows' own UAC prompt (&quot;Request access from IT&quot;). A technician approves each one.">
            {d.native_hold ? <span className="font-medium text-red-700">Paused (see above)</span>
              : !d.rmm_policy?.native_uac ? <span className="text-ink-500">Off in the device's policy</span>
              : nativeRoute && nativeRoute !== "certified" ? <span className="text-amber-800">On in the policy, but {(ROUTE_STATES[nativeRoute]?.label ?? sentence(nativeRoute)).toLowerCase()} on this device{nativeReason && <>: {routeReason(nativeReason)}</>}</span>
              : <span className="text-emerald-700">On{notAcceptanceTested("native_uac", d.routes?.native_uac) && <span className="ml-2"><NotAcceptanceTestedBadge /></span>}</span>}
          </Row>
          <Row label="Policy" help="The signed admin access policy (settings, safety limits, blocklist, offline rules) the server sent. The device applies a change only once it has the new version.">
            {/* The version numbers are in Setup details; a refusal says it all, so "update pending" is not repeated. */}
            {sent === null ? <span className="text-ink-500">Not sent yet</span> : policyCurrent ? <span className="text-emerald-700">Up to date</span> : !policyRefused && (
              <span className="font-medium text-amber-800"><AlertTriangle className="mr-1 inline size-3.5" aria-hidden />Update pending: the device does not have the latest policy yet</span>
            )}
            {policyRefused ? (
              <div className="font-medium text-amber-800">
                <AlertTriangle className="mr-1 inline size-3.5" aria-hidden />
                This device refused policy version {refusedRevision ?? "(not readable)"}{refusalReason ? ` (reason: ${refusalReason})` : ""}. It sends every request to a technician until it accepts a newer policy.
              </div>
            ) : d.policy_status && d.policy_status !== "ok" && <div className="text-[12.5px] text-red-700">The device rejected it: {sentence(d.policy_status)}</div>}
          </Row>
          {/* A service problem shows here even when a worse one leads the headline. */}
          {!gone && (supervisorDown || m?.broker && m.broker !== "running" || m?.error) && (
            <Row label="On the device">
              <span className="font-medium text-red-700">
                <AlertTriangle className="mr-1 inline size-3.5" aria-hidden />
                {[m?.broker && m.broker !== "running" ? `Admin Access service ${SERVICE[m.broker] ?? m.broker}` : null, supervisorDown ? `Supervisor service ${sentence(supervisor!).toLowerCase()}` : null].filter(Boolean).join("; ") || "Admin Access reports an error"}
              </span>
              {m?.error && <div className="text-[12.5px] text-red-700"><PlainText value={m.error} /></div>}
            </Row>
          )}
          <Row label="Last report">{d.last_state_at ? <When ts={d.last_state_at} /> : <span className="text-ink-500">None yet</span>}</Row>
        </dl>
      </Card>

      <Card title="Admin sessions on this device" actions={<Link to={scope.to("/jit/leases")} className="text-[13px] text-brand-700 hover:underline">All admin sessions</Link>} pad={false}>
        {live.length === 0 ? <p className="px-4 py-4 text-[13px] text-ink-500">No admin session on this device.</p> : (
          <ul className="divide-y divide-ink-100">
            {live.map((l) => (
              <li key={l.id} className="space-y-1.5 px-4 py-3 text-[13px]">
                <div className="flex flex-wrap items-center gap-2">
                  <LeaseStateBadge state={l.state} />
                  <span className="font-medium text-ink-900"><PlainText value={l.display_name} empty={kindLabel(l.kind)} /></span>
                  <span className="text-ink-500">{kindLabel(l.kind)}{l.technician_name ? ` · ${l.technician_name}` : ""}{l.requester_name ? <> · <PlainText value={l.requester_name} /></> : null}</span>
                  {(l.state === "active" || l.state === "starting") && <Countdown to={l.deadline} />}
                  <span className="ml-auto"><LeaseActions lease={l} /></span>
                </div>
                <LeaseLines lease={l} state={l.state} />
                {l.state === "closure_unverified" && <p className="text-[12.5px] font-medium text-red-700">{END_NOT_CONFIRMED_TODO}</p>}
                {l.presence_lost_at && <p className="text-[12.5px] text-amber-800">The device lost contact <When ts={l.presence_lost_at} />: starting programs and renewals are refused until it reports again.</p>}
              </li>
            ))}
          </ul>
        )}
        {d.temp_accounts.some((t) => t.state !== "deleted") && (
          <div className="border-t border-ink-100 px-4 py-2.5 text-[12.5px]">
            <p className="mb-1 font-semibold text-ink-700">Temporary accounts on the device</p>
            <ul className="space-y-0.5">
              {d.temp_accounts.filter((t) => t.state !== "deleted").map((t, i) => (
                <li key={i} className={t.state === "delete_failed" ? "font-medium text-red-700" : "text-ink-700"}>
                  <PlainText value={t.name} mono /> · {sentence(t.state ?? "unknown")}{t.updated_at ? <> · <When ts={t.updated_at} /></> : null}
                </li>
              ))}
            </ul>
          </div>
        )}
      </Card>

      <Card
        title="Technician Mode"
        help="The person at the device presses the Technician Mode hotkey to ask; you start a time-limited session here for that Windows session and launch catalog items in it. Launches chosen on the device wait for your confirmation unless you allow the shared-desktop option."
        actions={canTech && d.settings.techmode && !removed && (
          <Button size="sm" variant={techmodeRequests.length ? "primary" : "secondary"} icon={Wrench} disabled={!!techmodeBlocked} onClick={() => setDialog("techmode")}>Start Technician Mode</Button>
        )}
      >
        {!d.settings.techmode && <p className="mb-2 text-[13px] text-ink-600">Technician Mode is turned off in this client's admin access settings.</p>}
        {canTech && d.settings.techmode && !removed && techmodeBlocked && <p className="mb-2 text-[13px] text-amber-800">{techmodeBlocked}</p>}
        {techmodeRequests.length === 0 ? (
          <p className="text-[13px] text-ink-500">No Technician Mode request is waiting.</p>
        ) : (
          <ul className="space-y-1 text-[13px]">
            {techmodeRequests.map((t) => (
              <li key={t.id}>Request from <PlainText value={t.requester_name} /> <When ts={t.created_at} className="text-ink-500" />{t.expires_at && <> · expires <Countdown to={t.expires_at} pastLabel="expired" /></>}</li>
            ))}
          </ul>
        )}
        {activeTechmode.map((t) => <TechmodeBlock key={t.id} t={t} proposals={proposals} catalog={catalog.data?.items ?? []} canTech={canTech} />)}
      </Card>

      {/* Setup facts a technician rarely needs, behind one summary at the bottom. Their problems show in the banners and
          the status card above. */}
      <details className="group rounded-xl border border-ink-200 bg-white shadow-card">
        <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-2 gap-y-0.5 px-4 py-3 text-[13.5px] font-semibold text-ink-800 select-none">
          <ChevronRight className="size-4 text-ink-400 transition-transform group-open:rotate-90" aria-hidden />
          Setup details
          <span className="font-normal text-ink-500">Admin Access version and services, device key, supported methods, safety limits</span>
        </summary>
        <div className="space-y-4 border-t border-ink-100 p-4">
          <div className="grid gap-4 lg:grid-cols-2 [&>*]:min-w-0">
            <Card title="Admin Access on the device" actions={canRevoke && <Button size="sm" variant="ghost" onClick={() => setDialog("revoke-key")}>Revoke device key</Button>}>
              <dl>
                <Row label="Device policy">
                  {policyOn === null ? <span className="text-ink-500">Not set</span> : policyOn
                    ? <span className="text-emerald-700">Turned on by the device's RMM policy</span>
                    : <span className="font-medium text-amber-800"><AlertTriangle className="mr-1 inline size-3.5" aria-hidden />Turned off in the device's RMM policy: the agent removes Admin Access</span>}
                  <Link className="ml-2 text-[12.5px] text-brand-700 hover:underline" to={policyLink}>Open policy</Link>
                </Row>
                <Row label="Installed"><ModuleText d={d} /></Row>
                <Row label="Registered">{d.registered_at ? fmtDateTime(d.registered_at) : "Yes"}{d.broker_version ? <span className="ml-2 text-ink-500">version {d.broker_version}</span> : null}</Row>
                <Row label="Supervisor service">
                  {gone ? <span className="text-ink-500">Removed with Admin Access</span>
                    : !supervisor ? <span className="text-ink-500">Not reported</span> : supervisor === "running"
                    ? <span className="text-emerald-700">Running</span>
                    : supervisor === "starting" ? <span className="text-ink-600">Starting</span>
                    : <span className="font-medium text-red-700"><AlertTriangle className="mr-1 inline size-3.5" aria-hidden />{sentence(supervisor)}</span>}
                </Row>
                <Row label="Device key" help="Admin Access's own key on this device, registered when it first contacts the server. A different key (after a reinstall, or from a copied disk) gets no approvals until someone with admin access security accepts it.">
                  {d.key_state === "approved" ? <span className="text-emerald-700">Accepted</span>
                    : d.key_state === "changed_pending" ? <span className="font-medium text-red-700">Changed, waiting to be accepted</span>
                    : d.key_state === "revoked" ? <span className="font-medium text-red-700">Revoked</span>
                    : d.key_state === "retired" ? <span className="text-ink-600">Removed{d.retired_at && <> <When ts={d.retired_at} /></>}</span>
                    : <span className="text-ink-500">Not reported</span>}
                  {d.key_id && <span className="ml-2 font-mono text-[12px] break-all text-ink-500">{d.key_id}</span>}
                  {d.pending_key_id && <div className="font-mono text-[12px] text-red-700">new {d.pending_key_id}</div>}
                </Row>
                <Row label="Policy version">{sent === null ? <span className="text-ink-500">Not sent yet</span> : <>Sent {sent}, the device has {acked || "none"}</>}</Row>
                <Row label="QR sign-in" help="Whether this client's admin access settings allow QR sign-in for technicians. The device's RMM policy must turn it on as well.">
                  <YesNo value={d.settings.qr_login} yes="Allowed" no="Off" good={false} />
                </Row>
                {d.rmm_policy && d.rmm_policy.native_uac !== undefined && (
                  <Row label="UAC prompts in the policy" help="Whether the device's RMM policy adds &quot;Request access from IT&quot; to standard users' UAC prompts. Admin Access adds it only where UAC prompts are supported on the device.">
                    <YesNo value={!!d.rmm_policy.native_uac} yes="Turned on in the RMM policy" no="Off in the RMM policy" good={false} />
                  </Row>
                )}
              </dl>
            </Card>
            {!gone && caps ? <DeviceCapabilitiesCard caps={caps} effective={d.routes} rev={d.capabilities_rev} /> : (
              <Card title="Device support">
                <p className="text-[13px] text-ink-500">
                  {gone ? "Nothing: Admin Access was removed from this device."
                    : d.module_update_required ? "Nothing: Admin Access on this device needs an update."
                    : "Not reported yet."}
                </p>
              </Card>
            )}
          </div>
          <DeviceGuardrailsCard deviceId={device.id} clientId={device.client_id} name={name} />
        </div>
      </details>

      {dialog === "techmode" && <TechmodeDialog d={d} catalog={catalog.data?.items ?? []} onClose={() => setDialog(null)} />}
      {dialog === "revoke-key" && <RevokeKeyDialog deviceId={device.id} removed={removed} onClose={() => setDialog(null)} />}
      {dialog === "clear-hold" && canSecurity && <ClearHoldDialog deviceId={device.id} onClose={() => setDialog(null)} />}
    </div>
  );
}

const SERVICE: Record<string, string> = { running: "running", stopped: "stopped", missing: "not installed" };

/** The agent's inventory of the module in one line, with every problem named. */
function ModuleText({ d }: { d: DeviceJit }) {
  const m = d.module;
  if (!m) return <span className="text-ink-500">Not reported by the agent yet</span>;
  if (!m.installed) {
    return <span className={d.rmm_policy?.jit_enabled ? "font-medium text-amber-800" : "text-ink-600"}>Not installed{d.module_reported_at ? <> · reported <When ts={d.module_reported_at} /></> : null}{m.error && <span className="block text-red-700"><PlainText value={m.error} /></span>}</span>;
  }
  const svc = (label: string, v: string | null | undefined) => {
    const ok = v === "running";
    return <span className={ok ? "" : "font-medium text-red-700"}>{label} {v ? SERVICE[v] ?? v : "not reported"}</span>;
  };
  return (
    <span>
      Installed{m.version ? ` ${m.version}` : ""}, {svc("service", m.broker)}, {svc("supervisor", m.supervisor)},{" "}
      <span className={m.credential_provider === false && (d.rmm_policy?.qr_login || d.settings.qr_login) ? "font-medium text-amber-800" : ""}>
        sign-in tile {m.credential_provider ? "registered" : m.credential_provider === false ? "not registered" : "not reported"}
      </span>
      {m.elevation_provider !== undefined && m.elevation_provider !== null && (
        <span className={m.elevation_provider === false && d.rmm_policy?.native_uac ? "font-medium text-amber-800" : ""}>
          , UAC prompt option {m.elevation_provider ? "registered" : "not registered"}
        </span>
      )}
      {d.module_reported_at && <span className="text-ink-500"> · reported <When ts={d.module_reported_at} /></span>}
      {m.error && <span className="block text-red-700"><AlertTriangle className="mr-1 inline size-3.5" aria-hidden /><PlainText value={m.error} /></span>}
    </span>
  );
}

function ModuleCard({ d, policyLink }: { d: DeviceJit; policyLink: string }) {
  return (
    <Card title="Admin Access on the device">
      <dl>
        <Row label="Device policy">{d.rmm_policy?.jit_enabled ? "Turned on" : "Off"} <Link className="ml-2 text-[12.5px] text-brand-700 hover:underline" to={policyLink}>Open policy</Link></Row>
        <Row label="Installed"><ModuleText d={d} /></Row>
      </dl>
    </Card>
  );
}

/** The list a task item's launch chooses from, and the `params` key the choice goes in (contract section 6). */
type Choice = {
  key: string; label: string; values: string[];
  /** No value (or "*") is allowed: "all adapters". */ all: boolean;
  /** "*" is listed: any name may be typed, the listed ones are suggestions. */ free: boolean;
};

/** The lists a task item's launch chooses from, and the `params` keys the choices go in (contract section 6). */
function choicesOf(item: CatalogItem | undefined): Choice[] {
  const list = (k: string) => (Array.isArray(item?.allowed?.[k]) ? (item!.allowed![k] as unknown[]).filter((x): x is string => typeof x === "string") : []);
  switch (item?.adapter) {
    case "service.restart": return [{ key: "service", label: "Service", values: list("services"), all: false, free: false }];
    case "print.clear_queue": return [{ key: "printer", label: "Printer", values: list("printers"), all: false, free: false }];
    case "network.renew_dhcp": {
      const adapters = list("adapters");
      // No list, or "*" in it, allows renewing every adapter (no `adapter` in params).
      return [{ key: "adapter", label: "Adapter", values: adapters.filter((x) => x !== "*"), all: !adapters.length || adapters.includes("*"), free: false }];
    }
    case "network.set_dns": {
      const adapters = list("adapters");
      const sets = Array.isArray(item?.allowed?.server_sets)
        ? (item!.allowed!.server_sets as unknown[]).map((x) => (x && typeof x === "object" ? String((x as Record<string, unknown>).name ?? "") : "")).filter(Boolean)
        : [];
      return [
        { key: "adapter", label: "Adapter", values: adapters.filter((x) => x !== "*"), all: false, free: adapters.includes("*") },
        { key: "server_set", label: "DNS servers", values: sets, all: false, free: false },
      ];
    }
    default: return [];
  }
}

function LaunchItem({ item, title, busy, onLaunch }: { item?: CatalogItem; title: string; busy: boolean; onLaunch: (params?: Record<string, string>) => void }) {
  const choices = choicesOf(item);
  const [values, setValues] = useState<Record<string, string>>(() => Object.fromEntries(choices.map((c) => [c.key, c.all || c.free ? "" : c.values[0] ?? ""])));
  if (!choices.length) return <Button size="sm" icon={Play} loading={busy} onClick={() => onLaunch()}>{title}</Button>;
  const ready = choices.every((c) => c.all || !!values[c.key]?.trim());
  const params = Object.fromEntries(Object.entries(values).filter(([, v]) => v.trim()).map(([k, v]) => [k, v.trim()]));
  return (
    <span className="inline-flex flex-wrap items-center gap-1 rounded-md border border-ink-200 py-0.5 pr-0.5 pl-1">
      {choices.map((c) => c.free ? (
        <span key={c.key}>
          <Input aria-label={`${c.label} for ${title}`} className="w-40" list={`${item?.item_id}-${c.key}`} placeholder="Adapter name" value={values[c.key] ?? ""}
            onChange={(e) => setValues({ ...values, [c.key]: e.target.value })} />
          <datalist id={`${item?.item_id}-${c.key}`}>{c.values.map((x) => <option key={x} value={x} />)}</datalist>
        </span>
      ) : (
        <Select key={c.key} aria-label={`${c.label} for ${title}`} className="w-40" value={values[c.key] ?? ""} onChange={(e) => setValues({ ...values, [c.key]: e.target.value })}>
          {c.all && <option value="">All adapters</option>}
          {c.values.map((x) => <option key={x} value={x}>{x}</option>)}
        </Select>
      ))}
      <Button size="sm" icon={Play} loading={busy} disabled={!ready} onClick={() => onLaunch(Object.keys(params).length ? params : undefined)} aria-label={`Launch ${title}`}>{title}</Button>
    </span>
  );
}

function TechmodeBlock({ t, proposals, catalog, canTech }: { t: TechmodeLease; proposals: DeviceJit["pending_requests"]; catalog: CatalogItem[]; canTech: boolean }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [busy, setBusy] = useState<string | null>(null);
  const title = (id: string) => catalog.find((c) => c.item_id === id)?.title ?? id;
  const launch = async (body: { item_id: string; params?: Record<string, string> } | { request_id: number }, key: string) => {
    setBusy(key);
    try {
      const res = await jitApi.techmodeLaunch(t.id, body);
      if (res?.grant_state === "refused") toast(`The launch was refused${res.grant_refusal ? `: ${res.grant_refusal}` : "."}`, "error");
      else toast("Launch sent to the device.");
      invalidate("jit");
    } catch (e) {
      toast(secondFactorProblem(e, "Launching from the portal") ?? errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  return (
    <div className="mt-3 rounded-lg border border-ink-200 px-3 py-2.5 text-[13px]">
      <div className="mb-1.5 flex flex-wrap items-center gap-2">
        <Badge tone="purple">{t.state === "active" ? "Technician Mode active" : "Technician Mode starting"}</Badge>
        <span className="text-ink-600">{t.technician_name ?? "Technician"}</span>
        <Countdown to={t.deadline} />
        {t.max_deadline && <span className="text-[12px] text-ink-500">ends by {fmtDateTime(t.max_deadline)} at the latest</span>}
      </div>
      {t.convenience && <p className="mb-1.5 text-[12.5px] font-medium text-amber-800"><AlertTriangle className="mr-1 inline size-3.5" aria-hidden />Shared-desktop option is on: anyone at the desktop can launch these items until Technician Mode ends.</p>}
      {t.presence_lost_at && <p className="mb-1.5 text-[12.5px] text-amber-800">The device lost contact <When ts={t.presence_lost_at} />: launches are refused until it reports again.</p>}
      {proposals.length > 0 && (
        <div className="mb-2">
          <p className="mb-1 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">Waiting for your confirmation</p>
          <ul className="space-y-1">
            {proposals.map((p) => (
              <li key={p.id} className="flex flex-wrap items-center gap-2">
                <PlainText value={p.display_name} empty={`Request #${p.id}`} /> <When ts={p.created_at} className="text-ink-500" />
                {canTech && t.state === "active" && <Button size="sm" variant="primary" icon={Play} loading={busy === `r${p.id}`} onClick={() => launch({ request_id: p.id }, `r${p.id}`)}>Confirm launch</Button>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {t.items.length > 0 && canTech && t.state === "active" && (
        <div>
          <p className="mb-1 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">Launch on the device</p>
          <div className="flex flex-wrap gap-1.5">
            {t.items.map((id) => <LaunchItem key={id} item={catalog.find((c) => c.item_id === id)} title={title(id)} busy={busy === id} onLaunch={(params) => launch({ item_id: id, ...(params ? { params } : {}) }, id)} />)}
          </div>
        </div>
      )}
    </div>
  );
}

/** Resumes UAC prompts after a pause (clears the native route's hold; jit.security, a note is required and audited). */
function ClearHoldDialog({ deviceId, onClose }: { deviceId: number; onClose: () => void }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const ok = note.trim().length >= 10;
  const submit = async () => {
    if (!ok || busy) return;
    setBusy(true);
    setError(null);
    try {
      await jitApi.clearNativeHold(deviceId, note.trim());
      toast("UAC prompts resumed. Prompts on this device go to a technician again.");
      invalidate("jit");
      onClose();
    } catch (e) {
      setError(new Error(secondFactorProblem(e, "Resuming UAC prompts") ?? errorMessage(e)));
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={onClose} title="Resume UAC prompts on this device?" size="sm"
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="danger" loading={busy} disabled={!ok} onClick={submit}>Resume UAC prompts</Button></>}>
      <div className="space-y-4 text-[13px] text-ink-700">
        <p>A different program ran as administrator on this device. Ending it undoes nothing it already changed. Resume only after you have checked the device for new accounts, services, scheduled tasks, and changed files.</p>
        <p>Resuming lets UAC prompts on this device reach a technician again. It does not approve anything.</p>
        <Field label="What you checked" required hint="Recorded in the audit log. At least 10 characters.">
          <Textarea rows={3} maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

function RevokeKeyDialog({ deviceId, removed, onClose }: { deviceId: number; removed: boolean; onClose: () => void }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      await jitApi.revokeKey(deviceId, reason.trim());
      toast("Key revoked.");
      invalidate("jit");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
      setBusy(false);
    }
  };
  return (
    <Modal open onClose={onClose} title="Revoke the device key?" size="sm"
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="danger" loading={busy} disabled={reason.trim().length < 5} onClick={submit}>Revoke key</Button></>}>
      <div className="space-y-4 text-[13px] text-ink-700">
        {removed ? (
          <p>Admin Access was already removed from this device. Revoking its key means that if admin access is turned on again, the new installation's key waits here to be accepted instead of being trusted automatically. Use it when the device may be compromised or was copied.</p>
        ) : (
          <p>The server stops trusting Admin Access on this device: no approval reaches it, and anything it reports is ignored. Use it when the device may be compromised or was copied. When Admin Access registers again, its new key waits here to be accepted.</p>
        )}
        <Field label="Reason" required hint="Recorded in the audit log. At least 5 characters.">
          <Textarea rows={2} maxLength={1000} value={reason} onChange={(e) => setReason(e.target.value)} />
        </Field>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

function TechmodeDialog({ d, catalog, onClose }: { d: DeviceJit; catalog: CatalogItem[]; onClose: () => void }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const def = d.settings.techmode_default_minutes || 15;
  const max = d.settings.techmode_max_minutes || 60;
  const choices = [...new Set([5, 10, 15, 30, 45, 60, def])].filter((m) => m <= max).sort((a, b) => a - b);
  const requests = d.pending_requests.filter((r) => r.kind === "techmode");
  const [requestId, setRequestId] = useState<number | null>(requests[0]?.id ?? null);
  const [minutes, setMinutes] = useState(Math.min(def, max));
  const items = catalog.filter((c) => c.enabled);
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  const [convenience, setConvenience] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const convenienceAllowed = d.settings.techmode_convenience_ok;

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await jitApi.startTechmode(d.device_id, { minutes, request_id: requestId, items: [...chosen], convenience: convenienceAllowed && convenience });
      if (res?.grant_state === "refused") toast(`Technician Mode was refused${res.grant_refusal ? `: ${res.grant_refusal}` : "."}`, "error");
      else toast("Technician Mode started.");
      invalidate("jit");
      onClose();
    } catch (e) {
      setError(new Error(secondFactorProblem(e, "Starting Technician Mode") ?? (e instanceof ApiError && e.code === "no_request" ? "Nobody on this device is waiting for Technician Mode any more. Ask them to press the hotkey again." : errorMessage(e))));
      setBusy(false);
    }
  };

  return (
    <Modal open onClose={onClose} title="Start Technician Mode" size="lg"
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" icon={Wrench} loading={busy} disabled={!requestId} onClick={start}>Start for {minutes} minutes</Button></>}>
      <div className="space-y-4 text-[13px]">
        {requests.length === 0 ? (
          <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-amber-950">
            Nobody on this device has asked for Technician Mode. Ask the person at the device to press the Technician Mode hotkey, then come back: Technician Mode is tied to their Windows session.
          </p>
        ) : (
          <Field label="For this request" hint="Technician Mode applies to that Windows session only.">
            <Select value={requestId ?? ""} onChange={(e) => setRequestId(e.target.value ? Number(e.target.value) : null)}>
              {requests.map((r) => <option key={r.id} value={r.id}>{r.requester_name ?? "Unknown user"} · {fmtDateTime(r.created_at)}</option>)}
            </Select>
          </Field>
        )}
        <Field label="Duration" hint={`At most ${max} minutes. Renewing never goes past the maximum.`}>
          <Select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
            {choices.map((m) => <option key={m} value={m}>{m} minutes</option>)}
          </Select>
        </Field>
        <fieldset className="min-w-0">
          <legend className="mb-1.5 text-[13px] font-medium text-ink-700">Items offered in the Technician Mode launcher</legend>
          {items.length === 0 ? <p className="text-ink-500">No catalog items are available for this device.</p> : (
            <div className="grid gap-1.5 sm:grid-cols-2">
              {items.map((it) => (
                <Checkbox key={it.item_id} checked={chosen.has(it.item_id)} label={<span>{it.title} <span className="text-ink-500">({it.kind === "app" ? "program" : "task"})</span></span>}
                  onChange={(v) => {
                    const next = new Set(chosen);
                    if (v) next.add(it.item_id);
                    else next.delete(it.item_id);
                    setChosen(next);
                  }} />
              ))}
            </div>
          )}
        </fieldset>
        {convenienceAllowed ? (
          <div className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2.5">
            <Checkbox checked={convenience} onChange={setConvenience} label={<strong className="font-semibold text-amber-950">Shared-desktop option</strong>} />
            <p className="mt-1 pl-6 text-amber-950">
              Anyone controlling this desktop can launch the selected items without asking you, until Technician Mode ends. The product cannot tell who is at the keyboard. Leave it off unless you stay at the desktop the whole time.
            </p>
          </div>
        ) : (
          <p className="text-ink-500"><Badge tone="gray">Off</Badge> Each launch from the device waits for your confirmation here. The shared-desktop option is not allowed in this client's settings.</p>
        )}
        <p className="text-ink-500">Elevated windows appear on the user's desktop, so whoever controls the keyboard and mouse can use them. For sensitive work, use a separate technician sign-in.</p>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}
