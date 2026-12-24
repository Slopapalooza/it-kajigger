// Antivirus tab: Defender protection state (with "Turn on" for protections that are off), scan and definition actions,
// attack surface reduction rules, threats, and the lockdown control. Defender's part shows only while the policy manages
// Defender or Defender is a working antivirus on the device (showDefender); otherwise the tab shows the device's other
// antivirus products.
import { useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Download, Lock, LockOpen, Power, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import { Link } from "react-router";
import { AsrRuleList, useAsrCatalog, type AsrMode, type AsrRules } from "@/components/asr";
import { Badge, Button, Card, cx, DL, EmptyState, ErrorNote, HelpTip, Loading, useFeedback } from "@/components/ui";
import {
  avFeatureLabel, DEFENDER_SILENT, defenderCanTurnOn, defenderInactive, knownProductNote, lockSource, overdueReport, showDefender, NETWORK_INSPECTION_GUIDANCE,
  protectionStates, TAMPER_GUIDANCE, type AvFeature, type ProtectionState,
} from "@/lib/antivirus";
import { defenderSilent, keptAnswer, lockdownHint, protectionProblems } from "@/lib/antivirusFacts";
import { api, errorMessage } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useCan, useScope } from "@/lib/scope";
import { useAll, useLocalList, useParam } from "../lists";
import { Ago, Chips, definitionsTone, fmtAgeDays, StateRow } from "../parts";
import { ThreatsTable } from "../ThreatsTable";
import type { Threat } from "../types";
import { useDevice } from "./context";
import { devicePolicyKey, policySection, sectionPolicy, useDevicePolicy, type DevicePolicy } from "./policy";

function LockdownCard() {
  const { device, engageLockdown, releaseLockdown } = useDevice();
  const canIsolate = useCan("devices.isolate");
  const policy = useDevicePolicy(device.id);
  const desired = device.isolation_desired;
  const actual = device.isolation_actual;
  const state = desired && actual ? "Locked down" : desired ? "Lockdown pending" : actual ? "Releasing" : "Not locked down";
  const hint = lockdownHint(desired, policy.data?.config?.lockdown?.allow_dns);
  return (
    <Card title="Lockdown">
      <div className="flex items-start gap-3">
        <span className={cx("flex size-10 shrink-0 items-center justify-center rounded-lg", desired || actual ? "bg-red-50 text-red-600" : "bg-ink-100 text-ink-500")}>
          {desired || actual ? <Lock className="size-5" /> : <LockOpen className="size-5" />}
        </span>
        <div className="min-w-0 flex-1">
          <p className="text-sm font-semibold text-ink-900">{state}</p>
          <p className="mt-0.5 text-[13px] text-ink-600">
            {desired && actual && "The device can only reach IT-Kajigger and its policy's allow list."}
            {desired && !actual && "Waiting for the agent to apply network isolation."}
            {!desired && actual && "Waiting for the agent to lift network isolation."}
            {!desired && !actual && "Lockdown cuts the device off from everything except IT-Kajigger and its policy's allow list."}
          </p>
          {hint && <p className="mt-1 text-[13px] text-ink-600">{hint}</p>}
        </div>
      </div>
      {(desired || actual || device.isolation_changed_at) && (
        <div className="mt-3 border-t border-ink-100 pt-3">
          <DL items={[
            ["Requested state", <Badge tone={desired ? "red" : "gray"} dot>{desired ? "Lockdown" : "Normal"}</Badge>],
            ["Applied on device", <Badge tone={actual ? "red" : "gray"} dot>{actual ? "Lockdown" : "Normal"}</Badge>],
            ["Reason", desired || actual ? device.isolation_reason : null],
            ["Last changed", device.isolation_changed_at ? <>{fmtDateTime(device.isolation_changed_at)}{device.isolation_changed_by_name ? ` by ${device.isolation_changed_by_name}` : ""}</> : null],
          ]} />
        </div>
      )}
      {canIsolate && (
        <div className="mt-4">
          {desired
            ? <Button icon={LockOpen} onClick={releaseLockdown}>Release lockdown</Button>
            : <Button variant="danger" icon={Lock} onClick={engageLockdown}>Lock down this device…</Button>}
        </div>
      )}
    </Card>
  );
}

/** Why a protection that is off may not stay on: a machine policy, or this device's IT-Kajigger policy. */
function ProtectionNote({ state, policy }: { state: ProtectionState; policy: DevicePolicy | undefined }) {
  const scope = useScope();
  const value = policy?.antivirus_turns_off?.[state.id];
  const avPolicy = sectionPolicy(policy, "antivirus");
  if (!state.lock && !value) return null;
  return (
    <>
      {state.lock && (
        <p>
          {lockSource(state.lock)} sets this off (<span className="font-mono break-all">{state.lock.setting}</span>). A change made here does not
          override it; change that policy instead.
        </p>
      )}
      {value && avPolicy && (
        <p>
          The policy{" "}
          <Link className="font-medium text-brand-700 hover:underline" to={scope.to(policySection(avPolicy.id, "antivirus"))}>{avPolicy.name}</Link>
          {" "}manages Microsoft Defender and sets this to {value}, so the agent turns it off again the next time it applies the policy.
          Change the policy to keep it on.
        </p>
      )}
    </>
  );
}

/** Defender's protections, each with "Turn on" when it is off and the agent can change it. */
function ProtectionGrid({ onTurnOn, policy }: { onTurnOn: ((features: AvFeature[]) => void) | null; policy: DevicePolicy | undefined }) {
  const { device } = useDevice();
  const st = device.av!.status!;
  const states = protectionStates(st, device.av?.preferences, device.av?.policy_locks);
  return (
    <div className="grid gap-2 sm:grid-cols-2">
      {states.map((s) => (
        <StateRow
          key={s.id}
          label={s.label}
          ok={s.on}
          bad={s.offLabel ?? "Off"}
          hint={s.hint}
          action={onTurnOn && s.on === false && <Button size="sm" icon={Power} onClick={() => onTurnOn([s.id])}>Turn on</Button>}
          note={s.on === false && <ProtectionNote state={s} policy={policy} />}
        />
      ))}
      <StateRow label="Tamper protection" ok={st.tamper_protected} hint="Stops other software from turning protection off" note={st.tamper_protected === false && TAMPER_GUIDANCE} />
      <StateRow label="Network inspection" ok={st.nis_enabled} hint="Checks network traffic for known exploits" note={st.nis_enabled === false && NETWORK_INSPECTION_GUIDANCE} />
      <StateRow label="Antivirus engine" ok={st.antivirus_enabled} />
      <StateRow label="Antimalware service" ok={st.am_service_enabled} good="Running" bad="Stopped" />
      <StateRow label="Antispyware" ok={st.antispyware_enabled} />
    </div>
  );
}

/** Attack surface reduction rules: what the policy sets, what this device reports, and per-device overrides. */
function AsrCard() {
  const { device, refresh } = useDevice();
  // Overrides are saved on the device record (PATCH /rmm/devices/{id}), which needs devices.manage.
  const canEdit = useCan("devices.manage");
  const { toast } = useFeedback();
  const scope = useScope();
  const qc = useQueryClient();
  const catalog = useAsrCatalog();
  const key = devicePolicyKey(device.id);
  const policy = useDevicePolicy(device.id);
  if (catalog.error || policy.error) return <Card title="Attack surface reduction rules"><ErrorNote error={catalog.error ?? policy.error} /></Card>;
  if (!catalog.data || !policy.data) return <Card title="Attack surface reduction rules"><Loading /></Card>;

  const pol = policy.data;
  const policyRules = (pol.policy_config?.antivirus?.asr_rules ?? {}) as AsrRules;
  const own = (pol.overrides?.antivirus?.asr_rules ?? {}) as AsrRules;
  const managed = pol.config?.antivirus?.manage === true;
  const list = device.av?.asr_rules;
  const reported: AsrRules | null = Array.isArray(list) ? Object.fromEntries(list.map((r) => [r.id, r.action])) : null;
  const overrideCount = Object.keys(own).length;

  const save = async (rules: AsrRules, done: string) => {
    const next = structuredClone(pol.overrides ?? {});
    next.antivirus = { ...(next.antivirus ?? {}), asr_rules: rules };
    if (Object.keys(rules).length === 0) delete next.antivirus.asr_rules;
    try {
      await api.patch(`/rmm/devices/${device.id}`, { policy_overrides: next });
      toast(done);
      await qc.invalidateQueries({ queryKey: key });
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const asrPolicy = sectionPolicy(pol, "antivirus.asr_rules");
  const change = (id: string, mode: AsrMode | undefined) => {
    const rules = { ...own };
    if (mode) rules[id] = mode;
    else delete rules[id];
    void save(rules, mode ? "Override saved; the agent applies it within a minute" : "Override removed");
  };

  return (
    <Card
      title="Attack surface reduction rules"
      help="Defender rules that block behavior malware often uses, such as Office apps starting other programs. A rule set here overrides the policy on this device only."
      actions={overrideCount > 0 && <Badge tone="brand" dot>{overrideCount} overridden on this device</Badge>}
    >
      <p className="mb-3 text-[13px] text-ink-600">
        From the policy{" "}
        {asrPolicy ? <Link className="font-medium text-brand-700 hover:underline" to={scope.to(policySection(asrPolicy.id, "antivirus"))}>{asrPolicy.name}</Link> : "(none assigned)"}.
      </p>
      {!managed && (
        <p className="mb-3 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
          This device's policy does not manage Microsoft Defender, so these settings are saved but not applied. Turn on "Manage Microsoft Defender" in the policy to apply them.
        </p>
      )}
      <AsrRuleList
        catalog={catalog.data}
        values={own}
        inherited={policyRules}
        inheritLabel="Follow the policy"
        unsetLabel="Not managed by the policy"
        reported={reported}
        disabled={!canEdit}
        onChange={change}
        actions={canEdit && overrideCount > 0 && <Button size="sm" variant="ghost" onClick={() => void save({}, "All overrides removed")}>Remove all overrides</Button>}
      />
      {(device.av?.asr_exclusions?.length ?? 0) > 0 && (
        <div className="mt-4 border-t border-ink-100 pt-3">
          <h4 className="mb-2 flex items-center gap-1.5 text-[13px] font-semibold text-ink-800">
            Folders exempted from one rule
            <HelpTip>
              As the device reports them. The agent exempts its own folders from the prevalence rule while the policy blocks with it (policy
              setting “Exempt the agent from the prevalence rule”). Exemptions made another way are listed but never changed.
            </HelpTip>
          </h4>
          <ul className="space-y-1.5">
            {device.av!.asr_exclusions!.map((x) => (
              <li key={x.id} className="text-[13px]">
                <div className="text-ink-700">{catalog.data.find((r) => r.id === x.id)?.name ?? x.id}</div>
                <div className="font-mono text-xs break-all text-ink-500">{x.paths.join(" · ")}</div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </Card>
  );
}

type Product = { name: string; enabled?: boolean; up_to_date?: boolean };

function ProductList({ products }: { products: Product[] }) {
  return (
    <ul className="space-y-2 text-[13px]">
      {products.map((o) => (
        <li key={o.name} className="flex items-center justify-between gap-2">
          <span className="min-w-0 truncate font-medium text-ink-900">{o.name}</span>
          <span className="flex shrink-0 gap-1.5">
            {o.enabled !== undefined && <Badge tone={o.enabled ? "green" : "red"} dot>{o.enabled ? "Enabled" : "Disabled"}</Badge>}
            {o.up_to_date !== undefined && <Badge tone={o.up_to_date ? "green" : "yellow"} dot>{o.up_to_date ? "Up to date" : "Out of date"}</Badge>}
          </span>
        </li>
      ))}
    </ul>
  );
}

/** The device's antivirus when it does not use Microsoft Defender: the other products it reports, or a warning. */
function OtherProducts({ policy, onTurnOnDefender }: { policy: DevicePolicy | undefined; onTurnOnDefender: (() => void) | null }) {
  const { device } = useDevice();
  const scope = useScope();
  const others = device.av?.other_products ?? [];
  const active = others.filter((o) => o.enabled !== false);
  const avPolicy = sectionPolicy(policy, "antivirus");
  const policyLink = avPolicy
    ? <Link className="font-medium text-brand-700 hover:underline" to={scope.to(policySection(avPolicy.id, "antivirus"))}>{avPolicy.name}</Link>
    : null;
  return (
    <>
      {active.length === 0 && (
        <div className="mb-3 flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-[13px] text-red-800">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span className="min-w-0 flex-1">
            No active antivirus. Microsoft Defender is off{others.length ? " and the other products are disabled" : " and no other product is reported"}.
            {policyLink && <> To have IT-Kajigger keep Defender on, turn on “Manage Microsoft Defender” in the policy {policyLink}.</>}
          </span>
          {onTurnOnDefender && <Button size="sm" variant="primary" icon={Power} onClick={onTurnOnDefender}>Turn on Defender</Button>}
        </div>
      )}
      {others.length > 0 && <ProductList products={others} />}
    </>
  );
}

export default function AntivirusTab() {
  const { device, act, openJob } = useDevice();
  const { toast } = useFeedback();
  const canRun = useCan("devices.run");
  const policy = useDevicePolicy(device.id);
  const [filter, setFilter] = useParam("threats", "all");
  const threats = useAll<Threat>("rmm-device-threats", `/rmm/devices/${device.id}/threats`, { status: "active,quarantined,removed,allowed,failed" }, { refetchInterval: 15_000 });
  const isActive = (t: Threat) => t.status === "active" || t.status === "failed";
  const list = useLocalList(threats, {
    filter: (t) => filter === "all" || (filter === "active" ? isActive(t) : t.status === filter),
    text: (t) => `${t.name} ${t.category ?? ""} ${(t.resources ?? []).join(" ")}`,
  });
  const st = device.av?.status;
  const others = device.av?.other_products ?? [];
  const age = st?.signature_age_days;
  const ageTone = definitionsTone(age);
  const activeCount = (threats.data ?? []).filter(isActive).length;
  const quarantined = (threats.data ?? []).filter((t) => t.status === "quarantined").length;
  const inactive = defenderInactive(st, others);
  const known = device.av_known_product;
  const overdue = overdueReport(device);
  const outdated = device.av_report_state === "agent_outdated";
  const silent = !st && defenderSilent(device.av?.status_error, others);
  const managed = policy.data?.config?.antivirus?.manage === true;
  // Until the policy loads, a device where Defender is not active could still turn out to be managed.
  const deciding = !showDefender(st, false) && policy.isLoading;
  // The same facts as the device's row on the Antivirus page.
  const facts = { ...device, status: st ?? null, status_error: device.av?.status_error, other_products: others, defender_managed: managed };
  const wrong = protectionProblems(facts, overdue);
  const kept = deciding ? null : keptAnswer(facts, wrong, fmtDateTime(device.av_last_online_at));
  const defender = showDefender(st, managed);
  const offFeatures = protectionStates(st, device.av?.preferences, device.av?.policy_locks).filter((s) => s.on === false).map((s) => s.id);

  const turnOn = async (features: AvFeature[]) => {
    const turnsOff = policy.data?.antivirus_turns_off ?? {};
    const reverting = features.filter((f) => turnsOff[f]);
    const what = features.length === 1 ? avFeatureLabel(features[0]).toLowerCase() : `${features.length} protections`;
    const ask = reverting.length > 0 ? {
      title: `Turn on ${what}?`,
      message: `The policy ${sectionPolicy(policy.data, "antivirus")?.name ?? ""} manages Microsoft Defender and sets ` +
        `${reverting.map((f) => `${avFeatureLabel(f).toLowerCase()} to ${turnsOff[f]}`).join(", ")}, so the agent changes ` +
        `${reverting.length === 1 ? "it" : "them"} back the next time it applies the policy. Change the policy to keep ${reverting.length === 1 ? "it" : "them"} on.`,
      confirmLabel: "Turn on anyway",
    } : undefined;
    const res = await act("av_enable", { features }, { ask });
    if (!ask && res?.warnings?.length) toast(res.warnings.join(" "), "info");
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Card
          className="xl:col-span-2"
          title={defender && !known ? device.av?.product ?? device.av_product ?? "Antivirus" : "Antivirus"}
          actions={canRun && st && defender && !known && (
            <>
              {!inactive && offFeatures.length > 0 && (
                <Button size="sm" variant="primary" icon={Power} onClick={() => void turnOn(offFeatures)}>Turn on all ({offFeatures.length})</Button>
              )}
              <Button size="sm" icon={ShieldCheck} onClick={() => void act("av_scan", { scan_type: "quick" })}>Quick scan</Button>
              <Button size="sm" icon={ShieldAlert} onClick={() => void act("av_scan", { scan_type: "full" }, { ask: { title: "Start a full scan?", message: "A full scan checks every file and can take hours. The device may be slower while it runs.", confirmLabel: "Start full scan" } })}>Full scan</Button>
              <Button size="sm" icon={Download} onClick={() => void act("av_update")}>Update definitions</Button>
            </>
          )}
        >
          {overdue && (
            <p className={cx("mb-3 flex items-start gap-2 rounded-lg border px-3 py-2 text-[13px]",
              device.av_report_state === "overdue" ? "border-amber-200 bg-amber-50 text-amber-900" : "border-ink-200 bg-ink-50 text-ink-700")}>
              <ShieldQuestion className="mt-0.5 size-4 shrink-0" />
              <span>
                {outdated ? <>{overdue}. This version does not report while Microsoft Defender is off or does not answer.</> : <>{overdue}, so it is not known whether this device is protected.</>}
                {(st || silent || others.length > 0) && (!device.av_reported_at ? " What follows is from an earlier report."
                  : outdated ? ` What follows is what it reported on ${fmtDateTime(device.av_reported_at)}.` : " What follows is what it reported then.")}
                {!outdated && (!device.online ? " The device reports again when it is back online."
                  : device.av_report_state === "waiting" ? " The device has just connected: its next report is on the way."
                    : " The device is online: look at the agent's log to see why it does not report.")}
              </span>
            </p>
          )}
          {kept && (
            <p className={cx("mb-3 flex items-start gap-2 rounded-lg border px-3 py-2 text-[13px]",
              wrong.length > 0 ? "border-red-200 bg-red-50 text-red-900" : "border-ink-200 bg-ink-50 text-ink-700")}>
              {wrong.length > 0 ? <ShieldAlert className="mt-0.5 size-4 shrink-0" /> : <ShieldCheck className="mt-0.5 size-4 shrink-0" />}
              <span>
                {kept}. What follows is what it reported then.
                {device.online ? " The device has just connected: its next report is on the way." : " The device reports again when it is back online."}
              </span>
            </p>
          )}
          {known ? (
            <EmptyState icon={ShieldCheck} title={known}>
              {device.av_known_product_at ? `Last seen ${fmtDateTime(device.av_known_product_at)}.` : "Known from an earlier report."} {knownProductNote(device)}
            </EmptyState>
          ) : deciding ? <Loading /> : silent ? (
            <EmptyState icon={ShieldAlert} title={DEFENDER_SILENT}>
              Microsoft Defender is installed but gives no status, and no other antivirus is active. Check on the device that the Microsoft Defender
              Antivirus service is running. The agent received: {device.av?.status_error}
            </EmptyState>
          ) : !defender && (st || others.length) ? (
            <OtherProducts
              policy={policy.data}
              onTurnOnDefender={canRun && defenderCanTurnOn(st) ? () => void turnOn(offFeatures.length ? offFeatures : ["realtime_protection"]) : null}
            />
          ) : !st ? (
            <EmptyState icon={ShieldQuestion} title="No antivirus status reported">The agent has not reported Microsoft Defender status for this device yet.</EmptyState>
          ) : (
            <div className={cx(overdue && "opacity-60")}>
              {inactive && (
                <p className="mb-3 flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <span>{inactive}</span>
                </p>
              )}
              <ProtectionGrid onTurnOn={canRun && !inactive ? (f) => void turnOn(f) : null} policy={policy.data} />
              <div className="mt-4 border-t border-ink-100 pt-3.5">
                <DL cols={2} items={[
                  ["Definitions", (
                    <span className="inline-flex flex-wrap items-center gap-1.5">
                      <span className="tabular-nums">{st.signature_version ?? "Unknown"}</span>
                      <Badge tone={ageTone} dot>{fmtAgeDays(age)}</Badge>
                    </span>
                  )],
                  ["Definitions updated", st.signature_updated_at ? <>{fmtDateTime(st.signature_updated_at)}</> : null],
                  ["Last quick scan", st.quick_scan_at ? <Ago ts={st.quick_scan_at} /> : <span className="text-amber-700">Never</span>],
                  ["Last full scan", st.full_scan_at ? <Ago ts={st.full_scan_at} /> : <span className="text-amber-700">Never</span>],
                  ["Engine version", st.engine_version ? <span className="tabular-nums">{st.engine_version}</span> : null],
                  ["Product version", st.product_version ? <span className="tabular-nums">{st.product_version}</span> : null],
                  [<span className="inline-flex items-center gap-1">Running mode<HelpTip>Normal: Defender is the active antivirus. Passive: another antivirus protects the device and Defender only scans when asked. EDR block mode: passive, but Defender still removes what endpoint detection and response flags.</HelpTip></span>, st.running_mode],
                ]} />
              </div>
            </div>
          )}
        </Card>
        <div className="min-w-0 space-y-4">
          <LockdownCard />
          {defender && !known && others.length > 0 && <Card title="Other antivirus products"><ProductList products={others} /></Card>}
        </div>
      </div>
      {defender && !known && <AsrCard />}
      {(defender || (threats.data?.length ?? 0) > 0) && <ThreatsTable
        list={list}
        onJob={openJob}
        emptyText={filter === "all" ? "No threats have been detected on this device" : "No threats in this state"}
        toolbar={
          <Chips
            value={filter}
            onChange={setFilter}
            options={[
              { id: "all", label: "All threats", count: threats.data?.length ?? null },
              { id: "active", label: "Active", count: threats.data ? activeCount : null, tone: "red" },
              { id: "quarantined", label: "Quarantined", count: threats.data ? quarantined : null },
            ]}
          />
        }
      />}
    </div>
  );
}
