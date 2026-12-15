// Agent update state of one device: the version it runs, what the server intends, the last attempt, "Update now",
// and the per-device override of the policy's agent update settings.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Ban, CheckCircle2, Clock, SlidersHorizontal, type LucideIcon } from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, cx, DL, ErrorNote, Field, HelpTip, Input, Loading, Modal, Select, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useCan, useScope } from "@/lib/scope";
import {
  AgentUpdateIcon, AttemptStatusBadge, cmpVersion, DayPicker, DEFAULT_WINDOW, describeUpdateSettings, describeWindow, haltedVersions, NextTry, publishedVersions, reasonSentence, UpdateNowDialog, useUpdatesOverview,
  type DeviceAgentUpdate, type UpdateWindow,
} from "../agentUpdates";
import { Ago } from "../parts";
import { deviceName } from "../types";
import { useDevice } from "./context";

type Summary = { icon: LucideIcon; color: string; title: string; detail: string };

const SOURCE_PHRASE: Record<string, string> = { rollout: "from a rollout", pin: "pinned by policy", manual: "from Update now" };

/** The server's state and reason in plain words. */
/** `offHere`: automatic updates are turned off in this device's own settings, not by its policy. */
function summarize(au: DeviceAgentUpdate, offHere: boolean): Summary {
  const { current_version: current, newest_version: newest, target_version: target } = au;
  const reason = reasonSentence(au.reason);
  switch (au.state) {
    case "pending":
      return { icon: AgentUpdateIcon, color: "bg-sky-50 text-sky-600", title: `Update to ${target} pending`, detail: reason || "It is offered at the device's next check, within about five minutes." };
    case "waiting":
      return { icon: Clock, color: "bg-amber-50 text-amber-700", title: `Waiting to update to ${target}`, detail: reason || "The update starts later." };
    case "off":
      return {
        icon: Ban, color: "bg-ink-100 text-ink-500", title: "Automatic updates are off",
        detail: `Turned off ${offHere ? "in this device's settings" : "by the device's policy"}. Only Update now changes the agent version.${newest && current && cmpVersion(current, newest) < 0 ? ` ${newest} is published.` : ""}`,
      };
    case "blocked":
      return { icon: AlertTriangle, color: "bg-red-50 text-red-600", title: "Update blocked", detail: reason || "The update needs a person to look at it." };
  }
  if (!current) return { icon: Clock, color: "bg-ink-100 text-ink-500", title: "Version not reported yet", detail: "The agent reports its version when it connects." };
  if (au.source === "pin") return { icon: CheckCircle2, color: "bg-emerald-50 text-emerald-600", title: `On the pinned version`, detail: `The device's policy keeps it on ${current}.` };
  if (!newest) return { icon: CheckCircle2, color: "bg-ink-100 text-ink-500", title: "Nothing to update to", detail: "No agent build is published for this device's platform." };
  const order = cmpVersion(current, newest);
  if (order < 0) {
    return {
      icon: Clock, color: "bg-ink-100 text-ink-500", title: `Staying on ${current} for now`,
      detail: reason || `${newest} is published but is not rolling out to this device. A rollout, a pinned version, or Update now moves it.`,
    };
  }
  return {
    icon: CheckCircle2, color: "bg-emerald-50 text-emerald-600", title: "Up to date",
    detail: order > 0 ? `Runs ${current}, which is newer than any published build.` : "Runs the newest published build.",
  };
}

type DevicePolicy = { policy_id: number; policy_name: string; policy_config: Record<string, any> | null; overrides: Record<string, any> | null };
type OwnSettings = { auto?: boolean; pin_version?: string; window?: UpdateWindow };
const FOLLOW = "follow";

/** Overrides the policy's agent update settings for this device alone (PATCH policy_overrides, whole object each time). */
export function DeviceSettingsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { device, refresh } = useDevice();
  const { toast } = useFeedback();
  const qc = useQueryClient();
  const key = ["rmm-device-policy", device.id];
  const policy = useQuery({ queryKey: key, queryFn: () => api.get<DevicePolicy>(`/rmm/devices/${device.id}/policy`), enabled: open });
  const overview = useUpdatesOverview({ enabled: open });
  const [auto, setAuto] = useState(FOLLOW);
  const [pin, setPin] = useState(FOLLOW);
  const [win, setWin] = useState(FOLLOW);
  const [days, setDays] = useState<number[]>(DEFAULT_WINDOW.days);
  const [start, setStart] = useState(DEFAULT_WINDOW.start);
  const [end, setEnd] = useState(DEFAULT_WINDOW.end);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const loaded = policy.data;
  useEffect(() => {
    if (!open || !loaded) return;
    const own: OwnSettings = loaded.overrides?.agent_update ?? {};
    setAuto(own.auto === undefined ? FOLLOW : own.auto ? "on" : "off");
    setPin(own.pin_version === undefined ? FOLLOW : own.pin_version);
    setWin(own.window === undefined ? FOLLOW : own.window.enabled ? "custom" : "any");
    setDays(own.window?.days ?? DEFAULT_WINDOW.days);
    setStart(own.window?.start || DEFAULT_WINDOW.start);
    setEnd(own.window?.end || DEFAULT_WINDOW.end);
    setError(null);
  }, [open, loaded]);

  const fromPolicy: OwnSettings = loaded?.policy_config?.agent_update ?? {};
  const versions = publishedVersions(overview.data?.releases, { os: device.os_family, arch: device.arch });
  const halted = haltedVersions(overview.data?.releases);
  const pinMissing = pin !== FOLLOW && pin !== "" && !versions.includes(pin);
  const overridden = auto !== FOLLOW || pin !== FOLLOW || win !== FOLLOW;
  const effectiveAuto = auto === FOLLOW ? fromPolicy.auto ?? true : auto === "on";

  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!loaded) return;
    if (win === "custom" && start === end) return setError(new Error("The update window needs different start and end times."));
    const own: OwnSettings = {};
    if (auto !== FOLLOW) own.auto = auto === "on";
    if (pin !== FOLLOW) own.pin_version = pin;
    if (win === "any") own.window = { enabled: false };
    if (win === "custom") own.window = { enabled: true, days, start, end };
    const next = structuredClone(loaded.overrides ?? {});
    if (Object.keys(own).length) next.agent_update = own;
    else delete next.agent_update;
    setBusy(true);
    setError(null);
    try {
      await api.patch(`/rmm/devices/${device.id}`, { policy_overrides: next });
      toast(Object.keys(own).length ? "Agent update settings saved for this device" : "This device follows its policy again");
      await qc.invalidateQueries({ queryKey: key });
      refresh();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Agent update settings for this device"
      description={loaded ? `Anything set here applies to ${deviceName(device)} alone and wins over its policies.` : undefined}
      footer={
        <>
          {overridden && <Button variant="ghost" className="mr-auto" onClick={() => { setAuto(FOLLOW); setPin(FOLLOW); setWin(FOLLOW); }}>Follow the policy for everything</Button>}
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="device-update-settings" loading={busy} disabled={!loaded}>Save</Button>
        </>
      }
    >
      {policy.error ? <ErrorNote error={policy.error} /> : !loaded ? <Loading /> : (
        <form id="device-update-settings" onSubmit={save} className="space-y-3.5">
          <Field label="Automatic updates" help="When off, only Update now changes this device's agent version.">
            <Select value={auto} onChange={(e) => setAuto(e.target.value)}>
              <option value={FOLLOW}>Follow the policy ({fromPolicy.auto ?? true ? "on" : "off"})</option>
              <option value="on">On</option>
              <option value="off">Off</option>
            </Select>
          </Field>
          {effectiveAuto && (
            <>
              <Field
                label="Pinned version"
                error={pinMissing ? `No ${pin} build is published for this device's platform. The device stays on its version, marked as blocked, until it is uploaded.` : undefined}
                help="Keeps this device on one agent version, whatever rollouts offer."
                hint="Pinning can move the device to an older version than it runs now."
              >
                <Select value={pin} onChange={(e) => setPin(e.target.value)}>
                  <option value={FOLLOW}>Follow the policy ({fromPolicy.pin_version ? `pinned to ${fromPolicy.pin_version}` : "not pinned"})</option>
                  <option value="">Not pinned</option>
                  {pinMissing && <option value={pin}>{pin} (not published)</option>}
                  {versions.map((v) => <option key={v} value={v}>{v}{halted.has(v) ? " (rollout halted)" : ""}</option>)}
                </Select>
              </Field>
              <Field label="Update window" help="When rollouts and a pinned version may start an update. Update now ignores the window." hint="In the device's local time.">
                <Select value={win} onChange={(e) => setWin(e.target.value)}>
                  <option value={FOLLOW}>Follow the policy ({fromPolicy.window?.enabled ? describeWindow(fromPolicy.window) : "any time"})</option>
                  <option value="any">Any time</option>
                  <option value="custom">Only inside a window for this device</option>
                </Select>
              </Field>
              {win === "custom" && (
                <div className="space-y-2.5 rounded-lg border border-ink-200 bg-ink-50/50 px-3 py-3">
                  <DayPicker value={days} onChange={setDays} />
                  <div className="flex flex-wrap items-center gap-2 text-[13px] text-ink-600">
                    from <span className="inline-block w-32"><Input type="time" aria-label="Window start" value={start} onChange={(e) => e.target.value && setStart(e.target.value)} /></span>
                    to <span className="inline-block w-32"><Input type="time" aria-label="Window end" value={end} onChange={(e) => e.target.value && setEnd(e.target.value)} /></span>
                  </div>
                  <p className="text-xs text-ink-500">
                    {start === end ? "Choose different start and end times." : `${describeWindow({ enabled: true, days, start, end })}. An end time earlier than the start makes a window across midnight, which belongs to the day it starts on.`}
                  </p>
                </div>
              )}
            </>
          )}
          <ErrorNote error={error} />
        </form>
      )}
    </Modal>
  );
}

export default function AgentUpdateCard() {
  const { device, refresh } = useDevice();
  // Update now (/rmm/devices/{id}/update-agent) and this device's settings (PATCH /rmm/devices/{id}) need devices.manage.
  const canManage = useCan("devices.manage");
  const scope = useScope();
  const [dialog, setDialog] = useState<null | "update" | "settings">(null);
  const au = device.agent_update;
  if (!au) return null;

  const s = summarize(au, device.policy_overrides?.agent_update?.auto === false);
  const pol = au.policy;
  const last = au.last_attempt;
  const overridden = !!device.policy_overrides?.agent_update && Object.keys(device.policy_overrides.agent_update).length > 0;
  const mono = (v: string) => <span className="font-mono text-[12.5px]">{v}</span>;
  const behind = !!au.current_version && !!au.newest_version && cmpVersion(au.current_version, au.newest_version) < 0;
  const name = deviceName(device);

  return (
    <Card title="Agent updates" actions={<Link to={scope.to("/admin/agent-updates")} className="text-[13px] font-medium text-brand-700 hover:underline">All updates</Link>}>
      <div className="flex items-start gap-3">
        <span className={cx("flex size-10 shrink-0 items-center justify-center rounded-lg", s.color)}><s.icon className="size-5" /></span>
        <div className="min-w-0 flex-1">
          <p className="text-sm font-semibold text-ink-900">{s.title}</p>
          <p className={cx("mt-0.5 text-[13px]", au.state === "blocked" ? "text-red-700" : "text-ink-600")}>{s.detail}</p>
        </div>
      </div>
      <div className="mt-3 border-t border-ink-100 pt-3">
        <DL items={[
          ["Installed", au.current_version ? mono(au.current_version) : <span className="text-ink-500">Not reported</span>],
          ["Newest published", au.newest_version ? <span className="inline-flex flex-wrap items-center gap-1.5">{mono(au.newest_version)}{behind && <Badge tone="yellow">Newer than installed</Badge>}</span> : <span className="text-ink-500">None for this platform</span>],
          [<span className="inline-flex items-center gap-1">Next version<HelpTip>The version the server offers this device next, and what decided it.</HelpTip></span>, au.target_version
            ? <>{mono(au.target_version)} <span className="text-ink-500">({SOURCE_PHRASE[au.source ?? ""] ?? au.source})</span></>
            : <span className="text-ink-500">No change</span>],
          ...(au.requested ? [["Update now", <>Requested: {au.requested === "latest" ? "the newest build" : mono(au.requested)}</>] as [ReactNode, ReactNode]] : []),
          [<span className="inline-flex items-center gap-1">Settings<HelpTip>The agent update settings that apply: from the device's policies, with anything set on this device on top.</HelpTip></span>, pol ? (
            <span className="inline-flex flex-wrap items-center gap-x-1.5 gap-y-1">
              <span>{describeUpdateSettings(pol)}</span>
              {overridden && <Badge tone="brand" dot>Set on this device</Badge>}
            </span>
          ) : null],
          ["Last attempt", last ? (
            <div>
              <span className="inline-flex flex-wrap items-center gap-1.5">
                <AttemptStatusBadge status={last.status} />
                <span>to {mono(last.version)}{last.from_version ? <> from {mono(last.from_version)}</> : null}</span>
              </span>
              <div className="mt-0.5 text-[12.5px] text-ink-500">
                <Ago ts={last.finished_at ?? last.started_at ?? last.offered_at} /> · {SOURCE_PHRASE[last.source] ?? last.source}
                {last.failures > 0 && <> · {last.failures} {last.failures === 1 ? "failure" : "failures"}</>}
                {last.status !== "succeeded" && last.next_offer_at && <> · <NextTry ts={last.next_offer_at} /></>}
              </div>
              {last.reason && <div className={cx("mt-0.5 text-[12.5px]", last.status === "failed" || last.status === "rolled_back" ? "text-red-700" : "text-ink-600")}>{reasonSentence(last.reason)}</div>}
            </div>
          ) : <span className="text-ink-500">None yet</span>],
        ]} />
      </div>
      {canManage && (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <Button icon={AgentUpdateIcon} onClick={() => setDialog("update")}>Update now</Button>
          <Button variant="ghost" icon={SlidersHorizontal} onClick={() => setDialog("settings")}>Change settings</Button>
        </div>
      )}
      <UpdateNowDialog
        open={dialog === "update"}
        onClose={() => setDialog(null)}
        targets={{ ids: [device.id], label: name, os: device.os_family, arch: device.arch, current: au.current_version }}
        onDone={refresh}
      />
      <DeviceSettingsDialog open={dialog === "settings"} onClose={() => setDialog(null)} />
    </Card>
  );
}
