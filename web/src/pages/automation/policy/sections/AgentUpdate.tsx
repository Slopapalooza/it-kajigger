import { Link } from "react-router";
import { Select, Switch } from "@/components/ui";
import { useScope } from "@/lib/scope";
import { AgentUpdateIcon, DayPicker, DEFAULT_WINDOW, describeWindow, haltedVersions, platformLabel, publishedVersions, useUpdatesOverview, type UpdateWindow } from "@/pages/rmm/agentUpdates";
import { TimeInput } from "../../shared";
import { PanelHeader, Section, Setting, usePolicy, useSectionValue } from "../frame";
import { getPath } from "../inherit";

export { AgentUpdateIcon };

/** The platform whose builds a policy of this device class can pin, or null for an all-devices policy (any build). */
const classOs = (deviceClass: string) => (deviceClass === "all" ? null : deviceClass.startsWith("windows") ? "windows" : deviceClass);

function PinSetting() {
  const p = usePolicy();
  const overview = useUpdatesOverview();
  const os = classOs(p.deviceClass);
  const releases = (overview.data?.releases ?? []).filter((r) => os === null || r.os === os);
  const published = publishedVersions(releases);
  const halted = haltedVersions(releases);
  const platform = os === null ? "" : " for this platform";
  const parentPin = p.parentEffective ? (getPath(p.parentEffective, ["agent_update", "pin_version"]) as string | undefined) : undefined;
  return (
    <Setting<string>
      path="pin_version"
      label="Pinned version"
      describe={(v) => v || "not pinned"}
      help="Keeps every device under this policy on one agent version, whatever rollouts offer. Update now on a device still moves it to another version."
    >
      {(v, set, disabled) => {
        const pinned = v ?? "";
        const missing = pinned !== "" && !overview.isLoading && !published.includes(pinned);
        // On an all-devices policy: the platforms with published builds but none of the pinned version.
        const without = os === null && pinned
          ? [...new Set(releases.filter((r) => r.active).map((r) => r.os))].filter((o) => !releases.some((r) => r.active && r.os === o && r.version === pinned)).map((o) => platformLabel(o))
          : [];
        return (
          <div className="w-full md:max-w-md">
            {/* "Not pinned" is stored only where it has to override a pin inherited from the parent. */}
            <Select aria-label="Pinned version" value={pinned} disabled={disabled} onChange={(e) => set(e.target.value || (parentPin ? "" : undefined))}>
              <option value="">Not pinned</option>
              {missing && <option value={pinned}>{pinned} (not published)</option>}
              {published.map((ver) => <option key={ver} value={ver}>{ver}{halted.has(ver) ? " (rollout halted)" : ""}</option>)}
            </Select>
            {missing ? (
              <p className="mt-1 text-xs font-medium text-amber-700">No {pinned} build is published{platform}. Devices stay on their version, marked as blocked, until it is uploaded.</p>
            ) : published.length === 0 && !overview.isLoading ? (
              <p className="mt-1 text-xs text-ink-500">No agent build is published{platform} yet, so there is nothing to pin.</p>
            ) : pinned ? (
              <p className="mt-1 text-xs text-ink-500">
                Devices on a newer version are moved back to {pinned}.
                {without.length > 0 && ` ${without.join(" and ")} devices have no ${pinned} build: they stay on their version, marked as blocked.`}
              </p>
            ) : null}
          </div>
        );
      }}
    </Setting>
  );
}

function WindowSetting() {
  return (
    <Setting<UpdateWindow>
      path="window"
      label="Update window"
      describe={describeWindow}
      help="When rollouts and a pinned version may start an update, in each device's local time. An end earlier than the start makes a window across midnight, which belongs to the day it starts on. Update now on a device ignores the window."
    >
      {(v, set, disabled) => {
        const w = { ...DEFAULT_WINDOW, ...(v ?? {}), days: v?.days ?? DEFAULT_WINDOW.days };
        const on = !!v?.enabled;
        const patch = (change: Partial<UpdateWindow>) => set({ enabled: true, days: w.days, start: w.start || DEFAULT_WINDOW.start, end: w.end || DEFAULT_WINDOW.end, ...change });
        return (
          <div className="w-full space-y-2.5 md:max-w-md">
            <Switch checked={on} disabled={disabled} onChange={(enabled) => patch({ enabled })} label={<span className="text-[13px] text-ink-600">{on ? "Only inside the window" : "Any time"}</span>} />
            {on && (
              <>
                <DayPicker value={w.days} disabled={disabled} onChange={(days) => patch({ days })} />
                <div className="flex flex-wrap items-center gap-2 text-[13px] text-ink-600">
                  from <TimeInput ariaLabel="Window start" value={w.start} disabled={disabled} onChange={(t) => t && patch({ start: t })} />
                  to <TimeInput ariaLabel="Window end" value={w.end} disabled={disabled} onChange={(t) => t && patch({ end: t })} />
                </div>
                {w.start === w.end ? (
                  <p className="text-xs font-medium text-red-600">The window needs different start and end times.</p>
                ) : (
                  <p className="text-xs text-ink-500">{describeWindow({ ...w, enabled: true })}, device local time.</p>
                )}
              </>
            )}
          </div>
        );
      }}
    </Setting>
  );
}

function WhenAutomatic() {
  const auto = useSectionValue<boolean>("auto") ?? true;
  if (!auto) return null;
  return (
    <>
      <PinSetting />
      <WindowSetting />
    </>
  );
}

export default function AgentUpdateSection() {
  const scope = useScope();
  const p = usePolicy();
  const parentAuto = p.parentEffective ? getPath(p.parentEffective, ["agent_update", "auto"]) : undefined;
  return (
    <>
      <PanelHeader
        title="Agent updates"
        help="A rollout offers a new agent build to a pilot ring of devices first, then to every device. This section decides whether devices under this policy take those builds, and when."
        description={
          <>
            Builds and rollouts are managed under{" "}
            <Link to={scope.to("/admin/agent-updates")} className="font-medium text-brand-700 hover:underline">Administration › Agent updates</Link>.
          </>
        }
      />
      <Section sectionKey="agent_update" title="Agent version">
        <Setting<boolean>
          path="auto"
          label="Automatic updates"
          describe={(v) => (v ? "on" : "off")}
          help="Devices take the builds that rollouts offer them, or the pinned version below. When off, only Update now on a device changes its agent version."
        >
          {(v, set, disabled) => {
            const on = v ?? true;
            // On is the default: in a child policy it is stored only to override a parent that turned updates off.
            return <Switch checked={on} disabled={disabled} onChange={(next) => set(next && p.parentEffective && parentAuto === undefined ? undefined : next)} label={<span className="w-6 text-[13px] text-ink-600">{on ? "On" : "Off"}</span>} />;
          }}
        </Setting>
        <WhenAutomatic />
      </Section>
    </>
  );
}
