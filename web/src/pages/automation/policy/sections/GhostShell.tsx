import { Ghost } from "lucide-react";
import { Link } from "react-router";
import { Checkbox } from "@/components/ui";
import { useIsAdmin, useScope } from "@/lib/scope";
import { PANEL_LABEL, PANELS, type Panel } from "@/pages/rmm/ghost/api";
import { BoolSetting, ChoiceSetting, NumberSetting, PanelHeader, Section, Setting, TimeSetting, useSectionValue, WindowsOnlyNote } from "../frame";

/** The panels that have actions that change something; the Events panel only reads. */
const CHANGE_PANELS = PANELS.filter((p) => p !== "events");

/** `panels` are the choices; with `within`, a panel missing from that list cannot be chosen (it is closed anyway). */
function PanelChoice({ path, label, help, fallback, panels = PANELS, within }: { path: string; label: string; help: string; fallback: Panel[]; panels?: Panel[]; within?: Panel[] }) {
  return (
    <Setting<Panel[]> path={path} label={label} help={help} stack fallback={fallback} describe={(v) => (v.length ? v.map((p) => PANEL_LABEL[p] ?? p).join(", ") : "none")}>
      {(value, set, disabled) => {
        const list = value ?? [];
        return (
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {panels.map((p) => (
              <Checkbox
                key={p}
                label={PANEL_LABEL[p]}
                disabled={disabled || (within !== undefined && !within.includes(p))}
                checked={list.includes(p)}
                onChange={(on) => set(on ? [...list, p] : list.filter((x) => x !== p))}
              />
            ))}
          </div>
        );
      }}
    </Setting>
  );
}

function WritePanels() {
  const read = useSectionValue<Panel[]>("read") ?? PANELS;
  return (
    <PanelChoice
      path="write"
      label="Panels that can change things"
      help="Starting and stopping services, canceling print jobs and restarting the spooler, ending processes, changing registry values and keys (each registry change is exported first, so it can be undone), uploading, renaming, and deleting files, emptying temporary folders and the recycle bin, and removing user profiles. Elsewhere the panels only show what is there. A panel that cannot be opened cannot change anything either."
      fallback={CHANGE_PANELS}
      panels={CHANGE_PANELS}
      within={read}
    />
  );
}

/** The nightly scan only serves the Disk space view, which comes with the Files panel. */
function NightlyScan() {
  const on = useSectionValue<boolean>("enabled") ?? true;
  const files = (useSectionValue<Panel[]>("read") ?? PANELS).includes("files");
  const nightly = useSectionValue<boolean>("nightly_scan") ?? true;
  return (
    <>
      <BoolSetting
        path="nightly_scan"
        label="Scan the disks every night"
        help="Disk space then shows at once what fills a drive, without a scan first. The results stay on the device."
        hint={on && !files ? "Needs the Files panel, which is closed here, so nothing is scanned." : "Needs agent 0.1.49 or later."}
        fallback
        yesNo
      />
      {nightly && (
        <TimeSetting
          path="nightly_scan_time"
          label="Start of the nightly scan"
          help="On the device's clock. Each device starts up to an hour later, so that virtual machines on one host do not all read their disks at once. A device that is off then scans when nobody has used it for 15 minutes, and none scans on battery."
          fallback="03:00"
        />
      )}
    </>
  );
}

export default function GhostShellSection() {
  const scope = useScope();
  const isAdmin = useIsAdmin();
  return (
    <>
      <PanelHeader
        title="Ghost Shell"
        help="Background work on the device through IT-Kajigger's panels and a SYSTEM terminal. The signed-in user's session is never touched."
      />
      <WindowsOnlyNote what="Ghost Shell" />
      <div className="mb-4 flex items-start gap-3 rounded-xl border border-violet-200 bg-violet-50 px-4 py-3">
        <Ghost className="mt-0.5 size-5 shrink-0 text-violet-700" />
        <div className="text-[13px] leading-relaxed text-violet-950">
          Opening, closing, every change, and every terminal go to the audit log and the device's activity. A change checks the state the technician saw
          right before it runs, and is never run twice.
        </div>
      </div>
      <Section
        sectionKey="ghost"
        title="Workspaces"
        description={isAdmin ? (
          <>Instance-wide kill switches override this policy: <Link to={scope.to("/ghost-workspaces")} className="font-medium text-brand-700 hover:underline">Ghost Shell workspaces</Link>.</>
        ) : "Administrators can also turn Ghost Shell off for every client under Ghost Shell workspaces."}
      >
        <BoolSetting path="enabled" label="Ghost Shell" help="Technicians can open a workspace on devices under this policy: panels and a terminal that work in the background, without the user's screen." fallback />
        <PanelChoice path="read" label="Panels" help="The panels a technician can open in a workspace." fallback={PANELS} />
        <WritePanels />
        <ChoiceSetting
          path="terminal"
          label="Terminal"
          help="A command console on the device that runs as SYSTEM, the agent's account. A shell can do anything on the device, so it is a separate switch."
          options={[{ value: "system", label: "As SYSTEM" }, { value: "off", label: "Off" }]}
          fallback="system"
        />
        <BoolSetting
          path="require_code"
          label="Ask for an authenticator code"
          help="The technician enters a code from their authenticator app every time they open a workspace, on top of their sign-in."
          fallback={false}
        />
        <ChoiceSetting
          path="notice"
          label="Tell the device's user"
          help="A tray notice is a small message from the tray icon that does not take focus. The workspace is in the audit log either way."
          options={[{ value: "none", label: "Nothing" }, { value: "tray", label: "Tray notice" }]}
          fallback="none"
        />
        <NumberSetting path="hours" label="Workspace length" help="How long a workspace stays open before the technician has to renew it. At most 12 hours." min={1} max={12} suffix="hours" fallback={4} />
        <NightlyScan />
      </Section>
    </>
  );
}
