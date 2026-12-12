import { Ghost } from "lucide-react";
import { Link } from "react-router";
import { Checkbox } from "@/components/ui";
import { useIsAdmin, useScope } from "@/lib/scope";
import { PANEL_LABEL, PANELS, type Panel } from "@/pages/rmm/ghost/api";
import { BoolSetting, ChoiceSetting, NumberSetting, PanelHeader, Section, Setting, WindowsOnlyNote } from "../frame";

function PanelChoice({ path, label, help, fallback }: { path: string; label: string; help: string; fallback: Panel[] }) {
  return (
    <Setting<Panel[]> path={path} label={label} help={help} stack fallback={fallback} describe={(v) => (v.length ? v.map((p) => PANEL_LABEL[p] ?? p).join(", ") : "none")}>
      {(value, set, disabled) => {
        const list = value ?? [];
        return (
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {PANELS.map((p) => (
              <Checkbox
                key={p}
                label={PANEL_LABEL[p]}
                disabled={disabled}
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

export default function GhostShellSection() {
  const scope = useScope();
  const isAdmin = useIsAdmin();
  return (
    <>
      <PanelHeader
        title="Ghost Shell"
        description="Background work on the device through IT-Kajigger's panels and a SYSTEM terminal. The signed-in user's session is never touched."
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
        <PanelChoice
          path="write"
          label="Panels that can change things"
          help="Starting and stopping services, canceling print jobs and restarting the spooler, ending processes, changing registry values and keys (each registry change is exported first, so it can be undone), and uploading, renaming, and deleting files. A panel that is not in the list above stays closed."
          fallback={["services", "printers", "processes", "registry", "files"]}
        />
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
      </Section>
    </>
  );
}
