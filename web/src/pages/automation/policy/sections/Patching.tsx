import { HelpTip } from "@/components/ui";
import { Segmented } from "../../shared";
import { BoolSetting, ChoiceSetting, NumberSetting, PanelHeader, ScheduleSetting, Section, Setting, TextSetting, useSectionValue, WindowsOnlyNote } from "../frame";

type Decision = "approve" | "manual" | "reject";

const CATEGORIES: { key: string; label: string; help?: string }[] = [
  { key: "critical", label: "Critical" },
  { key: "important", label: "Important" },
  { key: "moderate", label: "Moderate" },
  { key: "low", label: "Low" },
  { key: "unspecified", label: "Unrated", help: "Updates with no severity rating, which includes many cumulative and optional updates." },
  { key: "definitions", label: "Definition updates", help: "Defender security intelligence and similar definition packages." },
  { key: "drivers", label: "Drivers", help: "Hardware drivers offered through Windows Update." },
  { key: "feature_packs", label: "Feature updates", help: "Feature packs and Windows version upgrades." },
];

const DECISIONS = [
  { value: "approve" as const, label: "Approve", tone: "green" as const },
  { value: "manual" as const, label: "Manual", tone: "gray" as const },
  { value: "reject" as const, label: "Reject", tone: "red" as const },
];

function RebootSettings() {
  const mode = useSectionValue<string>("reboot.mode");
  return (
    <>
      <ChoiceSetting
        path="reboot.mode"
        label="Restart after installing"
        options={[
          { value: "none", label: "Never", help: "Devices are left waiting for a restart. Pair this with a restart-pending condition." },
          { value: "if_required", label: "If required", help: "Restart only when an installed update asks for it." },
          { value: "force", label: "Always", help: "Restart after every install run, whether or not an update asks for it." },
        ]}
      />
      {mode !== "none" && (
        <>
          <NumberSetting path="reboot.delay_minutes" label="Restart delay" help="How long the signed-in user has to save their work after the restart warning appears." min={0} max={1440} suffix="minutes" />
          <TextSetting path="reboot.message" label="Restart message" help="The warning the signed-in user sees before the restart." multiline placeholder="Your computer will restart to finish installing updates. Please save your work." />
        </>
      )}
    </>
  );
}

export default function PatchingSection() {
  return (
    <>
      <PanelHeader title="Windows patching" />
      <WindowsOnlyNote what="Windows patching" />
      <Section sectionKey="patching" title="Windows updates">
        <BoolSetting path="enabled" label="Manage Windows updates" help="When off, devices are not scanned on a schedule and the policy approves and installs nothing." />
        <ScheduleSetting path="scan_schedule" label="Scan for updates" help="When the agent asks Windows Update what is missing." types={["daily", "weekly", "interval"]} />
        <ScheduleSetting path="install_schedule" label="Install window" help="When approved updates are installed. For servers, choose a time outside working hours." types={["daily", "weekly", "monthly", "manual"]} />
        <Setting<Record<string, Decision>>
          path="approvals"
          label="Approval by category"
          stack
          help="Approve installs the update in the next install window. Manual waits on the Patching page until a technician approves it. Reject never installs it. Auto approve and Blocked rules on the Patching page take precedence."
          describe={() => "different approvals"}
        >
          {(value, set, disabled) => (
            <div className="overflow-hidden rounded-lg border border-ink-200">
              <table className="w-full text-left text-[13px]">
                <tbody className="divide-y divide-ink-100">
                  {CATEGORIES.map((c) => (
                    <tr key={c.key} className="bg-white">
                      <td className="px-3 py-2">
                        <span className="inline-flex items-center gap-1 font-medium text-ink-900">{c.label}{c.help && <HelpTip>{c.help}</HelpTip>}</span>
                      </td>
                      <td className="w-px px-3 py-2 text-right whitespace-nowrap">
                        <Segmented<Decision>
                          label={`${c.label} updates`}
                          value={value?.[c.key]}
                          disabled={disabled}
                          options={DECISIONS}
                          onChange={(d) => set({ ...(value ?? {}), [c.key]: d })}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Setting>
        <NumberSetting
          path="defer_days"
          label="Deferral"
          help="Approved updates wait this many days after their release before they install, so problems other people run into surface first."
          hint="0 installs at the first window."
          min={0}
          max={365}
          suffix="days after release"
        />
        <RebootSettings />
      </Section>
    </>
  );
}
