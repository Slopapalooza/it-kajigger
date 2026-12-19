import { MISSED_WINDOW_NOTE } from "../missedWindow";
import { BoolSetting, ChoiceSetting, ListSetting, PanelHeader, ScheduleSetting, Section, SettingGroup, WindowsOnlyNote } from "../frame";
import { approvalChoiceLabel, INSTALL_WINDOW, ruleTabLabel, updateKindLabel } from "@/pages/rmm/patchTerms";
import { PACKAGE_ID } from "../types";

// The same order as Windows updates: on or off, approval, schedule, then exclusions. Third-party updates have no
// restart settings because Chocolatey upgrades never restart the device.
export default function ThirdPartySection() {
  return (
    <>
      <PanelHeader title={updateKindLabel.software} help="Newer versions of the Chocolatey packages installed on the device, from the package sources set under Administration › Chocolatey packages (the Chocolatey community repository by default)." />
      <WindowsOnlyNote what="Third-party updating through Chocolatey" />
      <Section sectionKey="third_party" title="Update settings">
        <BoolSetting
          path="enabled"
          label="Manage third-party updates"
          help="When off, the policy approves and installs no third-party updates. They are still listed on the Patching page, where technicians can approve and install them by hand."
        />
        <SettingGroup title="Approval" />
        <ChoiceSetting
          path="mode"
          label="Approval by package"
          as="select"
          help={`Packages this policy keeps installed at a fixed version under Software deployment always stay Pending for a technician. ${ruleTabLabel.approve} and ${ruleTabLabel.reject} rules on the Patching page take precedence.`}
          options={[
            { value: "all", label: "Approve all", help: "Every outdated Chocolatey package on the device is approved." },
            { value: "managed", label: "Approve managed packages", help: "Packages this policy keeps installed under Software deployment are approved. Other updates stay Pending for a technician." },
            { value: "manual", label: approvalChoiceLabel.manual!, help: "Every third-party update stays Pending until a technician approves it." },
          ]}
        />
        <SettingGroup title="Schedule" />
        <ScheduleSetting
          path="schedule"
          label={INSTALL_WINDOW}
          help="When approved third-party updates are installed. Devices that share an internet address start about 30 seconds apart, so the package source does not turn them away. Chocolatey upgrades never restart the device; one that needs a restart leaves the device waiting for one."
          types={["daily", "weekly", "monthly", "interval", "manual"]}
          offlineNote={MISSED_WINDOW_NOTE}
        />
        <SettingGroup title="Exclusions" />
        <ListSetting
          path="exclude"
          label="Never update"
          help={`Updates to these Chocolatey packages are Rejected by policy, for example an application its vendor supports on one version only. ${ruleTabLabel.reject} rules on the Patching page do the same across policies.`}
          placeholder="Package ID, for example nodejs-lts"
          emptyText="No packages are excluded."
          validate={(v) => (PACKAGE_ID.test(v) ? null : "A package ID can contain only letters, digits, dots, dashes, and underscores.")}
        />
      </Section>
    </>
  );
}
