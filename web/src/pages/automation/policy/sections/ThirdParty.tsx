import { BoolSetting, ChoiceSetting, ListSetting, PanelHeader, ScheduleSetting, Section, WindowsOnlyNote } from "../frame";
import { PACKAGE_ID } from "../types";

export default function ThirdPartySection() {
  return (
    <>
      <PanelHeader
        title="Third-party updates"
        description="Updates for applications that Chocolatey manages."
      />
      <WindowsOnlyNote what="Third-party updating through Chocolatey" />
      <Section sectionKey="third_party" title="Application updates">
        <BoolSetting path="enabled" label="Update third-party software" help="When off, application updates are still listed on the Patching page but the policy approves and installs nothing." />
        <ChoiceSetting
          path="mode"
          label="Which updates are approved"
          as="select"
          options={[
            { value: "all", label: "Every application", help: "Any outdated Chocolatey package on the device is approved." },
            { value: "managed", label: "Managed packages only", help: "Only packages this policy keeps installed under Software deployment are approved. Others wait for a technician." },
            { value: "manual", label: "None automatically", help: "Every application update waits for a technician to approve it." },
          ]}
        />
        <ScheduleSetting
          path="schedule"
          label="Install window"
          help="When approved application updates are installed."
          types={["daily", "weekly", "monthly", "interval", "manual"]}
        />
        <ListSetting
          path="exclude"
          label="Never update"
          help="Chocolatey packages whose updates are always rejected, for example an application its vendor supports on one version only."
          placeholder="Package id, for example nodejs-lts"
          emptyText="No packages are excluded."
          validate={(v) => (PACKAGE_ID.test(v) ? null : "A package id can contain only letters, digits, dots, dashes, and underscores.")}
        />
      </Section>
    </>
  );
}
