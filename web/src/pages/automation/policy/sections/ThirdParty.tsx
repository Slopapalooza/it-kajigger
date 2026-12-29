import { Input } from "@/components/ui";
import { NumberInput } from "../../shared";
import { CHOCO_PROXY_AGENT, chocoProxyLabel, chocoProxyProblem, type ChocoProxy } from "../chocoProxy";
import { MISSED_WINDOW_NOTE } from "../missedWindow";
import { BoolSetting, ChoiceSetting, ListSetting, PanelHeader, ScheduleSetting, Section, Setting, SettingGroup, WindowsOnlyNote } from "../frame";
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
        <SettingGroup title="Proxy" />
        <ProxySetting />
      </Section>
    </>
  );
}

/** Address and port are one setting: a policy sets both or neither (see chocoProxy.ts). */
function ProxySetting() {
  return (
    <Setting<ChocoProxy>
      path="proxy"
      label="HTTP proxy for Chocolatey"
      help="Used each time IT-Kajigger runs Chocolatey: for installs, updates, uninstalls, the search for updates, and installing Chocolatey itself. It counts before a proxy set in a device's own Chocolatey settings, which stays as it is. A package whose script downloads in its own way may not use it."
      hint={<>Chocolatey gets its packages and their downloads through it, even when third-party updates are not managed here. Leave both empty to set none. Needs agent {CHOCO_PROXY_AGENT} or later; older agents ignore it.</>}
      describe={(v) => chocoProxyLabel(v) ?? "no proxy"}
    >
      {(v, set, disabled) => {
        const problem = chocoProxyProblem(v);
        const change = (next: ChocoProxy) => set({ address: next.address ?? "", port: next.port ?? 0 });
        const link = "font-medium text-brand-700 hover:underline";
        return (
          <div className="w-full">
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="w-56"
                aria-label="Proxy address"
                aria-invalid={!!problem}
                value={v?.address ?? ""}
                disabled={disabled}
                placeholder="proxy.example.com"
                onChange={(e) => change({ ...v, address: e.target.value.trim() })}
              />
              <NumberInput ariaLabel="Proxy port" value={v?.port || undefined} min={1} max={65535} disabled={disabled} placeholder="Port" onChange={(port) => change({ ...v, port })} />
            </div>
            {problem ? (
              <p role="alert" className="mt-1.5 text-[12.5px] text-red-700">{problem}</p>
            ) : v && !chocoProxyLabel(v) ? (
              <p className="mt-1.5 text-[12.5px] text-ink-500">
                No proxy, also where another policy sets one.
                {!disabled && <> <button type="button" className={link} onClick={() => set(undefined)}>Leave it to the other policies</button></>}
              </p>
            ) : !v && !disabled ? (
              <p className="mt-1.5 text-[12.5px] text-ink-500">
                Another policy may set one. <button type="button" className={link} onClick={() => change({})}>Use no proxy here</button>
              </p>
            ) : null}
          </div>
        );
      }}
    </Setting>
  );
}
