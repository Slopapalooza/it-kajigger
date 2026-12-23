import { AsrRuleList, useAsrCatalog, type AsrRules } from "@/components/asr";
import { Button, HelpTip, Select, Switch } from "@/components/ui";
import { fmtTimeOfDay } from "../../ScheduleEditor";
import { Segmented, TimeInput } from "../../shared";
import {
  BoolSetting, ChoiceSetting, ListSetting, NumberSetting, PanelHeader, Section, Setting, SettingGroup, usePolicy, useSectionValue, WindowsOnlyNote,
} from "../frame";
import type { Obj } from "../inherit";

const MODE = [
  { value: "enabled" as const, label: "Block", tone: "green" as const },
  { value: "audit" as const, label: "Audit only", tone: "yellow" as const },
  { value: "disabled" as const, label: "Off", tone: "gray" as const },
];
const modeHelp = (blocks: string) => [
  { ...MODE[0]!, help: blocks },
  { ...MODE[1]!, help: "Nothing is blocked. Windows records what would have been, so you can check the impact first." },
  MODE[2]!,
];

const DAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

type QuickScan = { enabled?: boolean; time?: string };
type FullScan = { enabled?: boolean; day?: string; time?: string };
type Action = "quarantine" | "remove" | "allow";

const THREAT_LEVELS: { key: string; label: string; help: string }[] = [
  { key: "low", label: "Low", help: "Mostly harmless, such as adware components." },
  { key: "moderate", label: "Moderate", help: "Could affect privacy or change settings." },
  { key: "high", label: "High", help: "Could steal information or damage the system." },
  { key: "severe", label: "Severe", help: "Widespread or highly damaging malware, such as ransomware." },
];

const ACTIONS = [
  { value: "quarantine" as const, label: "Quarantine", tone: "gray" as const },
  { value: "remove" as const, label: "Remove", tone: "red" as const },
  { value: "allow" as const, label: "Allow", tone: "yellow" as const },
];

/**
 * Attack surface reduction rules. A rule this policy does not set is either inherited from the parent policy or,
 * with no parent, left exactly as it is on each device.
 */
function AsrRulesSetting() {
  const p = usePolicy();
  const { data: catalog } = useAsrCatalog();
  const own = (((p.config.antivirus as Obj | undefined)?.asr_rules as AsrRules | undefined) ?? {}) as AsrRules;
  const parent = p.parentEffective ? ((((p.parentEffective.antivirus as Obj | undefined)?.asr_rules as AsrRules | undefined) ?? {}) as AsrRules) : {};
  return (
    <Setting<AsrRules>
      path="asr_rules"
      label="Rules"
      stack
      help="Each rule blocks a behavior that malware commonly relies on. Start a rule in Audit only to see what it would block, then switch it to Block. The rules need real-time protection, and two of them also need cloud-delivered protection."
      describe={(v) => `${Object.keys(v ?? {}).length} rules set`}
    >
      {(_effective, set, disabled) => {
        const write = (next: AsrRules) => set(Object.keys(next).length ? next : undefined);
        const change = (id: string, mode: AsrRules[string] | undefined) => {
          const next = { ...own };
          if (mode) next[id] = mode;
          else delete next[id];
          write(next);
        };
        if (!catalog) return <p className="py-3 text-[13px] text-ink-500">Loading rules…</p>;
        return (
          <AsrRuleList
            catalog={catalog}
            values={own}
            inherited={parent}
            inheritLabel={`Follow ${p.parentName}`}
            unsetLabel="Not managed (leave as is)"
            disabled={disabled}
            onChange={change}
            actions={!disabled && (
              <>
                <Button size="sm" onClick={() => write({ ...own, ...Object.fromEntries(catalog.filter((r) => r.standard).map((r) => [r.id, "block" as const])) })}>Block the standard rules</Button>
                <Button size="sm" onClick={() => write({ ...Object.fromEntries(catalog.filter((r) => !parent[r.id]).map((r) => [r.id, "audit" as const])), ...own })}>Audit the rest</Button>
                <Button size="sm" variant="ghost" disabled={Object.keys(own).length === 0} onClick={() => write({})}>Clear</Button>
              </>
            )}
          />
        );
      }}
    </Setting>
  );
}

function ManagedSettings() {
  const manage = useSectionValue<boolean>("manage");
  return (
    <>
      {!manage && (
        <div className="py-3">
          <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            Defender is not managed by this policy. The agent reports antivirus status and detections, and the protection, scanning, exclusion, and action settings below are kept but not applied.
          </p>
        </div>
      )}
      <SettingGroup title="Protection" />
      <BoolSetting path="realtime_protection" fallback label="Real-time protection" help="Scans files and programs the moment they are opened, saved or run. This is the core of Defender; leave it on." />
      <BoolSetting path="behavior_monitoring" fallback label="Behavior monitoring" help="Watches running programs for suspicious activity, such as a process rapidly encrypting files." />
      <ChoiceSetting
        path="cloud_protection"
        label="Cloud-delivered protection"
        help="Checks unfamiliar files against Microsoft's cloud service, which recognizes new threats long before definition updates arrive."
        options={[
          { value: "advanced", label: "Advanced", tone: "green", help: "Sends more detail about suspicious files for the strongest protection." },
          { value: "basic", label: "Basic", tone: "yellow", help: "Sends basic information about detections only." },
          { value: "disabled", label: "Off", help: "Defender relies on local definitions only." },
        ]}
      />
      <ChoiceSetting
        path="sample_submission"
        label="Sample submission"
        help="Whether suspicious files are sent to Microsoft for analysis when cloud protection asks for them."
        as="select"
        options={[
          { value: "safe", label: "Send safe samples automatically", help: "Files unlikely to contain personal data are sent without asking." },
          { value: "all", label: "Send all samples automatically", help: "Every requested file is sent, including documents." },
          { value: "prompt", label: "Ask the user every time", help: "The signed-in user is asked before anything is sent." },
          { value: "never", label: "Never send", help: "Nothing is sent. Some new threats take longer to identify." },
        ]}
      />
      <ChoiceSetting
        path="pua_protection"
        label="Potentially unwanted apps"
        help="Adware, bundled installers, coin miners, and similar software that is not strictly malware."
        options={modeHelp("These apps are blocked from downloading and installing.")}
      />
      <ChoiceSetting
        path="network_protection"
        label="Network protection"
        help="Stops any program on the device from connecting to known phishing, malware, and command-and-control addresses."
        options={modeHelp("Connections to dangerous addresses are blocked.")}
      />
      <ChoiceSetting
        path="controlled_folder_access"
        label="Controlled folder access"
        help="Ransomware protection: only trusted programs may change files in Documents, Pictures, Desktop and other protected folders."
        hint="Can block legitimate software. Try Audit only first."
        options={modeHelp("Untrusted programs cannot change files in protected folders.")}
      />

      <SettingGroup
        title="Attack surface reduction"
        description="Devices can override a rule from their Antivirus tab."
      />
      <AsrRulesSetting />
      <Setting<boolean>
        path="asr_allow_own_programs"
        label="Exempt the agent from the prevalence rule"
        help={<>
          The rule “Block executable files from running unless they meet a prevalence, age, or trusted list criterion” blocks every new agent and ITKJ Remote
          build, signed or not. While that rule is on Block or Warn, the agent exempts its own folders and ITKJ Remote’s from it, and from no other rule. Only
          administrators can write to those folders.
        </>}
        describe={(v) => (v === false ? "off" : "on")}
      >
        {(v, set, disabled) => <Switch checked={v !== false} onChange={set} disabled={disabled} label={<span className="w-6 text-[13px] text-ink-600">{v !== false ? "On" : "Off"}</span>} />}
      </Setting>

      <SettingGroup title="Scanning" />
      <BoolSetting path="scan_archives" fallback label="Scan inside archives" help="Looks inside .zip, .cab, and other compressed files." />
      <BoolSetting path="scan_removable_drives" label="Scan removable drives" help="Includes USB drives and other removable media in full scans." />
      <BoolSetting path="scan_network_files" label="Scan network files" help="Scans files opened from network shares." hint="Can slow file access on busy file servers." />
      <BoolSetting path="scan_email" label="Scan email" help="Scans mailbox files and attachments stored on the device, such as .pst and .mbox files." />
      <Setting<QuickScan> path="quick_scan" fallback={{ enabled: true, time: "12:00" }} label="Daily quick scan" help="Checks the places malware usually hides. Takes a few minutes." describe={(v) => (v.enabled ? `daily at ${fmtTimeOfDay(v.time)}` : "off")}>
        {(v, set, disabled) => (
          <div className="flex items-center gap-3">
            <Switch checked={!!v?.enabled} disabled={disabled} onChange={(enabled) => set({ time: "12:00", ...v, enabled })} />
            {v?.enabled && (
              <label className="flex items-center gap-2 text-[13px] text-ink-600">
                at <TimeInput ariaLabel="Quick scan time" disabled={disabled} value={v.time} onChange={(time) => set({ ...v, time })} />
              </label>
            )}
          </div>
        )}
      </Setting>
      <Setting<FullScan> path="full_scan" fallback={{ enabled: true, day: "sunday", time: "02:00" }} label="Weekly full scan" help="Checks every file on every fixed drive." hint="Can take hours, so pick a quiet time." describe={(v) => (v.enabled ? `${cap(v.day ?? "")} at ${fmtTimeOfDay(v.time)}` : "off")}>
        {(v, set, disabled) => (
          <div className="flex flex-wrap items-center gap-3">
            <Switch checked={!!v?.enabled} disabled={disabled} onChange={(enabled) => set({ day: "sunday", time: "02:00", ...v, enabled })} />
            {v?.enabled && (
              <>
                <Select className="w-36" aria-label="Full scan day" disabled={disabled} value={v.day ?? "sunday"} onChange={(e) => set({ ...v, day: e.target.value })}>
                  {DAYS.map((d) => <option key={d} value={d}>{cap(d)}</option>)}
                </Select>
                <label className="flex items-center gap-2 text-[13px] text-ink-600">
                  at <TimeInput ariaLabel="Full scan time" disabled={disabled} value={v.time} onChange={(time) => set({ ...v, time })} />
                </label>
              </>
            )}
          </div>
        )}
      </Setting>
      <NumberSetting path="signature_update_hours" label="Check for definition updates" help="How often Defender looks for new security intelligence." min={1} max={24} suffix="hours between checks" fallback={4} />
      <NumberSetting path="cpu_load_percent" label="CPU limit for scans" help="The most processor time a scheduled scan may use. Lower values keep devices responsive but make scans take longer." min={5} max={100} suffix="%" fallback={50} />

      <SettingGroup title="Exclusions" description="These lists replace the exclusions on the device. Keep them short." />
      <ListSetting path="exclusions.paths" label="Excluded paths" placeholder="C:\ProgramData\Vendor\Database" emptyText="No paths are excluded." validate={(v) => (v.length < 3 ? "Enter a full path." : null)} />
      <ListSetting
        path="exclusions.extensions"
        label="Excluded extensions"
        placeholder=".mdf"
        emptyText="No extensions are excluded."
        validate={(v) => (/^\.?[A-Za-z0-9_-]{1,16}$/.test(v) ? null : "Enter an extension such as .mdf.")}
      />
      <ListSetting path="exclusions.processes" label="Excluded processes" help="Files opened by these programs are not scanned. The programs themselves still are." placeholder="sqlservr.exe" emptyText="No processes are excluded." />

      <SettingGroup title="When a threat is found" />
      <Setting<Record<string, Action>> path="threat_actions" fallback={{ low: "quarantine", moderate: "quarantine", high: "quarantine", severe: "remove" }} label="Action by threat level" stack help="Quarantine moves the file where it cannot run and can be restored. Remove deletes it. Allow leaves it in place." describe={() => "different actions"}>
        {(value, set, disabled) => (
          <div className="overflow-hidden rounded-lg border border-ink-200">
            <table className="w-full text-left text-[13px]">
              <tbody className="divide-y divide-ink-100">
                {THREAT_LEVELS.map((t) => (
                  <tr key={t.key} className="bg-white">
                    <td className="px-3 py-2">
                      <span className="inline-flex items-center gap-1 font-medium text-ink-900">{t.label}<HelpTip>{t.help}</HelpTip></span>
                    </td>
                    <td className="w-px px-3 py-2 text-right whitespace-nowrap">
                      <Segmented<Action> label={`${t.label} threats`} value={value?.[t.key]} disabled={disabled} options={ACTIONS} onChange={(a) => set({ ...(value ?? {}), [t.key]: a })} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Setting>
    </>
  );
}

export default function AntivirusSection() {
  return (
    <>
      <PanelHeader title="Antivirus" />
      <WindowsOnlyNote what="Microsoft Defender management" />
      <Section sectionKey="antivirus" title="Microsoft Defender">
        <BoolSetting
          path="manage"
          label="Manage Microsoft Defender"
          help="The agent applies the settings below when the policy changes, and again every day to undo changes made on the device. When off, the agent only reports Defender's status."
        />
        <ManagedSettings />
        <SettingGroup title="Response" description="These apply whether or not Defender's settings are managed." />
        <BoolSetting
          path="defender_alerts"
          fallback={true}
          label="Alert when Defender is off"
          help="The Antivirus health condition raises an alert when Defender is disabled or does not answer, real-time protection is off, its definitions are old, or a device that is online no longer reports its antivirus. Devices where Windows reports another active antivirus get none of these alerts while they report. Turn this off for devices protected by a product Windows does not report."
        />
        <ChoiceSetting
          path="on_threat.lockdown"
          fallback="never"
          label="Lock down the device automatically"
          help="The agent cuts the device off from the network the moment a matching threat is detected, without waiting for the server. The Lockdown section sets what stays reachable, and the device stays locked down until a technician releases it."
          as="select"
          options={[
            { value: "never", label: "Never", help: "Devices are only locked down by a technician." },
            { value: "severe", label: "For severe threats", help: "Only threats Defender rates severe." },
            { value: "high", label: "For high and severe threats" },
            { value: "any", label: "For any threat", help: "Includes low-level detections such as adware. Expect interruptions." },
          ]}
        />
        <BoolSetting path="on_threat.create_ticket" label="Create a ticket" help="Opens a service desk ticket for the client when a threat is detected." />
        <ChoiceSetting
          path="on_threat.alert_severity"
          fallback="critical"
          label="Alert severity"
          help="The severity of the alert raised for a detected threat, which decides which notification channels receive it."
          as="select"
          options={[
            { value: "none", label: "None (record only)" }, { value: "minor", label: "Minor" }, { value: "moderate", label: "Moderate" },
            { value: "major", label: "Major" }, { value: "critical", label: "Critical" },
          ]}
        />
      </Section>
    </>
  );
}
