import type { ReactNode } from "react";
import { HelpTip } from "@/components/ui";
import { Segmented, type SegOption } from "../../shared";
import { BoolSetting, ChoiceSetting, NumberSetting, PanelHeader, ScheduleSetting, Section, Setting, TextSetting, useSectionValue, WindowsOnlyNote } from "../frame";

// patching.approvals, as the server reads it (server/internal/rmm/patch_categories.go). A security severity or a
// category on "severity" (Follow severity), or not set at all, is decided by the severity settings; that is how every
// update was decided before categories had settings, so older policies keep their behavior. Drivers, definitions and
// feature packs never follow severity, and upgrades not set follow feature packs.
type Approvals = Record<string, string>;
type Row = { key: string; label: string; help?: ReactNode };

const DECIDE: SegOption<string>[] = [
  { value: "approve", label: "Approve", tone: "green" },
  { value: "manual", label: "Manual", tone: "gray" },
  { value: "reject", label: "Reject", tone: "red" },
];
const FOLLOW: SegOption<string>[] = [...DECIDE, { value: "severity", label: "Follow severity", tone: "gray" }];
const OPTIONAL: SegOption<string>[] = [{ value: "category", label: "Follow category", tone: "gray" }, DECIDE[1]!, DECIDE[2]!];
const decisionLabel: Record<string, string> = { approve: "Approve", manual: "Manual", reject: "Reject" };

const SEVERITIES: Row[] = [
  { key: "critical", label: "Critical" },
  { key: "important", label: "Important" },
  { key: "moderate", label: "Moderate" },
  { key: "low", label: "Low" },
  { key: "unspecified", label: "Unrated", help: "Updates Microsoft gave no severity rating, which includes most updates that are not security updates." },
];

const SECURITY: Row[] = SEVERITIES.map((s) => ({
  key: `security_${s.key}`,
  label: s.label,
  help: s.key === "unspecified" ? "Security updates Microsoft did not rate, which includes most monthly cumulative updates. Follow severity treats them as Important." : undefined,
}));

/** Categories with one setting each. `follows`: the setting can be Follow severity, and is when not set. */
const CATEGORIES: (Row & { follows: boolean })[] = [
  { key: "critical_updates", label: "Critical updates", help: "Fixes for critical problems that are not security fixes.", follows: true },
  { key: "rollups", label: "Update rollups", help: "Rollups of earlier fixes, and the monthly Malicious Software Removal Tool.", follows: true },
  { key: "updates", label: "Updates", help: "Fixes that are neither security nor critical fixes.", follows: true },
  { key: "service_packs", label: "Service packs", help: "Collections of fixes for an older product, installed as one package.", follows: true },
  { key: "feature_packs", label: "Feature packs", help: "New features released outside a Windows version upgrade.", follows: false },
  { key: "upgrades", label: "Upgrades", help: "Windows version upgrades, such as the yearly feature update.", follows: false },
  { key: "drivers", label: "Drivers", help: "Hardware drivers offered through Windows Update.", follows: false },
  { key: "definitions", label: "Definition updates", help: "Defender security intelligence and similar definition packages. They are never deferred.", follows: false },
  { key: "tools", label: "Tools", help: "Utilities Microsoft offers through Windows Update to help with a task.", follows: true },
];

const SEVERITY_KEYS = SEVERITIES.map((s) => s.key);
const CATEGORY_KEYS = [...SECURITY.map((s) => s.key), ...CATEGORIES.map((c) => c.key), "optional"];
const FOLLOWS = new Set([...SECURITY.map((s) => s.key), ...CATEGORIES.filter((c) => c.follows).map((c) => c.key)]);

/** The value a row shows: what the server applies when the policy does not set it. */
function shown(a: Approvals | undefined, key: string): string | undefined {
  const v = a?.[key];
  if (v !== undefined) return v;
  if (key === "upgrades") return a?.feature_packs;
  if (key === "optional") return "category";
  return FOLLOWS.has(key) ? "severity" : undefined;
}

/** Under a row on Follow severity: what that comes to. */
function followNote(a: Approvals | undefined, key: string): string | null {
  if (shown(a, key) !== "severity") return null;
  const severity = (k: string) => decisionLabel[a?.[k] ?? ""] ?? "not set";
  if (key.startsWith("security_")) {
    const sev = key === "security_unspecified" ? "important" : key.slice("security_".length);
    return `Same as severity ${SEVERITIES.find((s) => s.key === sev)!.label}: ${severity(sev)}`;
  }
  return key === "critical_updates" ? `By severity; unrated ones as Critical: ${severity("critical")}` : `By severity; unrated ones: ${severity("unspecified")}`;
}

function ApprovalRow({ row, value, options, note, indent, disabled, onChange }: {
  row: Row; value: string | undefined; options: SegOption<string>[]; note?: string | null; indent?: boolean; disabled: boolean; onChange: (v: string) => void;
}) {
  return (
    <div className={`flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 bg-white py-2 pr-3 ${indent ? "pl-7" : "pl-3"}`}>
      <div className="min-w-0">
        <span className="inline-flex items-center gap-1 font-medium text-ink-900">{row.label}{row.help && <HelpTip>{row.help}</HelpTip>}</span>
        {note && <div className="text-[12px] text-ink-500">{note}</div>}
      </div>
      <Segmented<string> label={row.label} value={value} disabled={disabled} options={options} onChange={onChange} />
    </div>
  );
}

function CategoryApprovals({ value, set, disabled }: { value: Approvals | undefined; set: (v: Approvals) => void; disabled: boolean }) {
  const change = (key: string, d: string) => {
    const next: Approvals = { ...(value ?? {}), [key]: d };
    // Upgrades without a setting follow feature packs: keep them where they are when feature packs change.
    if (key === "feature_packs" && value?.upgrades === undefined && value?.feature_packs !== undefined) next.upgrades = value.feature_packs;
    set(next);
  };
  const row = (r: Row, options: SegOption<string>[], indent = false) => (
    <ApprovalRow key={r.key} row={r} value={shown(value, r.key)} options={options} note={followNote(value, r.key)} indent={indent} disabled={disabled} onChange={(d) => change(r.key, d)} />
  );
  return (
    <div className="divide-y divide-ink-100 overflow-hidden rounded-lg border border-ink-200 text-[13px]">
      <div className="bg-ink-50/60 px-3 py-2">
        <span className="inline-flex items-center gap-1 font-semibold text-ink-900">
          Security updates
          <HelpTip>Fixes for security problems, decided by the severity Microsoft gave each one.</HelpTip>
        </span>
      </div>
      {SECURITY.map((r) => row(r, FOLLOW, true))}
      {CATEGORIES.map((c) => row(c, c.follows ? FOLLOW : DECIDE))}
      {row({
        key: "optional",
        label: "Optional and preview updates",
        help: "Updates Windows Update offers only on request, such as the preview of next month's cumulative update. Manual holds them for a technician even where their category approves them; Reject never installs them. Follow category decides them like any other update. Agent 0.1.31 and older do not report which updates are optional.",
      }, OPTIONAL)}
    </div>
  );
}

function SeverityApprovals({ value, set, disabled }: { value: Approvals | undefined; set: (v: Approvals) => void; disabled: boolean }) {
  return (
    <div className="divide-y divide-ink-100 overflow-hidden rounded-lg border border-ink-200 text-[13px]">
      {SEVERITIES.map((r) => (
        <ApprovalRow key={r.key} row={r} value={value?.[r.key]} options={DECIDE} disabled={disabled} onChange={(d) => set({ ...(value ?? {}), [r.key]: d })} />
      ))}
    </div>
  );
}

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
        <Setting<Approvals>
          path="approvals"
          keys={CATEGORY_KEYS}
          label="Approval by category"
          stack
          help="Approve installs the update in the next install window. Manual waits on the Patching page until a technician approves it. Reject never installs it. Follow severity decides by the update's severity, with Approval by severity below. Auto approve and Blocked rules on the Patching page take precedence."
          describe={() => "different approvals"}
        >
          {(value, set, disabled) => <CategoryApprovals value={value} set={(v) => set(v)} disabled={disabled} />}
        </Setting>
        <Setting<Approvals>
          path="approvals"
          keys={SEVERITY_KEYS}
          label="Approval by severity"
          stack
          help="Decides the updates set to Follow severity above, and updates Windows Update puts in no category. An unrated security update counts as Important here, an unrated critical update as Critical."
          describe={() => "different approvals"}
        >
          {(value, set, disabled) => <SeverityApprovals value={value} set={(v) => set(v)} disabled={disabled} />}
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
