import { type ReactNode } from "react";
import { Link } from "react-router";
import { LevelSlider } from "@/components/LevelSlider";
import { HelpTip } from "@/components/ui";
import { useScope } from "@/lib/scope";
import { Segmented, type SegOption } from "../../shared";
import { BoolSetting, ChoiceSetting, NumberSetting, PanelHeader, ScheduleSetting, Section, Setting, SettingGroup, TextSetting, useSectionValue, WindowsOnlyNote } from "../frame";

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
// The "follow" choice comes first in every row, as in Security updates and Optional and preview updates.
const FOLLOW: SegOption<string>[] = [{ value: "severity", label: "Follow severity", tone: "gray" }, ...DECIDE];
const OPTIONAL: SegOption<string>[] = [{ value: "category", label: "Follow category", tone: "gray" }, DECIDE[1]!, DECIDE[2]!];
const decisionLabel: Record<string, string> = { approve: "Approve", manual: "Manual", reject: "Reject" };

const SEVERITIES: Row[] = [
  { key: "critical", label: "Critical" },
  { key: "important", label: "Important" },
  { key: "moderate", label: "Moderate" },
  { key: "low", label: "Low" },
  { key: "unspecified", label: "Unspecified", help: "Updates Microsoft gave no severity rating, which includes most updates that are not security updates." },
];

/** The security update settings, one per severity. */
const SEC_KEYS = SEVERITIES.map((s) => `security_${s.key}`);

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
const CATEGORY_KEYS = [...SEC_KEYS, ...CATEGORIES.map((c) => c.key), "optional"];
const FOLLOWS = new Set([...SEC_KEYS, ...CATEGORIES.filter((c) => c.follows).map((c) => c.key)]);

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
  return key === "critical_updates"
    ? `Decided by Approval by severity. Those without a severity count as Critical: ${severity("critical")}.`
    : `Decided by Approval by severity. Those without a severity: ${severity("unspecified")}.`;
}

function ApprovalRow({ row, value, options, note, disabled, onChange }: {
  row: Row; value: string | undefined; options: SegOption<string>[]; note?: string | null; disabled: boolean; onChange: (v: string) => void;
}) {
  return (
    <div className="flex flex-col items-start gap-x-4 gap-y-1.5 bg-white px-3 py-2 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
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
  const row = (r: Row, options: SegOption<string>[]) => (
    <ApprovalRow key={r.key} row={r} value={shown(value, r.key)} options={options} note={followNote(value, r.key)} disabled={disabled} onChange={(d) => change(r.key, d)} />
  );
  return (
    <div className="divide-y divide-ink-100 overflow-hidden rounded-lg border border-ink-200 text-[13px]">
      <SecurityApprovals value={value} set={set} disabled={disabled} />
      {CATEGORIES.map((c) => row(c, c.follows ? FOLLOW : DECIDE))}
      {row({
        key: "optional",
        label: "Optional and preview updates",
        help: "Updates Windows Update offers only on request, such as the preview of next month's cumulative update. Manual leaves them Pending for a technician even where their category approves them; Reject never installs them. Follow category decides them like any other update. An auto approve rule set to approve optional updates too approves them anyway. Agent 0.1.31 and older do not report which updates are optional.",
      }, OPTIONAL)}
    </div>
  );
}

// The severity sliders. Every severity from the chosen one up is approved and every one below it waits for a
// technician (manual). The last stop, None, approves nothing.

const label = (key: string) => SEVERITIES.find((s) => s.key === key)!.label;

function joinLabels(labels: string[]): string {
  return labels.length <= 2 ? labels.join(" and ") : `${labels.slice(0, -1).join(", ")}, and ${labels.at(-1)}`;
}

/** What a set of decisions does, in a sentence. `rows` run from the highest severity down. */
function decisionSummary(rows: [string, string][], noun: string): string {
  const by = (d: string) => rows.filter(([, v]) => v === d).map(([l]) => l);
  const approve = by("approve"), manual = by("manual"), reject = by("reject");
  return [
    approve.length ? `Approves ${joinLabels(approve)} ${noun}.` : `Approves no ${noun.replace(/s$/, "")} by severity.`,
    manual.length && approve.length ? `${joinLabels(manual)} ${manual.length === 1 ? "stays" : "stay"} Pending for a technician.` : "",
    reject.length ? `${joinLabels(reject)} ${reject.length === 1 ? "is" : "are"} rejected.` : "",
  ].filter(Boolean).join(" ");
}

/** The stop that decisions (lowest first) match, or null for any other mix: a Reject, a gap, or a missing one. */
function stopOf(decisions: (string | undefined)[]): number | null {
  for (let t = 0; t <= decisions.length; t++) if (decisions.every((v, i) => v === (i >= t ? "approve" : "manual"))) return t;
  return null;
}

// Approval by severity: the severities from Unspecified up to Critical. A severity without a setting waits for a
// technician, as the server treats it.
const LEVELS = ["unspecified", "low", "moderate", "important", "critical"];

function levelOf(a: Approvals | undefined): number | null {
  return stopOf(LEVELS.map((k) => a?.[k] ?? "manual"));
}

function levelText(t: number | null, keys: string[]): string {
  if (t === null) return "a custom mix";
  if (t === keys.length) return "none";
  return t === keys.length - 1 ? `${label(keys[t]!)} only` : `${label(keys[t]!)} and above`;
}

function severitySummary(a: Approvals | undefined): string {
  return decisionSummary([...LEVELS].reverse().map((k) => [label(k), a?.[k] ?? "manual"]), "updates");
}

function SeverityLevel({ value, set, disabled }: { value: Approvals | undefined; set: (v: Approvals) => void; disabled: boolean }) {
  const level = levelOf(value);
  return (
    <div>
      <LevelSlider
        label="Approve updates at or above this severity"
        labels={LEVELS.map(label)}
        none
        decisions={LEVELS.map((k) => value?.[k] ?? "manual")}
        level={level}
        disabled={disabled}
        onChoose={(t) => set({ ...(value ?? {}), ...Object.fromEntries(LEVELS.map((k, i) => [k, i >= t ? "approve" : "manual"])) })}
      />
      <p className="mt-2 max-w-xl text-[12.5px] text-ink-600">
        {severitySummary(value)}
        {level === null && " Moving the slider replaces this mix with one level."}
      </p>
    </div>
  );
}

// Security updates: Follow severity (each one decided by Approval by severity), or a level of their own from Low up to
// Critical. Security updates Microsoft did not rate, which include most monthly cumulative updates, count as
// Important either way, so security_unspecified always moves with security_important.
const SEC_LEVELS = ["low", "moderate", "important", "critical"];
const SEC_MODES: SegOption<string>[] = [
  { value: "severity", label: "Follow severity", tone: "gray" },
  { value: "own", label: "Own level", tone: "gray" },
];

/** How the security settings decide: "severity" when every one follows severity (or has no setting), else "own". */
function securityMode(a: Approvals | undefined): "severity" | "own" {
  return SEC_KEYS.every((k) => a?.[k] === undefined || a[k] === "severity") ? "severity" : "own";
}

function securityLevelOf(a: Approvals | undefined): number | null {
  if (a?.security_unspecified !== a?.security_important) return null;
  return stopOf(SEC_LEVELS.map((k) => a?.[`security_${k}`]));
}

/** What each security severity comes to, from the highest down, unrated ones after Important. */
function securityRows(a: Approvals | undefined, mode: "severity" | "own"): [string, string][] {
  const order = ["critical", "important", "unspecified", "moderate", "low"];
  return order.map((k) => {
    const own = a?.[`security_${k}`];
    const follow = a?.[k === "unspecified" ? "important" : k] ?? "manual";
    return [k === "unspecified" ? "Unspecified" : label(k), mode === "own" && own !== undefined && own !== "severity" ? own : follow];
  });
}

function SecurityApprovals({ value, set, disabled }: { value: Approvals | undefined; set: (v: Approvals) => void; disabled: boolean }) {
  const mode = securityMode(value);
  const level = securityLevelOf(value);
  const write = (t: number) => {
    const at = (k: string) => (SEC_LEVELS.indexOf(k) >= t ? "approve" : "manual");
    set({ ...(value ?? {}), ...Object.fromEntries(SEC_LEVELS.map((k) => [`security_${k}`, at(k)])), security_unspecified: at("important") });
  };
  const changeMode = (m: string) => {
    if (m === mode) return;
    if (m === "severity") {
      set({ ...(value ?? {}), ...Object.fromEntries(SEC_KEYS.map((k) => [k, "severity"])) });
      return;
    }
    // Start the own level where following severity leaves it, or at Important for a mix.
    const t = stopOf(SEC_LEVELS.map((k) => value?.[k] ?? "manual"));
    write(t ?? SEC_LEVELS.indexOf("important"));
  };
  const rows = securityRows(value, mode);
  return (
    <div className="bg-white px-3 py-2.5">
      <div className="flex flex-col items-start gap-x-4 gap-y-1.5 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
        <span className="inline-flex items-center gap-1 font-medium text-ink-900">
          Security updates
          <HelpTip>
            Fixes for security problems, rated by severity. Unrated ones, which include most monthly cumulative updates, count as Important.
          </HelpTip>
        </span>
        <Segmented<string> label="Security updates" value={mode} disabled={disabled} options={SEC_MODES} onChange={changeMode} />
      </div>
      {mode === "own" ? (
        <div className="mt-2">
          <LevelSlider
            label="Approve security updates at or above this severity"
            labels={SEC_LEVELS.map(label)}
            none
            decisions={SEC_LEVELS.map((k) => value?.[`security_${k}`])}
            level={level}
            disabled={disabled}
            onChoose={write}
          />
          <p className="mt-2 max-w-xl text-[12px] text-ink-500">
            {decisionSummary(rows, "security updates")}
            {level === null && " Moving the slider replaces this mix with one level."}
          </p>
        </div>
      ) : (
        <p className="mt-0.5 text-[12px] text-ink-500">{decisionSummary(rows, "security updates")}</p>
      )}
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
          { value: "if_required", label: "If required", help: "Restarts only when an installed update asks for it." },
          { value: "force", label: "Always", help: "Restarts after every install run, whether or not an update asks for it." },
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

/** Where updates are excluded: Blocked rules on the Patching page, for one policy or all of them. */
function Exclusions() {
  const scope = useScope();
  return (
    <SettingGroup
      title="Exclusions"
      description={
        <>
          To keep an update off these devices, add a{" "}
          <Link to={scope.to("/patching?tab=blocked")} className="font-medium text-brand-700 hover:underline">Blocked rule</Link>{" "}
          on the Patching page for this policy. Blocked rules win over every setting here.
        </>
      }
    />
  );
}

export default function PatchingSection() {
  return (
    <>
      <PanelHeader title="Windows updates" />
      <WindowsOnlyNote what="Windows updating" />
      <Section sectionKey="patching" title="Windows updates">
        <BoolSetting
          path="enabled"
          label="Manage Windows updates"
          help="When off, devices are not scanned on a schedule and the policy approves and installs nothing. Technicians can still scan, approve and install by hand."
        />
        <SettingGroup title="Approval" />
        <Setting<Approvals>
          path="approvals"
          keys={SEVERITY_KEYS}
          label="Approval by severity"
          stack
          help="Updates at or above the chosen severity are approved and install in the next install window; lower ones stay Pending until a technician approves them. Decides every category set to Follow severity below, and updates Windows Update puts in no category."
          describe={(v) => levelText(levelOf(v), LEVELS)}
        >
          {(value, set, disabled) => <SeverityLevel value={value} set={(v) => set(v)} disabled={disabled} />}
        </Setting>
        <Setting<Approvals>
          path="approvals"
          keys={CATEGORY_KEYS}
          label="Approval by category"
          stack
          help="Approve installs the update in the next install window. Manual leaves it Pending until a technician approves it. Reject never installs it. Follow severity decides by Approval by severity above. Auto approve and Blocked rules on the Patching page take precedence over both."
          describe={() => "different approvals"}
        >
          {(value, set, disabled) => <CategoryApprovals value={value} set={(v) => set(v)} disabled={disabled} />}
        </Setting>
        <SettingGroup title="Schedule" />
        <ScheduleSetting path="scan_schedule" label="Scan for updates" help="When the agent asks Windows Update which updates are missing." types={["daily", "weekly", "interval"]} />
        <ScheduleSetting path="install_schedule" label="Install window" help="When approved updates are installed. For servers, choose a time outside working hours." types={["daily", "weekly", "monthly", "manual"]} />
        <NumberSetting
          path="defer_days"
          label="Deferral"
          help="Updates this policy approves wait this many days after their release, so problems others run into surface first. Definition updates and updates a technician approves are never deferred; an auto approve rule can set its own deferral."
          hint="0 installs in the next install window."
          min={0}
          max={365}
          suffix="days after release"
        />
        <SettingGroup title="Restart" />
        <RebootSettings />
        <Exclusions />
      </Section>
    </>
  );
}
