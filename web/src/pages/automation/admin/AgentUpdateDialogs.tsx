// Dialogs of the Agent updates page: start or change a rollout, and upload a build (optionally rolling it out).
import { useQuery } from "@tanstack/react-query";
import { Rocket, Upload } from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Button, Checkbox, cx, ErrorNote, Field, Input, Modal, Select, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtBytes, plural } from "@/lib/format";
import { InfoNote, pilotRing, platformLabel, useAgentUpdateSettings, type AgentRelease, type Rollout } from "@/pages/rmm/agentUpdates";
import { signedSuffix, type BuildFile, type Published } from "./BuildFiles";

type Group = { id: number; name: string };
export type { BuildFile };

type RolloutForm = { stage: "pilot" | "all"; group: string; percent: string; maxFailures: string; autoPromote: boolean; hours: string };
type RolloutValues = { stage: "pilot" | "all"; pilot_group_id?: number; pilot_percent?: number; max_failures?: number; auto_promote_hours?: number };

const NEW_ROLLOUT: RolloutForm = { stage: "pilot", group: "", percent: "10", maxFailures: "", autoPromote: false, hours: "24" };

function formFrom(r: Rollout | null | undefined): RolloutForm {
  if (!r) return NEW_ROLLOUT;
  return {
    stage: r.stage, group: r.pilot_group_id ? String(r.pilot_group_id) : "", percent: r.pilot_percent > 0 ? String(r.pilot_percent) : "",
    maxFailures: r.max_failures == null ? "" : String(r.max_failures), autoPromote: r.auto_promote_hours != null, hours: String(r.auto_promote_hours ?? 24),
  };
}

const whole = (s: string) => (/^\d+$/.test(s.trim()) ? Number(s.trim()) : NaN);

/** Checks the form the way the server does and returns the request fields. */
function readRollout(f: RolloutForm): { error: string } | { values: RolloutValues } {
  // Left empty, the rollout follows Update settings.
  const limit: { max_failures?: number } = {};
  if (f.maxFailures.trim() !== "") {
    limit.max_failures = whole(f.maxFailures);
    if (!(limit.max_failures >= 1 && limit.max_failures <= 1000)) return { error: "The number of failed devices must be a whole number from 1 to 1000." };
  }
  if (f.stage === "all") return { values: { stage: "all", ...limit } };
  const percent = f.percent.trim() === "" ? 0 : whole(f.percent);
  if (!(percent >= 0 && percent <= 100)) return { error: "The pilot percentage must be a whole number from 0 to 100." };
  if (!f.group && percent === 0) return { error: "A pilot needs a device group, a percentage of devices, or both." };
  const values: RolloutValues = { stage: "pilot", ...limit };
  if (f.group) values.pilot_group_id = Number(f.group);
  if (percent > 0) values.pilot_percent = percent;
  if (f.autoPromote) {
    const hours = whole(f.hours);
    if (!(hours >= 1 && hours <= 720)) return { error: "Automatic promotion must be a whole number of hours from 1 to 720." };
    values.auto_promote_hours = hours;
  }
  return { values };
}

function ChoiceCards<T extends string>({ label, value, onChange, options }: { label: string; value: T; onChange: (v: T) => void; options: { value: T; title: string; help: string }[] }) {
  return (
    <div role="radiogroup" aria-label={label} className={cx("grid gap-2", options.length === 3 ? "sm:grid-cols-3" : "sm:grid-cols-2")}>
      {options.map((o) => {
        const on = o.value === value;
        return (
          <button
            key={o.value}
            type="button"
            role="radio"
            aria-checked={on}
            onClick={() => onChange(o.value)}
            className={cx("rounded-lg border px-3 py-2.5 text-left transition-colors", on ? "border-brand-500 bg-brand-50 ring-1 ring-brand-500" : "border-ink-200 bg-white hover:bg-ink-50")}
          >
            <span className={cx("block text-sm font-semibold", on ? "text-brand-800" : "text-ink-900")}>{o.title}</span>
            <span className="mt-0.5 block text-[12.5px] leading-snug text-ink-600">{o.help}</span>
          </button>
        );
      })}
    </div>
  );
}

/** Pilot ring, failure limit, and automatic promotion. Shared by the rollout dialog and the upload dialog. */
function RolloutFields({ form, set, groups, devices }: { form: RolloutForm; set: (patch: Partial<RolloutForm>) => void; groups: Group[] | undefined; devices: number | undefined }) {
  const percent = whole(form.percent);
  const settings = useAgentUpdateSettings().data;
  const pauses = settings?.pause_on_failures ?? true;
  const share = devices && percent > 0 && percent <= 100 ? Math.round((devices * percent) / 100) : null;
  return (
    <div className="space-y-3.5">
      {form.stage === "pilot" && (
        <>
          <div className="grid gap-3.5 sm:grid-cols-2">
            <Field label="Pilot device group" hint={groups && groups.length === 0 ? "No device groups yet. Filter the Devices page and save the filters as a group to use one here." : "Devices that match this saved device search."}>
              <Select value={form.group} onChange={(e) => set({ group: e.target.value })}>
                <option value="">No group</option>
                {groups?.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
              </Select>
            </Field>
            <Field label="Pilot share of all devices (%)" hint={share !== null ? `About ${share} of ${plural(devices!, "device")}, picked at random per rollout and kept for all of it.${share === 0 ? " With so few devices the share may be empty." : ""}` : "Leave empty to use only the group."}>
              <Input type="number" min={0} max={100} value={form.percent} placeholder="None" onChange={(e) => set({ percent: e.target.value })} />
            </Field>
          </div>
          <p className="-mt-1 text-xs text-ink-500">A device is in the pilot ring when it is in the group or in the share. Everyone else keeps their version until you promote the rollout.</p>
          <div>
            <Checkbox checked={form.autoPromote} onChange={(v) => set({ autoPromote: v })} label="Promote to everyone automatically" />
            {form.autoPromote && (
              <div className="mt-2 flex flex-wrap items-center gap-2 pl-6 text-[13px] text-ink-700">
                after
                <span className="inline-block w-20"><Input type="number" min={1} max={720} aria-label="Hours before automatic promotion" value={form.hours} onChange={(e) => set({ hours: e.target.value })} /></span>
                <span className="min-w-0 flex-1">hours, if at least one pilot device updated{pauses ? " and none failed to install it" : ""}</span>
              </div>
            )}
          </div>
        </>
      )}
      {pauses ? (
        <Field label="Pause after this many failed devices" hint="Leave empty to follow Update settings. Devices that could not download the build do not count. Devices that already updated stay on the new version." className="max-w-xs">
          <Input type="number" min={1} max={1000} value={form.maxFailures} placeholder={settings ? String(settings.max_failures) : undefined} onChange={(e) => set({ maxFailures: e.target.value })} />
        </Field>
      ) : (
        <p className="text-[13px] text-ink-600">Failed devices do not pause this rollout. Update settings decide that for every rollout.</p>
      )}
    </div>
  );
}

const STAGES = [
  { value: "pilot" as const, title: "Pilot first", help: "Offer it to a small ring of devices. Promote it to everyone when you are satisfied." },
  { value: "all" as const, title: "Everyone", help: "Offer it to every device on this platform whose policy allows automatic updates." },
];

function useGroups(enabled: boolean) {
  return useQuery({ queryKey: ["rmm-groups"], queryFn: () => api.get<List<Group>>("/rmm/groups", { limit: 200 }), enabled, staleTime: 30_000 });
}

/** Starts the rollout of a release, or restarts an existing one with new settings. */
export function RolloutDialog({ release, devices, onClose, onDone }: { release: AgentRelease | null; devices: number | undefined; onClose: () => void; onDone: () => void }) {
  const { toast } = useFeedback();
  const open = !!release;
  const groups = useGroups(open);
  const [form, setForm] = useState<RolloutForm>(NEW_ROLLOUT);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (release) { setForm(formFrom(release.rollout)); setError(null); }
  }, [release?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const existing = release?.rollout ?? null;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!release) return;
    const read = readRollout(form);
    if ("error" in read) return setError(new Error(read.error));
    setBusy(true);
    setError(null);
    try {
      await api.post("/rmm/agent-rollouts", { version: release.version, os: release.os, arch: release.arch, ...read.values });
      toast(read.values.stage === "all" ? `Agent ${release.version} is now offered to every device` : `Pilot of agent ${release.version} started`);
      onDone();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={release ? `${existing ? "Change the rollout of" : "Roll out"} agent ${release.version}` : ""}
      description={release ? `${platformLabel(release.os, release.arch)}. Devices are offered the build when they are connected and inside their policy's update window.` : undefined}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={Rocket} type="submit" form="rollout-form" loading={busy}>{existing ? "Restart rollout" : "Start rollout"}</Button>
        </>
      }
    >
      <form id="rollout-form" onSubmit={submit} className="space-y-3.5">
        {existing && (
          <InfoNote>
            This build is already rolling out ({existing.stage === "all" ? "to everyone" : `pilot: ${pilotRing(existing)}`}, {existing.state}). Saving restarts the rollout with the settings below and makes it active.
          </InfoNote>
        )}
        {release && !release.has_tray && (
          <InfoNote tone="yellow">No tray build of {release.version} is published, so agents that update keep their old tray helper. Upload the tray build first if this version changes it.</InfoNote>
        )}
        <ChoiceCards label="Who gets the update" value={form.stage} onChange={(stage) => setForm({ ...form, stage })} options={STAGES} />
        <RolloutFields form={form} set={(patch) => setForm((f) => ({ ...f, ...patch }))} groups={groups.data?.items} devices={devices} />
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

const PLATFORMS: [string, string][] = [
  ["windows/x86_64", "Windows x64"], ["windows/aarch64", "Windows ARM64"], ["linux/x86_64", "Linux x64"], ["linux/aarch64", "Linux ARM64"],
  ["macos/x86_64", "macOS x64"], ["macos/aarch64", "macOS ARM64"],
];

type UploadRollout = "none" | "pilot" | "all";

/**
 * The programs of the JIT admin module, published like agent builds and installed by agents as one build. The fourth,
 * the elevation provider (docs/agent-protocol.md 14.5), belongs to a complete build only from the module version that
 * first ships it; earlier versions stay complete with three.
 */
const JIT_COMPONENTS = ["jit_broker", "jit_ui", "jit_credprov", "jit_elevprov"] as const;
const JIT_BASE = ["jit_broker", "jit_ui", "jit_credprov"] as const;
/** Agents before this version do not know the elevation provider; the server offers them no build that has it. */
const ELEVPROV_AGENT = "0.1.26";

/** Compares release versions by their three numbers; a pre-release sorts before its release. */
function cmpVersion(a: string, b: string): number {
  const parse = (v: string) => {
    const m = /^(\d+)\.(\d+)\.(\d+)(-)?/.exec(v);
    return m ? [Number(m[1]), Number(m[2]), Number(m[3]), m[4] ? 0 : 1] : [0, 0, 0, 0];
  };
  const x = parse(a), y = parse(b);
  for (let i = 0; i < 4; i++) if (x[i] !== y[i]) return x[i]! - y[i]!;
  return 0;
}
type UploadComponent = "agent" | "tray" | (typeof JIT_COMPONENTS)[number];
const UPLOAD_LABEL: Record<UploadComponent, string> = {
  agent: "Agent", tray: "Tray helper",
  jit_broker: "Admin access broker", jit_ui: "Admin access user interface", jit_credprov: "Admin access Credential Provider",
  jit_elevprov: "Admin access elevation provider",
};
const JIT_FILE: Record<(typeof JIT_COMPONENTS)[number], string> = {
  jit_broker: "itkj-jit-broker.exe", jit_ui: "itkj-jit-ui.exe", jit_credprov: "itkj_jit_credprov.dll", jit_elevprov: "itkj_jit_elevprov.dll",
};
const isJit = (c: string): c is (typeof JIT_COMPONENTS)[number] => (JIT_COMPONENTS as readonly string[]).includes(c);

/** Uploads an agent, tray, or JIT admin module build. An agent build can start its rollout in the same step. */
export function UploadBuildDialog({ open, onClose, builds, devices, onDone }: { open: boolean; onClose: () => void; builds: BuildFile[]; devices: number | undefined; onDone: () => void }) {
  const { toast, confirm } = useFeedback();
  const [file, setFile] = useState<File | null>(null);
  const [version, setVersion] = useState("");
  const [component, setComponent] = useState<UploadComponent>("agent");
  const [platform, setPlatform] = useState("windows/x86_64");
  const [rollout, setRollout] = useState<UploadRollout>("none");
  const [form, setForm] = useState<RolloutForm>(NEW_ROLLOUT);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const groups = useGroups(open && component === "agent" && rollout === "pilot");

  useEffect(() => {
    if (open) {
      setFile(null); setVersion(""); setComponent("agent"); setPlatform("windows/x86_64"); setRollout("none"); setForm(NEW_ROLLOUT); setError(null);
    }
  }, [open]);

  const jit = isJit(component);
  // The JIT admin module is for Windows only.
  const platforms = jit ? PLATFORMS.filter(([value]) => value.startsWith("windows/")) : PLATFORMS;
  const [os, arch] = (jit && !platform.startsWith("windows/") ? "windows/x86_64" : platform).split("/") as [string, string];
  const v = version.trim();
  const validVersion = /^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(v);
  const same = (b: BuildFile, c: string) => b.component === c && b.version === v && b.os === os && b.arch === arch;
  const replaces = validVersion && builds.some((b) => same(b, component));
  const trayMissing = component === "agent" && validVersion && !builds.some((b) => same(b, "tray") && b.active);
  // The programs a complete build of this version needs: four from the first version that ships the elevation
  // provider for this platform (this upload included), three before it.
  const firstElevprov = [
    ...builds.filter((b) => b.component === "jit_elevprov" && b.active && b.os === os && b.arch === arch).map((b) => b.version),
    ...(component === "jit_elevprov" && validVersion ? [v] : []),
  ].sort(cmpVersion)[0];
  const needed: readonly (typeof JIT_COMPONENTS)[number][] = firstElevprov && validVersion && cmpVersion(v, firstElevprov) >= 0 ? JIT_COMPONENTS : JIT_BASE;
  // The other programs of this JIT build that are not published yet: devices get a build only once all of them are.
  const jitMissing = jit && validVersion ? needed.filter((c) => c !== component && !builds.some((b) => same(b, c) && b.active)) : [];
  const rollingOut = component === "agent" && rollout !== "none";

  const upload = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) return setError(new Error("Choose the build file to upload."));
    if (!validVersion) return setError(new Error("Enter the version as three numbers, for example 0.1.0."));
    if (file.size > 200 * 1024 * 1024) return setError(new Error("Builds are limited to 200 MB."));
    const body = new FormData();
    body.set("file", file);
    body.set("version", v);
    body.set("component", component);
    body.set("os", os);
    body.set("arch", arch);
    if (rollingOut) {
      const read = readRollout({ ...form, stage: rollout as "pilot" | "all" });
      if ("error" in read) return setError(new Error(read.error));
      const { stage, ...rest } = read.values;
      body.set("rollout", stage);
      for (const [k, val] of Object.entries(rest)) body.set(k, String(val));
      if (stage === "all" && !(await confirm({
        title: `Roll out agent ${v} to everyone?`,
        message: `Every ${platformLabel(os, arch)} device whose policy allows automatic updates is offered this build: connected devices within minutes, the rest when they reconnect, each inside its update window.`,
        confirmLabel: "Upload and roll out",
      }))) return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await api.upload<Published>("/rmm/agent-releases", body);
      toast(!rollingOut ? `${UPLOAD_LABEL[component]} build ${v} uploaded${signedSuffix(res)}` : rollout === "all" ? `Agent ${v} uploaded and offered to every device` : `Agent ${v} uploaded and its pilot started`);
      if (res.signing_note) toast(res.signing_note, "info");
      onDone();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const note = (children: ReactNode) => <p className="mt-1 text-xs text-ink-500">{children}</p>;
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title="Upload a build"
      description="Upload the tray build of a version before its agent build, so agents can take both together."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="upload-build" icon={Upload} loading={busy}>{rollingOut ? "Upload and roll out" : "Upload"}</Button>
        </>
      }
    >
      <form id="upload-build" onSubmit={upload} className="space-y-3.5">
        <Field label="Build file" required hint={file ? `${file.name} · ${fmtBytes(file.size)}` : jit ? `${JIT_FILE[component as (typeof JIT_COMPONENTS)[number]]}, up to 200 MB.` : "The compiled executable, up to 200 MB."}>
          <input
            type="file"
            className="block w-full rounded-md border border-ink-200 bg-white text-sm text-ink-700 shadow-sm file:mr-3 file:border-0 file:border-r file:border-ink-200 file:bg-ink-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-ink-800"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
        </Field>
        <div className="grid gap-3.5 sm:grid-cols-3">
          <Field label="Version" required>
            <Input className="font-mono" value={version} placeholder="0.1.0" onChange={(e) => setVersion(e.target.value)} />
          </Field>
          <Field label="Component">
            <Select value={component} onChange={(e) => setComponent(e.target.value as UploadComponent)}>
              <option value="agent">Agent</option>
              <option value="tray">Tray helper</option>
              <option value="jit_broker">{UPLOAD_LABEL.jit_broker}</option>
              <option value="jit_ui">{UPLOAD_LABEL.jit_ui}</option>
              <option value="jit_credprov">{UPLOAD_LABEL.jit_credprov}</option>
              <option value="jit_elevprov">{UPLOAD_LABEL.jit_elevprov}</option>
            </Select>
          </Field>
          <Field label="Platform">
            <Select value={`${os}/${arch}`} onChange={(e) => setPlatform(e.target.value)}>
              {platforms.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </Select>
          </Field>
        </div>
        {replaces && <InfoNote>A {UPLOAD_LABEL[component]} build of {v} for {platformLabel(os, arch)} is already published. Uploading replaces its file.</InfoNote>}
        {jitMissing.length > 0 && (
          <InfoNote tone="yellow">
            Devices get the JIT admin module only as a complete build. Also upload {jitMissing.map((c) => JIT_FILE[c]).join(" and ")} of {v} for {platformLabel(os, arch)}.
          </InfoNote>
        )}
        {component === "jit_elevprov" && (
          <InfoNote>
            From {validVersion ? v : "this version"} on, a module build is complete only with all four programs. Devices take it only with agent {ELEVPROV_AGENT} or later;
            older agents keep the module they have until the agent itself is updated. The elevation provider does nothing until a policy turns on the Windows elevation prompt.
          </InfoNote>
        )}
        {trayMissing && (
          <InfoNote tone="yellow">
            No tray build of {v} for {platformLabel(os, arch)} is published. Agents that update to {v} then keep their old tray helper. If this version changes the tray helper, upload its tray build first.
          </InfoNote>
        )}
        {component === "agent" ? (
          <div className="border-t border-ink-100 pt-3.5">
            <span className="mb-1.5 block text-[13px] font-medium text-ink-700">Roll out</span>
            <ChoiceCards<UploadRollout>
              label="Roll out"
              value={rollout}
              onChange={setRollout}
              options={[{ value: "none", title: "Do not roll out yet", help: "Used for new installs, pinned versions, and Update now. Start a rollout later." }, ...STAGES]}
            />
            {rollout !== "none" && (
              <div className="mt-3.5">
                <RolloutFields form={{ ...form, stage: rollout }} set={(patch) => setForm((f) => ({ ...f, ...patch }))} groups={groups.data?.items} devices={devices} />
              </div>
            )}
          </div>
        ) : jit ? (
          note("Devices whose policy turns on Admin access install the newest version for which all its programs are published (three, or four from the first version with the elevation provider). It is not rolled out like an agent build.")
        ) : (
          note("A tray build is not rolled out by itself. Agents take it together with the agent build of the same version.")
        )}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}
