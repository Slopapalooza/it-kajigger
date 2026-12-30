// Agent updates: the shapes of the update API (docs/api/rmm.md, "Agent updates"), the fleet overview query, and the
// pieces shared by the admin page, the policy section, the device page, and the device grid.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, CircleFadingArrowUp, Info } from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Badge, Button, cx, ErrorNote, Field, Modal, Select, useFeedback, type MenuItem, type Tone } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useInvalidate } from "@/lib/scope";
import { bulkAction } from "./actions";
import { Ago } from "./parts";
import type { BulkResult } from "./types";

export const AgentUpdateIcon = CircleFadingArrowUp;

export type Rollout = {
  id: number; version: string; os: string; arch: string; stage: "pilot" | "all"; state: "active" | "paused" | "halted";
  pilot_group_id: number | null; pilot_group_name: string | null; pilot_percent: number; auto_promote_hours: number | null;
  /** How many failed devices pause this rollout; null follows the "agent_updates" setting. */
  max_failures: number | null;
  halted_reason: string | null; started_at: string; promoted_at: string | null; created_by_name: string | null;
};

/** An agent build with its rollout and what happened on the devices it was offered to. */
export type AgentRelease = {
  id: number; version: string; os: string; arch: string; sha256: string; size: number; active: boolean; created_at: string; has_tray: boolean;
  devices_on: number; offered: number; started: number; succeeded: number; failed: number; rolled_back: number; rollout: Rollout | null;
  /** How many of `failed` could not download the build. They do not count toward pausing the rollout. */
  never_downloaded: number;
  /** A newer version of this platform whose rollout reaches every device: this build's own rollout offers nothing any more. */
  superseded_by: string | null;
};

export type AttemptStatus = "offered" | "started" | "succeeded" | "failed" | "rolled_back";
export type UpdateSource = "rollout" | "pin" | "manual";

/** One device's history with one target version. */
export type Attempt = {
  id: number; device_id: number; device_name: string; client_id: number; client_name: string | null; online: boolean; agent_version: string | null;
  version: string; from_version: string | null; source: UpdateSource; status: AttemptStatus; reason: string | null; offers: number; failures: number;
  offered_at: string | null; started_at: string | null; finished_at: string | null; next_offer_at: string | null;
  /** It failed because the device could not download the build, so it does not count toward pausing the rollout. */
  never_downloaded: boolean;
  /** It failed, but the device has since got this version or a newer one. */
  moved_on: boolean;
};

export type VersionCount = { version: string; os: string | null; devices: number; online: number };

export type UpdatesOverview = { releases: AgentRelease[] | null; versions: VersionCount[] | null; attention: Attempt[] | null; devices: number; requested: number };

export type AutoRollout = "off" | "pilot" | "all";

/** The "agent_updates" setting (GET and PUT /rmm/agent-updates/settings). */
export type AgentUpdateSettings = { auto_rollout: AutoRollout; keep_builds: number; pause_on_failures: boolean; max_failures: number };

export const useAgentUpdateSettings = () =>
  useQuery({ queryKey: [UPDATES_KEY, "settings"], queryFn: () => api.get<AgentUpdateSettings>("/rmm/agent-updates/settings") });

export type UpdateWindow = { enabled?: boolean; days?: number[] | null; start?: string; end?: string };

/** The `agent_update` object on a device: what the server intends for it and the latest attempt. */
export type DeviceAgentUpdate = {
  current_version: string | null; newest_version: string | null; target_version: string | null; source: UpdateSource | null;
  state: "current" | "pending" | "waiting" | "off" | "blocked"; reason: string | null; requested: string | null;
  policy?: { auto: boolean; pin_version: string | null; window: UpdateWindow | null } | null;
  last_attempt?: Pick<Attempt, "version" | "from_version" | "source" | "status" | "reason" | "offers" | "failures" | "offered_at" | "started_at" | "finished_at" | "next_offer_at"> | null;
};

/** A device in a list by agent version (GET /rmm/agent-updates/devices), with what the server intends for it. */
export type DeviceOnVersion = {
  id: number; name: string; client_id: number; client_name: string | null; online: boolean; last_seen_at: string | null; agent_version: string | null;
  agent_update: DeviceAgentUpdate | null;
};

/** Why a device is on the version it runs, or what happens next, in a few words and a sentence. */
export function deviceUpdateStatus(au: DeviceAgentUpdate | null): { label: string; tone: Tone; detail: string } {
  if (!au) return { label: "Unknown", tone: "gray", detail: "" };
  const { current_version: current, newest_version: newest, target_version: target } = au;
  const reason = reasonSentence(au.reason);
  switch (au.state) {
    case "pending":
      return { label: `Update to ${target} pending`, tone: "blue", detail: reason || "Offered at the device's next check, within about five minutes." };
    case "waiting":
      return { label: `Waiting for ${target}`, tone: "yellow", detail: reason || "The update starts later." };
    case "off":
      return { label: "Automatic updates off", tone: "gray", detail: "Its policy or its own settings turn them off. Only Update now changes its version." };
    case "blocked":
      return { label: "Blocked", tone: "red", detail: reason || "The update needs a person to look at it." };
  }
  if (au.source === "pin") return { label: "Pinned", tone: "gray", detail: `Its policy keeps it on ${current}.` };
  if (current && newest && cmpVersion(current, newest) < 0) {
    return { label: "Not offered a newer build", tone: "gray", detail: reason || `No rollout of ${newest} includes it yet. A rollout, a pinned version, or Update now moves it.` };
  }
  return { label: "Newest build", tone: "green", detail: "" };
}

export type UpdateNowResult = { requested: string | null; target_version?: string; offered: boolean; reason?: string };

/** What the server uses when a policy does not set a window. */
export const DEFAULT_WINDOW = { enabled: false, days: [1, 2, 3, 4, 5], start: "01:00", end: "05:00" };

const OS_LABEL: Record<string, string> = { windows: "Windows", linux: "Linux", macos: "macOS" };
const ARCH_LABEL: Record<string, string> = { x86_64: "x64", aarch64: "ARM64" };
export const platformLabel = (os: string | null | undefined, arch?: string | null) =>
  [OS_LABEL[os ?? ""] ?? os ?? "Unknown", arch ? (ARCH_LABEL[arch] ?? arch) : null].filter(Boolean).join(" ");

export const attemptStatusTone: Record<AttemptStatus, Tone> = { offered: "blue", started: "blue", succeeded: "green", failed: "red", rolled_back: "red" };
export const attemptStatusLabel: Record<AttemptStatus, string> = { offered: "Offered", started: "Updating", succeeded: "Succeeded", failed: "Failed", rolled_back: "Rolled back" };
export const sourceLabel: Record<UpdateSource, string> = { rollout: "Rollout", pin: "Pinned by policy", manual: "Update now" };

export function AttemptStatusBadge({ status }: { status: AttemptStatus }) {
  return <Badge tone={attemptStatusTone[status] ?? "gray"} dot>{attemptStatusLabel[status] ?? status}</Badge>;
}

/** When a failed update is tried again: "next try in 15 minutes". Once that time has passed without a new try (the
 *  rollout is paused or halted, the device is offline, the update window is closed) it reads "retry was due 3 hours ago". */
export const retryIsDue = (ts: string) => new Date(ts).getTime() <= Date.now();
export function NextTry({ ts }: { ts: string | null | undefined }) {
  if (!ts) return null;
  return <>{retryIsDue(ts) ? "retry was due " : "next try "}<Ago ts={ts} /></>;
}

/** The server writes reasons as sentence fragments ("the device is offline; ..."). Show them as a sentence. */
export function reasonSentence(reason: string | null | undefined): string {
  const s = (reason ?? "").trim();
  if (!s) return "";
  const out = s.charAt(0).toUpperCase() + s.slice(1);
  return /[.!?]$/.test(out) ? out : out + ".";
}

function parseVersion(v: string): { n: number[]; pre: string } | null {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([^+]*))?(?:\+.*)?$/.exec(v);
  return m ? { n: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ?? "" } : null;
}

/** Orders versions the way the server does: by number, a prerelease before its release, anything unparseable first. */
export function cmpVersion(a: string, b: string): number {
  const x = parseVersion(a);
  const y = parseVersion(b);
  if (!x && !y) return a < b ? -1 : a > b ? 1 : 0;
  if (!x) return -1;
  if (!y) return 1;
  for (let i = 0; i < 3; i++) if (x.n[i] !== y.n[i]) return x.n[i]! < y.n[i]! ? -1 : 1;
  if (x.pre === y.pre) return 0;
  if (x.pre === "") return 1;
  if (y.pre === "") return -1;
  return x.pre < y.pre ? -1 : 1;
}

/** "10% of devices + Pilot ring" for a rollout's pilot settings. */
export function pilotRing(r: Pick<Rollout, "pilot_percent" | "pilot_group_id" | "pilot_group_name">): string {
  const parts = [r.pilot_percent > 0 ? `${r.pilot_percent}%` : null, r.pilot_group_id ? (r.pilot_group_name ?? "a device group") : null].filter(Boolean);
  return parts.join(" + ") || "nobody";
}

const DAY_SHORT = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const DAY_NAMES = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/** "Mon to Fri, 01:00 to 05:00" for an enabled window; "Any time" otherwise. Times are device local time. */
export function describeWindow(w: UpdateWindow | null | undefined): string {
  if (!w?.enabled) return "Any time";
  const days = [...new Set(w.days ?? [])].filter((d) => d >= 0 && d <= 6).sort((a, b) => a - b);
  const start = w.start || "00:00";
  const end = w.end || "24:00";
  let when: string;
  if (days.length === 0 || days.length === 7) when = "Every day";
  else if (days.join() === "0,6") when = "Sat and Sun";
  else if (days.length > 2 && days[days.length - 1]! - days[0]! === days.length - 1) when = `${DAY_SHORT[days[0]!]} to ${DAY_SHORT[days[days.length - 1]!]}`;
  else when = days.map((d) => DAY_SHORT[d]).join(", ");
  return `${when}, ${start} to ${end}${start > end ? " the next day" : ""}`;
}

/** A device's agent update settings in one line: "Automatic, pinned to 0.1.30, update window Mon to Fri, 01:00 to 05:00". */
export function describeUpdateSettings(p: { auto: boolean; pin_version?: string | null; window?: UpdateWindow | null }): string {
  if (!p.auto) return "Automatic updates off";
  return ["Automatic", p.pin_version ? `pinned to ${p.pin_version}` : null, p.window?.enabled ? `update window ${describeWindow(p.window)}` : "any time"].filter(Boolean).join(", ");
}

/** Day-of-week toggles (0 = Sunday). An empty selection means every day, so it is shown as all seven switched on. */
export function DayPicker({ value, onChange, disabled }: { value: number[] | null | undefined; onChange: (days: number[]) => void; disabled?: boolean }) {
  const set = new Set((value ?? []).length ? value : [0, 1, 2, 3, 4, 5, 6]);
  return (
    <div className="inline-flex gap-1" role="group" aria-label="Days of the week">
      {DAY_SHORT.map((d, i) => {
        const on = set.has(i);
        return (
          <button
            key={d}
            type="button"
            disabled={disabled}
            aria-pressed={on}
            aria-label={DAY_NAMES[i]}
            onClick={() => {
              const next = new Set(set);
              if (on) next.delete(i);
              else next.add(i);
              // All seven, or none, is stored as the empty list the server reads as "every day".
              onChange(next.size === 7 || next.size === 0 ? [] : [...next].sort((a, b) => a - b));
            }}
            className={cx(
              "h-8 w-10 rounded-md border text-[12.5px] font-medium transition-colors",
              on ? "border-brand-600 bg-brand-600 text-white" : "border-ink-200 bg-white text-ink-600 enabled:hover:bg-ink-50",
              disabled && "opacity-70",
            )}
          >
            {d}
          </button>
        );
      })}
    </div>
  );
}

export const UPDATES_KEY = "rmm-agent-updates";

/** Releases with their rollouts, the version spread, and the devices that need attention. */
export function useUpdatesOverview(opts: { enabled?: boolean; refetchInterval?: number } = {}) {
  return useQuery({
    queryKey: [UPDATES_KEY, "overview"],
    queryFn: () => api.get<UpdatesOverview>("/rmm/agent-updates/overview"),
    staleTime: 5_000,
    enabled: opts.enabled ?? true,
    refetchInterval: opts.refetchInterval,
  });
}

/**
 * The newest published agent build that devices should get but no rollout offers yet: devices run an older agent of
 * its platform, and no rollout of it exists (a paused one counts). Builds whose rollout stopped itself are left out.
 * `behind` counts those devices. Null when there is nothing to start.
 */
export function rolloutNeeded(o: UpdatesOverview | undefined): { version: string; behind: number } | null {
  if (!o?.releases?.length || !o.versions?.length) return null;
  const newest = new Map<string, string>();
  for (const r of o.releases) {
    if (r.active && r.rollout?.state !== "halted" && (!newest.has(r.os) || cmpVersion(r.version, newest.get(r.os)!) > 0)) newest.set(r.os, r.version);
  }
  let behind = 0;
  let version: string | null = null;
  for (const v of o.versions) {
    const top = newest.get(v.os ?? "");
    if (!top || v.version === "unknown" || cmpVersion(v.version, top) >= 0) continue;
    if (o.releases.some((r) => r.os === v.os && r.version === top && r.rollout)) continue;
    behind += v.devices;
    if (!version || cmpVersion(top, version) > 0) version = top;
  }
  return behind && version ? { version, behind } : null;
}

/**
 * Published agent versions, newest first, optionally for one platform. With `skipHalted`, builds whose rollout
 * stopped itself are left out: they are never what "the newest build" means.
 */
export function publishedVersions(releases: AgentRelease[] | null | undefined, platform?: { os?: string | null; arch?: string | null }, skipHalted = false): string[] {
  const arch = platform?.os ? (platform.arch || "x86_64") : null;
  const out = new Set<string>();
  for (const r of releases ?? []) {
    if (!r.active) continue;
    if (skipHalted && r.rollout?.state === "halted") continue;
    if (platform?.os && (r.os !== platform.os || r.arch !== arch)) continue;
    out.add(r.version);
  }
  return [...out].sort((a, b) => cmpVersion(b, a));
}

/** Versions whose rollout stopped itself, to mark them where a person picks a version. */
export const haltedVersions = (releases: AgentRelease[] | null | undefined) =>
  new Set((releases ?? []).filter((r) => r.rollout?.state === "halted").map((r) => r.version));

export function InfoNote({ tone = "blue", children, className }: { tone?: "blue" | "yellow" | "red"; children: ReactNode; className?: string }) {
  const style = { blue: "border-sky-200 bg-sky-50 text-sky-900", yellow: "border-amber-200 bg-amber-50 text-amber-900", red: "border-red-200 bg-red-50 text-red-800" }[tone];
  const Icon = tone === "blue" ? Info : AlertTriangle;
  return (
    <div className={cx("flex items-start gap-2.5 rounded-lg border px-3 py-2.5 text-[13px]", style, className)}>
      <Icon className="mt-0.5 size-4 shrink-0" />
      <div className="min-w-0">{children}</div>
    </div>
  );
}

export type UpdateTargets = {
  ids: number[]; label: string;
  /** For one device: its platform (limits the versions offered) and the version it runs now. */
  os?: string | null; arch?: string | null; current?: string | null;
};

/**
 * "Update now" for one device or a selection: the newest published build, or a version picked from the published ones.
 * One device reports back in the dialog when the update could not be offered at once; a selection hands the bulk result to `onDone`.
 */
export function UpdateNowDialog({ open, onClose, targets, initialVersion, onDone }: {
  open: boolean; onClose: () => void; targets: UpdateTargets; initialVersion?: string; onDone?: (res: BulkResult | null) => void;
}) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const overview = useUpdatesOverview({ enabled: open });
  const [picked, setPicked] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<UpdateNowResult | null>(null);
  useEffect(() => {
    if (open) { setPicked(initialVersion ?? ""); setError(null); setResult(null); }
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const single = targets.ids.length === 1;
  const platform = single ? { os: targets.os, arch: targets.arch } : undefined;
  const versions = publishedVersions(overview.data?.releases, platform);
  // "Newest" is what the server sends when no version is named: it skips builds whose rollout halted itself.
  const newest = publishedVersions(overview.data?.releases, platform, true)[0];
  const halted = haltedVersions(overview.data?.releases);
  // A preselected version that is no longer published falls back to the newest build.
  const version = versions.includes(picked) ? picked : "";
  const target = version || newest;
  const older = single && !!target && !!targets.current && cmpVersion(target, targets.current) < 0;
  const same = single && !!target && target === targets.current;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (single) {
        const res = await api.post<UpdateNowResult>(`/rmm/devices/${targets.ids[0]}/update-agent`, version ? { version } : {});
        invalidate("rmm-", "list");
        onDone?.(null);
        if (res.offered) {
          toast(`Update to ${res.target_version ?? target} offered to ${targets.label}`);
          onClose();
        } else {
          setResult(res);
        }
      } else {
        const res = await bulkAction(targets.ids, "update_agent", version ? { version } : {});
        invalidate("rmm-", "list");
        onDone?.(res);
        onClose();
      }
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  if (result) {
    return (
      <Modal open={open} onClose={onClose} size="sm" title="Update agent" footer={<Button variant="primary" onClick={onClose}>Close</Button>}>
        <InfoNote>
          <p className="font-medium">{result.requested ? `The update to ${result.target_version ?? target} is requested, but it was not offered yet.` : "Nothing was changed."}</p>
          <p className="mt-0.5">{reasonSentence(result.reason) || "The device gets it at its next check."}</p>
        </InfoNote>
      </Modal>
    );
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title="Update agent"
      description={`Target: ${targets.label}`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={AgentUpdateIcon} type="submit" form="update-agent-form" loading={busy} disabled={!newest}>Update now</Button>
        </>
      }
    >
      <form id="update-agent-form" onSubmit={submit} className="space-y-3.5">
        <p className="text-[13px] text-ink-600">
          Update now ignores the policy's agent update settings: automatic updates, the update window, and a pinned version.
          {single ? " An offline device gets the update when it reconnects." : " Offline devices get the update when they reconnect."}
        </p>
        {overview.error ? <ErrorNote error={overview.error} /> : overview.isLoading ? <p className="text-[13px] text-ink-500">Loading published builds…</p> : !newest ? (
          <InfoNote tone="yellow">No agent build is published{single && targets.os ? ` for ${platformLabel(targets.os, targets.arch || "x86_64")}` : ""} yet. An administrator uploads builds under Administration › Agent updates.</InfoNote>
        ) : (
          <Field label="Version" hint={single && targets.current ? `This device runs ${targets.current}.` : undefined}>
            <Select value={version} onChange={(e) => setPicked(e.target.value)}>
              <option value="">Newest published build ({newest})</option>
              {versions.map((v) => <option key={v} value={v}>{v}{halted.has(v) ? " (rollout halted)" : ""}</option>)}
            </Select>
          </Field>
        )}
        {older && <InfoNote tone="yellow">{target} is older than the version this device runs. The agent will be moved back to it.</InfoNote>}
        {same && <InfoNote>This device already runs {target}, so nothing will change.</InfoNote>}
        {!single && version && <p className="text-xs text-ink-500">Devices that run a newer version are moved back to {version}. Devices whose platform has no {version} build are reported as failed.</p>}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

/** The device grid's bulk "Update agent": a menu item plus the dialog it opens. */
export function useBulkUpdateAgent(targets: { ids: number[]; label: string }, onDone: (res: BulkResult) => void): { item: MenuItem; dialog: ReactNode } {
  const [open, setOpen] = useState(false);
  return {
    item: { label: "Update agent…", icon: AgentUpdateIcon, onSelect: () => setOpen(true) },
    dialog: <UpdateNowDialog open={open} onClose={() => setOpen(false)} targets={targets} onDone={(res) => { if (res) onDone(res); }} />,
  };
}
