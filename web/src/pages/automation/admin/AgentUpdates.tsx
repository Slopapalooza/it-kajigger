// Agent updates: which versions the fleet runs, the published builds with their rollouts, and the devices whose update failed.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, ChevronsUp, CirclePause, CirclePlay, CircleStop, PackageOpen, Pin, Rocket, Settings2, Trash2, Upload, type LucideIcon } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Pager } from "@/components/table";
import { Badge, Button, Card, cx, Drawer, EmptyState, ErrorNote, HelpTip, Input, Loading, PageHeader, Select, Tabs, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCan, useInvalidate, useIsAdmin, useScope } from "@/lib/scope";
import {
  AgentUpdateIcon, attemptStatusLabel, AttemptStatusBadge, cmpVersion, deviceUpdateStatus, InfoNote, NextTry, pilotRing, platformLabel, reasonSentence, retryIsDue, sourceLabel, UpdateNowDialog,
  UPDATES_KEY, useAgentUpdateSettings, useUpdatesOverview, type AgentRelease, type AgentUpdateSettings, type Attempt, type AttemptStatus, type AutoRollout, type DeviceOnVersion, type Rollout, type VersionCount,
} from "@/pages/rmm/agentUpdates";
import { Ago, Chips, dash, DeviceWithClient } from "@/pages/rmm/parts";
import { RowMenu, Segmented } from "../shared";
import { RolloutDialog, UploadBuildDialog, type BuildFile } from "./AgentUpdateDialogs";
import { bundledVersion, useBuildBundle } from "./buildBundle";

const th = "px-3 py-2 font-semibold";
/** Columns that only fit beside the rest on wide screens. */
const wide = "hidden min-[1700px]:table-cell";

/** A halt reason as a sentence. Rollouts halted by older servers say "2 device(s)"; show proper plurals. */
function haltReason(reason: string | null | undefined): string {
  return reasonSentence((reason ?? "").replace(/\b1 device\(s\)/g, "1 device").replace(/device\(s\)/g, "devices"));
}
const headRow = "border-b border-ink-100 bg-ink-50/60 text-left text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase";

// ---------------------------------------------------------------- version spread

type SpreadKind = "newest" | "behind" | "ahead" | "unknown" | "unpublished";
const spreadStyle: Record<SpreadKind, { bar: string; label: string | null; tone: "green" | "yellow" | "blue" | "gray" }> = {
  newest: { bar: "bg-emerald-500", label: "Newest build", tone: "green" },
  behind: { bar: "bg-amber-400", label: "Behind", tone: "yellow" },
  ahead: { bar: "bg-sky-500", label: "Newer than any published build", tone: "blue" },
  unknown: { bar: "bg-ink-300", label: "Never reported a version", tone: "gray" },
  unpublished: { bar: "bg-ink-300", label: "No build published for this platform", tone: "gray" },
};

function VersionSpread({ versions, releases, devices, onOpen }: { versions: VersionCount[]; releases: AgentRelease[]; devices: number; onOpen: (o: Opened) => void }) {
  const scope = useScope();
  const rows = useMemo(() => {
    const newest = new Map<string, string>();
    for (const r of releases) {
      // A build whose rollout stopped itself is not what devices should be on.
      if (r.active && r.rollout?.state !== "halted" && (!newest.has(r.os) || cmpVersion(r.version, newest.get(r.os)!) > 0)) newest.set(r.os, r.version);
    }
    const manyPlatforms = new Set(versions.map((v) => v.os ?? "")).size > 1;
    return versions
      .map((v) => {
        const top = newest.get(v.os ?? "");
        const kind: SpreadKind = v.version === "unknown" ? "unknown" : !top ? "unpublished" : v.version === top ? "newest" : cmpVersion(v.version, top) > 0 ? "ahead" : "behind";
        return { ...v, kind, top, name: v.version === "unknown" ? "Unknown" : v.version, platform: manyPlatforms ? platformLabel(v.os) : null };
      })
      .sort((a, b) => cmpVersion(b.version, a.version) || (a.os ?? "").localeCompare(b.os ?? ""));
  }, [versions, releases]);

  const total = rows.reduce((n, r) => n + r.devices, 0);
  const behind = rows.filter((r) => r.kind === "behind").reduce((n, r) => n + r.devices, 0);
  const published = releases.some((r) => r.active);

  return (
    <Card title="Versions in use" className="mb-4">
      {total === 0 ? (
        <p className="text-[13px] text-ink-500">No approved device has reported a version yet.</p>
      ) : (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]">
            {!published ? (
              <span className="text-ink-600">{plural(devices, "device")}. No agent build is published, so there is no newest version to compare against.</span>
            ) : behind > 0 ? (
              <>
                <AlertTriangle className="size-4 text-amber-500" />
                <span className="font-medium text-ink-900">{behind.toLocaleString()} of {plural(total, "device")} {behind === 1 ? "is" : "are"} not on the newest build.</span>
                <Button size="sm" onClick={() => onOpen("behind")}>{scope.client ? `Show those of ${scope.client.name}` : behind === 1 ? "Show the device" : `Show the ${behind.toLocaleString()} devices`}</Button>
              </>
            ) : (
              <>
                <CheckCircle2 className="size-4 text-emerald-500" />
                <span className="font-medium text-ink-900">Every device that reported a version runs the newest build for its platform.</span>
              </>
            )}
          </div>
          <div className="flex h-2.5 gap-0.5 overflow-hidden rounded-full" role="img" aria-label="Share of devices on each agent version">
            {rows.map((r) => (
              <Tooltip key={`${r.version}/${r.os}`} content={`${r.name}${r.platform ? ` (${r.platform})` : ""}: ${plural(r.devices, "device")}`}>
                {/* For the mouse only: the list below has the same rows as buttons. */}
                <div className={cx("cursor-pointer", spreadStyle[r.kind].bar)} style={{ width: `${(r.devices / total) * 100}%`, minWidth: 4 }} onClick={() => onOpen({ version: r.version, os: r.os })} />
              </Tooltip>
            ))}
          </div>
          <ul className="-mx-2 mt-2 grid gap-x-4 sm:grid-cols-2 xl:grid-cols-3">
            {rows.map((r) => (
              <li key={`${r.version}/${r.os}`}>
                <button
                  type="button"
                  onClick={() => onOpen({ version: r.version, os: r.os })}
                  className="flex w-full cursor-pointer flex-wrap items-center gap-x-2 gap-y-0.5 rounded-md px-2 py-1 text-left text-[13px] hover:bg-ink-50"
                >
                  <span className={cx("size-2.5 shrink-0 rounded-sm", spreadStyle[r.kind].bar)} />
                  {/* Brand-colored like a link: the row opens the devices on this version. */}
                  <span className={cx("font-medium text-brand-700", r.version !== "unknown" && "font-mono text-[12.5px]")}>{r.name}</span>
                  {r.platform && <span className="text-ink-500">{r.platform}</span>}
                  <span className="text-ink-600 tabular-nums">{plural(r.devices, "device")} · {r.online.toLocaleString()} online</span>
                  {r.kind !== "newest" && spreadStyle[r.kind].label && (
                    <Tooltip content={r.kind === "behind" ? `The newest build for this platform is ${r.top}` : spreadStyle[r.kind].label}>
                      <span><Badge tone={spreadStyle[r.kind].tone}>{r.kind === "behind" ? "Behind" : r.kind === "ahead" ? "Unpublished build" : r.kind === "unknown" ? "Unknown" : "No build"}</Badge></span>
                    </Tooltip>
                  )}
                  {r.kind === "newest" && <Badge tone="green">Newest</Badge>}
                </button>
              </li>
            ))}
          </ul>
        </>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- releases

function RolloutState({ rollout, supersededBy, pauses }: { rollout: Rollout | null; supersededBy: string | null; pauses: boolean }) {
  const sub = (children: ReactNode, className = "text-ink-500") => <div className={cx("mt-1 max-w-56 text-[12px] leading-snug whitespace-normal", className)}>{children}</div>;
  if (supersededBy) {
    // A newer build reaches every device: this one's rollout, if any, offers nothing any more.
    return (
      <div>
        <Badge tone="gray">Superseded</Badge>
        {sub(<>Every device is offered <span className="font-mono">{supersededBy}</span> instead.</>)}
      </div>
    );
  }
  if (!rollout) return <Badge tone="gray">Not rolling out</Badge>;
  const stage = rollout.stage === "all" ? "Everyone" : `Pilot (${pilotRing(rollout)})`;
  const during = rollout.stage === "all" ? "the rollout to everyone" : `the pilot (${pilotRing(rollout)})`;
  if (rollout.state === "halted") {
    return (
      <div>
        <Badge tone="red" dot>Halted</Badge>
        {sub(<>{haltReason(rollout.halted_reason) || "The failure limit was reached."} Stopped during {during}.</>, "font-medium text-red-700")}
      </div>
    );
  }
  if (rollout.state === "paused") {
    return (
      <div>
        <Badge tone="yellow" dot>Paused</Badge>
        {sub(<>Paused during {during}. Nobody is offered it until you resume.</>)}
      </div>
    );
  }
  const ownLimit = pauses && rollout.max_failures != null ? ` · pauses after ${plural(rollout.max_failures, "failed device")}` : "";
  return (
    <div>
      <Badge tone={rollout.stage === "all" ? "green" : "blue"} dot className="max-w-64"><span className="truncate" title={stage}>{stage}</span></Badge>
      {sub(
        rollout.stage === "all"
          ? <>Since <Ago ts={rollout.promoted_at ?? rollout.started_at} />{ownLimit}</>
          : <>Started <Ago ts={rollout.started_at} />{rollout.auto_promote_hours ? ` · promotes itself after ${rollout.auto_promote_hours} h${pauses ? " without failed installs" : ""}` : ""}{ownLimit}</>,
      )}
    </div>
  );
}

/** Whether a failure is one that a rollout which pauses after failures leaves out. */
const leftOut = (a: Attempt, pauses: boolean) => pauses && a.never_downloaded && a.source === "rollout";

function Progress({ r, pauses }: { r: AgentRelease; pauses: boolean }) {
  const cells: [string, number, string][] = [
    ["Offered", r.offered, "text-ink-900"], ["Updating", r.started, "text-ink-900"], ["Succeeded", r.succeeded, "text-emerald-700"],
    ["Failed", r.failed, "text-red-700"], ["Rolled back", r.rolled_back, "text-red-700"],
  ];
  if (cells.every(([, n]) => !n)) return <span className="text-[12.5px] text-ink-400">No attempts yet</span>;
  return (
    <>
      <div className="flex gap-2">
        {cells.map(([label, n, color]) => (
          <div key={label} className="text-center">
            <div className={cx("text-[13.5px] leading-tight font-semibold tabular-nums", n ? color : "text-ink-300")}>{n}</div>
            <div className="text-[10.5px] whitespace-nowrap text-ink-500">{label}</div>
          </div>
        ))}
      </div>
      {pauses && r.never_downloaded > 0 && r.rollout && !r.superseded_by && (
        <p className="mt-1 max-w-64 text-[12px] leading-snug text-ink-500">
          {r.never_downloaded} could not download it and {r.never_downloaded === 1 ? "does" : "do"} not count toward the pause.
        </p>
      )}
    </>
  );
}

type Run = (fn: () => Promise<unknown>, done: string, ask?: { title: string; message: ReactNode; confirmLabel: string; danger?: boolean }) => Promise<void>;

function ReleaseActions({ r, tray, run, onRollout }: { r: AgentRelease; tray: BuildFile | undefined; run: Run; onRollout: () => void }) {
  const ro = r.rollout;
  const name = `agent ${r.version}`;
  const post = (action: string) => () => api.post(`/rmm/agent-rollouts/${ro!.id}/${action}`);
  const promote = () => void run(post("promote"), `Agent ${r.version} is now offered to every device`, {
    title: `Promote ${name} to everyone?`,
    message: `Every ${platformLabel(r.os, r.arch)} device whose policy allows automatic updates is offered ${r.version}, each inside its update window.${ro?.state !== "active" ? " The rollout stays " + ro?.state + " until you resume it." : ""}`,
    confirmLabel: "Promote to everyone",
  });
  const pause = () => void run(post("pause"), `Rollout of ${name} paused`);
  const resume = () => void run(post("resume"), `Rollout of ${name} resumed`, ro?.state === "halted" ? {
    title: `Resume the rollout of ${name}?`,
    message: <>The rollout halted itself: {haltReason(ro.halted_reason) || "too many devices failed."} Resuming offers {r.version} again, also to the devices that failed, without waiting for their retry time, and counts failed devices from zero. Check why they failed first.</>,
    confirmLabel: "Resume rollout",
  } : undefined);
  const stop = () => void run(() => api.del(`/rmm/agent-rollouts/${ro!.id}`), `Rollout of ${name} stopped`, {
    title: `Stop rolling out ${name}?`,
    message: `No more devices are offered ${r.version} automatically. Devices that already updated stay on ${r.version}; nothing is rolled back. The build stays published for new installs, pinned versions, and Update now.`,
    confirmLabel: "Stop rolling out", danger: true,
  });
  const removeBuild = () => void run(() => api.del(`/rmm/agent-releases/${r.id}`), `Agent build ${r.version} deleted`, {
    title: `Delete agent build ${r.version}?`,
    message: (
      <>
        The file is removed from the server{ro ? " and its rollout ends" : ""}. Devices that already run {r.version} stay on it.
        {r.devices_on > 0 ? ` ${plural(r.devices_on, "device")} ${r.devices_on === 1 ? "runs" : "run"} it now.` : ""} Installers download the newest build that remains, and a policy that pins {r.version} can no longer move devices to it.
      </>
    ),
    confirmLabel: "Delete build", danger: true,
  });
  const removeTray = () => void run(() => api.del(`/rmm/agent-releases/${tray!.id}`), `Tray build ${r.version} deleted`, {
    title: `Delete tray build ${r.version}?`,
    message: `Agents that update to ${r.version} afterwards keep the tray helper they already have.`,
    confirmLabel: "Delete tray build", danger: true,
  });

  let primary: { label: string; icon: LucideIcon; onClick: () => void } | null = null;
  const items: MenuItem[] = [];
  if (r.superseded_by) {
    // Nothing to start, pause, or promote: a newer build already reaches every device.
  } else if (!ro) {
    primary = { label: "Start rollout", icon: Rocket, onClick: onRollout };
  } else if (ro.state !== "active") {
    primary = { label: "Resume", icon: CirclePlay, onClick: resume };
    if (ro.stage === "pilot") items.push({ label: "Promote to everyone", icon: ChevronsUp, onSelect: promote });
  } else if (ro.stage === "pilot") {
    primary = { label: "Promote", icon: ChevronsUp, onClick: promote };
    items.push({ label: "Pause", icon: CirclePause, onSelect: pause });
  } else {
    primary = { label: "Pause", icon: CirclePause, onClick: pause };
  }
  if (ro) {
    if (!r.superseded_by) items.push({ label: "Change rollout settings…", icon: Settings2, onSelect: onRollout });
    items.push({ label: "Stop rolling out", icon: CircleStop, danger: true, onSelect: stop });
  }
  if (items.length) items.push("separator");
  if (tray) items.push({ label: "Delete tray build", icon: Trash2, danger: true, onSelect: removeTray });
  items.push({ label: "Delete build", icon: Trash2, danger: true, onSelect: removeBuild });

  return (
    <span className="inline-flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
      {primary && <Button size="sm" icon={primary.icon} title={primary.label === "Promote" ? "Promote to everyone" : undefined} onClick={primary.onClick}>{primary.label}</Button>}
      <RowMenu label={`More actions for ${name}`} items={items} />
    </span>
  );
}

function ReleasesTable({ releases, builds, isAdmin, pauses, run, onOpen, onRollout }: {
  releases: AgentRelease[]; builds: BuildFile[]; isAdmin: boolean; pauses: boolean; run: Run; onOpen: (r: AgentRelease) => void; onRollout: (r: AgentRelease) => void;
}) {
  const newest = new Map<string, string>();
  for (const r of releases) {
    const key = `${r.os}/${r.arch}`;
    if (r.active && r.rollout?.state !== "halted" && (!newest.has(key) || cmpVersion(r.version, newest.get(key)!) > 0)) newest.set(key, r.version);
  }
  // Older builds that no device runs and no rollout still offers wait behind "Show older builds".
  const [all, setAll] = useState(false);
  const relevant = (r: AgentRelease, i: number) => i < 3 || r.devices_on > 0 || (!!r.rollout && !r.superseded_by);
  const recent = releases.filter(relevant);
  const shown = all ? releases : recent;
  const hidden = releases.length - recent.length;
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-[13.5px]">
        <thead>
          <tr className={headRow}>
            <th className={cx(th, "pl-4")}>Version</th><th className={cx(th, wide)}>Platform</th><th className={cx(th, wide)}>Published</th><th className={cx(th, "hidden xl:table-cell")}>Tray build</th>
            <th className={cx(th, "hidden text-right xl:table-cell")}>Devices</th><th className={th}><span className="inline-flex items-center gap-1">Rollout<HelpTip>A rollout offers a build to a pilot ring of devices first, then to everyone after you promote it. Update settings say whether failed devices pause it. A rollout that paused itself is halted until you resume it.</HelpTip></span></th><th className={cx(th, "max-sm:hidden")}>Progress</th>{isAdmin && <th className={cx(th, "w-px")} />}
          </tr>
        </thead>
        <tbody>
          {shown.map((r) => (
            <tr
              key={r.id}
              tabIndex={0}
              aria-label={`Show the devices on agent ${r.version}`}
              onClick={() => onOpen(r)}
              onKeyDown={(e) => { if (e.key === "Enter") onOpen(r); }}
              className="cursor-pointer border-b border-ink-100 align-top last:border-0 hover:bg-ink-50/70"
            >
              <td className="px-3 py-3 pl-4 whitespace-nowrap">
                {/* Brand-colored like a link: the row opens what happened on each device. */}
                <span className="font-mono text-[13px] font-semibold text-brand-700">{r.version}</span>
                {newest.get(`${r.os}/${r.arch}`) === r.version && <Badge tone="green" className="ml-2">Newest</Badge>}
                {!r.active && <Badge className="ml-2">Inactive</Badge>}
                <div className="mt-0.5 text-[12px] text-ink-500 min-[1700px]:hidden">{platformLabel(r.os, r.arch)} · <Ago ts={r.created_at} /></div>
              </td>
              <td className={cx("px-3 py-3 whitespace-nowrap text-ink-700", wide)}>{platformLabel(r.os, r.arch)}</td>
              <td className={cx("px-3 py-3 text-ink-600", wide)}><Ago ts={r.created_at} /></td>
              <td className="hidden px-3 py-3 whitespace-nowrap xl:table-cell">
                {r.has_tray ? (
                  <span className="inline-flex items-center gap-1.5 text-ink-700"><CheckCircle2 className="size-4 text-emerald-500" />Included</span>
                ) : (
                  <Tooltip content={`No tray build of ${r.version} is published. Agents that update to it keep their old tray helper.`}>
                    <span className="inline-flex items-center gap-1.5 font-medium text-amber-700"><AlertTriangle className="size-4" />Missing</span>
                  </Tooltip>
                )}
              </td>
              <td className="hidden px-3 py-3 text-right tabular-nums xl:table-cell">{r.devices_on ? r.devices_on.toLocaleString() : <span className="text-ink-300">0</span>}</td>
              <td className="px-3 py-3 whitespace-nowrap"><RolloutState rollout={r.rollout} supersededBy={r.superseded_by} pauses={pauses} /></td>
              <td className="px-3 py-3 max-sm:hidden"><Progress r={r} pauses={pauses} /></td>
              {isAdmin && (
                <td className="px-3 py-3 text-right whitespace-nowrap">
                  <ReleaseActions r={r} tray={builds.find((b) => b.component === "tray" && b.version === r.version && b.os === r.os && b.arch === r.arch)} run={run} onRollout={() => onRollout(r)} />
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
      {hidden > 0 && (
        <div className="border-t border-ink-100 px-4 py-2 text-center">
          <Button size="sm" variant="ghost" onClick={() => setAll(!all)}>{all ? "Hide older builds" : `Show ${plural(hidden, "older build")}`}</Button>
        </div>
      )}
    </div>
  );
}

/** Tray builds whose agent build is not uploaded yet: the normal state between the two uploads of a new version. */
function WaitingTrayBuilds({ trays, isAdmin, run }: { trays: BuildFile[]; isAdmin: boolean; run: Run }) {
  if (!trays.length) return null;
  return (
    <div className="border-t border-ink-100 bg-ink-50/50 px-4 py-2.5 text-[13px] text-ink-600">
      <span className="font-medium text-ink-800">Tray builds waiting for their agent build:</span>
      <ul className="mt-1 flex flex-wrap gap-x-4 gap-y-1">
        {trays.map((t) => (
          <li key={t.id} className="inline-flex items-center gap-1.5">
            <span className="font-mono text-[12.5px] text-ink-900">{t.version}</span>
            <span>{platformLabel(t.os, t.arch)}</span>
            {isAdmin && (
              <Button
                size="sm"
                variant="ghost"
                icon={Trash2}
                aria-label={`Delete tray build ${t.version}`}
                onClick={() => void run(() => api.del(`/rmm/agent-releases/${t.id}`), `Tray build ${t.version} deleted`, {
                  title: `Delete tray build ${t.version}?`, message: "The file is removed from the server. No agent build of this version is published, so no device is affected.", confirmLabel: "Delete tray build", danger: true,
                })}
              />
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

function HowItWorks() {
  const way = (icon: LucideIcon, title: string, text: ReactNode) => {
    const Icon = icon;
    return (
      <li className="flex gap-3">
        <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-brand-50 text-brand-700"><Icon className="size-4" /></span>
        <div className="min-w-0">
          <div className="text-sm font-semibold text-ink-900">{title}</div>
          <p className="mt-0.5 text-[13px] leading-relaxed text-ink-600">{text}</p>
        </div>
      </li>
    );
  };
  return (
    <div className="border-t border-ink-100 px-4 py-4">
      <p className="mb-3 text-[13px] text-ink-600">Installed devices change version only in these ways. New installs get the newest build.</p>
      <ul className="grid gap-5 md:grid-cols-3">
        {way(Rocket, "A rollout", "Offers a build to a pilot ring, then to everyone. Can pause itself when devices fail.")}
        {way(Pin, "A pinned version", "Keeps a policy's devices on one version. Set under Policies, Agent updates.")}
        {way(AgentUpdateIcon, "Update now", "Moves chosen devices to a build right away, ignoring the policy and update window.")}
      </ul>
    </div>
  );
}

// ---------------------------------------------------------------- attempts

const STATUS_FILTERS: AttemptStatus[] = ["offered", "started", "succeeded", "failed", "rolled_back"];

/** A device to move with Update now: from a failed attempt or from the devices on a build. */
type UpdateTarget = { id: number; name: string; current: string | null; version?: string };

/** What the drawer shows: a published build, a version some devices run (its build may be deleted), or every device behind. */
type Opened = { release: number } | { version: string; os: string | null } | "behind";

/** Which devices a list holds, as GET /rmm/agent-updates/devices takes it. */
type DeviceFilter = { version: string; os?: string; arch?: string } | { behind: true };

/** The devices on a version, or on any version behind the newest build: online first, with what the server intends for each. */
function DevicesOnVersions({ filter, onUpdate }: { filter: DeviceFilter; onUpdate?: (t: UpdateTarget) => void }) {
  const scope = useScope();
  const [page, setPage] = useState(0);
  const mixed = "behind" in filter;
  const query = { ...filter, limit: DEVICES_PAGE, offset: page * DEVICES_PAGE, ...scope.query };
  const { data, error, isLoading } = useQuery({
    queryKey: [UPDATES_KEY, "devices", query],
    queryFn: () => api.get<List<DeviceOnVersion>>("/rmm/agent-updates/devices", query),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  });
  const rows = data?.items ?? [];
  if (error) return <ErrorNote error={error} />;
  if (isLoading) return <Loading />;
  if (rows.length === 0) {
    return (
      <EmptyState icon={CheckCircle2} title={mixed ? "No device is behind" : filter.version === "unknown" ? "Every device has reported a version" : `No device runs ${filter.version}`}>
        {mixed
          ? `${scope.client ? `Every device of ${scope.client.name}` : "Every device"} that reported a version runs the newest build for its platform.`
          : scope.client ? `This list shows the devices of ${scope.client.name} only.` : filter.version === "unknown" ? undefined : "Devices appear here while they report this version."}
      </EmptyState>
    );
  }
  return (
    <div className="overflow-x-auto rounded-lg border border-ink-200">
      <table className="w-full border-collapse text-[13px]">
        <thead>
          <tr className={headRow}>
            <th className={th}>Device</th><th className={th}>Client</th>{mixed && <th className={th}>Version</th>}<th className={th}>Last seen</th><th className={th}>Agent update</th>{onUpdate && <th className={th} />}
          </tr>
        </thead>
        <tbody>
          {rows.map((d) => {
            const st = deviceUpdateStatus(d.agent_update);
            // Update now only where there is a newer build to move to.
            const newest = d.agent_update?.newest_version;
            const behind = !!newest && cmpVersion(d.agent_version ?? "", newest) < 0;
            return (
              <tr key={d.id} className="border-b border-ink-100 align-top last:border-0">
                <td className="max-w-56 px-3 py-2.5"><DeviceWithClient id={d.id} clientId={d.client_id} name={d.name} online={d.online} /></td>
                <td className="px-3 py-2.5 whitespace-nowrap text-ink-700">{d.client_name ?? dash}</td>
                {mixed && <td className="px-3 py-2.5 font-mono text-[12.5px] whitespace-nowrap">{d.agent_version ?? dash}</td>}
                <td className="px-3 py-2.5 whitespace-nowrap text-ink-700">{d.online ? "Online now" : d.last_seen_at ? <Ago ts={d.last_seen_at} /> : dash}</td>
                <td className="max-w-96 min-w-48 px-3 py-2.5">
                  <Badge tone={st.tone}>{st.label}</Badge>
                  {st.detail && <p className={cx("mt-1 text-[12.5px] leading-snug", st.tone === "red" ? "text-red-700" : "text-ink-600")}>{st.detail}</p>}
                </td>
                {onUpdate && (
                  <td className="px-3 py-2.5 text-right">
                    {behind && <Button size="sm" icon={AgentUpdateIcon} onClick={() => onUpdate({ id: d.id, name: d.name, current: d.agent_version })}>Update now</Button>}
                  </td>
                )}
              </tr>
            );
          })}
        </tbody>
      </table>
      <Pager page={page} pageSize={DEVICES_PAGE} total={data?.total ?? 0} setPage={setPage} />
    </div>
  );
}

const DEVICES_PAGE = 25;

/** What happened on each device a version was offered to. `release` is its build, unless that is deleted. */
function AttemptsOfVersion({ version, release, pauses, onUpdate }: { version: string; release: AgentRelease | undefined; pauses: boolean; onUpdate?: (t: UpdateTarget) => void }) {
  const scope = useScope();
  const [status, setStatus] = useState("all");
  const query = { version, status: status === "all" ? undefined : status, limit: 500, ...scope.query };
  const { data, error, isLoading } = useQuery({
    queryKey: [UPDATES_KEY, "attempts", query],
    queryFn: () => api.get<List<Attempt>>("/rmm/agent-updates", query),
    refetchInterval: 15_000,
  });
  const rows = data?.items ?? [];
  const counts: Record<string, number | null> = release && !scope.clientId
    ? { all: release.offered + release.started + release.succeeded + release.failed + release.rolled_back, offered: release.offered, started: release.started, succeeded: release.succeeded, failed: release.failed, rolled_back: release.rolled_back }
    : {};
  const when = (label: string, ts: string | null) => ts && <div className="whitespace-nowrap"><span className="text-ink-500">{label}</span> <Ago ts={ts} /></div>;

  return (
    <>
      <div className="mb-3">
        <Chips
          value={status}
          onChange={setStatus}
          options={[
            { id: "all", label: "All", count: counts.all },
            ...STATUS_FILTERS.map((s) => ({ id: s, label: attemptStatusLabel[s], count: counts[s], tone: s === "failed" || s === "rolled_back" ? "red" as const : undefined })),
          ]}
        />
      </div>
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : rows.length === 0 ? (
        <EmptyState icon={AgentUpdateIcon} title={status === "all" ? "No device has been offered this version yet" : "No attempts in this state"}>
          {status === "all" ? "Attempts appear when a rollout, a pinned version, or Update now offers this version to a device." : "Choose another state to see the other attempts."}
        </EmptyState>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-ink-200">
          <table className="w-full border-collapse text-[13px]">
            <thead>
              <tr className={headRow}>
                <th className={th}>Device</th><th className={th}>Client</th><th className={th}>From</th><th className={th}>Source</th><th className={th}>Status</th>
                <th className={th}>Reason</th><th className={cx(th, "text-right")}>Offers</th><th className={cx(th, "text-right")}>Failures</th><th className={th}>Times</th>{onUpdate && <th className={th} />}
              </tr>
            </thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.id} className="border-b border-ink-100 align-top last:border-0">
                  <td className="max-w-56 px-3 py-2.5"><DeviceWithClient id={a.device_id} clientId={a.client_id} name={a.device_name} online={a.online} /></td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-ink-700">{a.client_name ?? dash}</td>
                  <td className="px-3 py-2.5 font-mono text-[12.5px] whitespace-nowrap">{a.from_version ?? dash}</td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-ink-700">{sourceLabel[a.source] ?? a.source}</td>
                  <td className="px-3 py-2.5"><AttemptStatusBadge status={a.status} /></td>
                  <td className={cx("max-w-72 min-w-40 px-3 py-2.5", (a.status === "failed" || a.status === "rolled_back") && !a.moved_on ? "text-red-700" : "text-ink-600")}>
                    {reasonSentence(a.reason) || dash}
                    {a.moved_on && <p className="mt-0.5 text-[12px] font-medium text-emerald-700">Now runs <span className="font-mono">{a.agent_version}</span>.</p>}
                    {leftOut(a, pauses) && <p className="mt-0.5 text-[12px] text-ink-500">Could not download it, so it does not count toward the pause.</p>}
                  </td>
                  <td className="px-3 py-2.5 text-right tabular-nums">{a.offers}</td>
                  <td className={cx("px-3 py-2.5 text-right tabular-nums", a.failures > 0 && "font-semibold text-red-700")}>{a.failures}</td>
                  <td className="px-3 py-2.5 text-[12.5px] text-ink-700">
                    {when("Offered", a.offered_at)}{when("Started", a.started_at)}{when("Finished", a.finished_at)}
                    {a.status !== "succeeded" && a.next_offer_at && when(retryIsDue(a.next_offer_at) ? "Retry was due" : "Next try", a.next_offer_at)}
                  </td>
                  {onUpdate && (
                    <td className="px-3 py-2.5 text-right">
                      {(a.status === "failed" || a.status === "rolled_back") && !a.moved_on && (
                        <Button size="sm" icon={AgentUpdateIcon} onClick={() => onUpdate({ id: a.device_id, name: a.device_name, current: a.agent_version, version: a.version })}>Update now</Button>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
          {data && data.total > rows.length && <p className="border-t border-ink-100 px-3 py-2 text-[12.5px] text-ink-500">Showing the latest {rows.length} of {data.total.toLocaleString()} attempts.</p>}
        </div>
      )}
    </>
  );
}

/** The devices on a build or version, with what happened where it was offered; or every device behind the newest build. */
function DevicesDrawer({ opened, releases, versions, pauses, onClose, onUpdate }: {
  opened: Opened | null; releases: AgentRelease[]; versions: VersionCount[]; pauses: boolean; onClose: () => void; onUpdate?: (t: UpdateTarget) => void;
}) {
  const scope = useScope();
  const [tab, setTab] = useState("devices");
  const only = scope.client ? ` · devices of ${scope.client.name} only` : "";
  const drawer = (title: string, subtitle: ReactNode, body: ReactNode) => (
    <Drawer open={!!opened} onClose={() => { onClose(); setTab("devices"); }} width="max-w-6xl" title={title} subtitle={subtitle}>{body}</Drawer>
  );
  if (opened === "behind") return drawer("Devices behind", <>Not on the newest build for their platform{only}</>, <DevicesOnVersions filter={{ behind: true }} onUpdate={onUpdate} />);

  let release: AgentRelease | undefined;
  let filter: { version: string; os?: string; arch?: string } | undefined;
  let count = 0;
  if (opened && "release" in opened) {
    release = releases.find((r) => r.id === opened.release);
    if (release) filter = { version: release.version, os: release.os, arch: release.arch };
    count = release?.devices_on ?? 0;
  } else if (opened) {
    // A version some devices run, on every architecture. Its build gives the attempt counts while it is published.
    release = releases.find((r) => r.version === opened.version && r.os === opened.os);
    filter = { version: opened.version, os: opened.os ?? undefined };
    count = versions.find((v) => v.version === opened.version && v.os === opened.os)?.devices ?? 0;
  }
  if (!filter) return drawer("", undefined, opened && <EmptyState icon={PackageOpen} title="This build has been deleted" />);
  const key = `${filter.version}/${filter.os}/${filter.arch}`;
  const devices = <DevicesOnVersions key={key} filter={filter} onUpdate={onUpdate} />;
  if (filter.version === "unknown") return drawer("Devices that never reported a version", <>{platformLabel(filter.os)}{only}</>, devices);
  const attempts = release ? release.offered + release.started + release.succeeded + release.failed + release.rolled_back : null;
  return drawer(
    `Agent ${filter.version}`,
    <>{platformLabel(filter.os, filter.arch)}{!release && " · its build is no longer on this server"}{only}</>,
    <>
      <Tabs
        value={tab}
        onChange={setTab}
        tabs={[
          { id: "devices", label: "Devices on this version", count: scope.clientId ? null : count },
          { id: "attempts", label: "Update attempts", count: scope.clientId ? null : attempts },
        ]}
      />
      {tab === "devices" ? devices : <AttemptsOfVersion key={key} version={filter.version} release={release} pauses={pauses} onUpdate={onUpdate} />}
    </>,
  );
}

function Attention({ items: all, pauses, onRetry }: { items: Attempt[]; pauses: boolean; onRetry?: (t: UpdateTarget) => void }) {
  // One row per device: its newest failed attempt, with the versions that failed before it.
  const { items, older } = useMemo(() => {
    const byDevice = new Map<number, Attempt[]>();
    for (const a of all) byDevice.set(a.device_id, [...(byDevice.get(a.device_id) ?? []), a]);
    const items: Attempt[] = [];
    const older = new Map<number, string[]>();
    for (const list of byDevice.values()) {
      list.sort((x, y) => cmpVersion(y.version, x.version) || (y.finished_at ?? y.offered_at ?? "").localeCompare(x.finished_at ?? x.offered_at ?? ""));
      items.push(list[0]!);
      if (list.length > 1) older.set(list[0]!.id, [...new Set(list.slice(1).map((a) => a.version))]);
    }
    return { items, older };
  }, [all]);
  return (
    <Card
      title="Needs attention"
      pad={false}
      help="Devices whose update failed and that still run an older agent. Each device is listed once, with its most recent target version, until it runs that version or a newer one."
      actions={items.length > 0 ? <Tooltip content={plural(items.length, "device")}><span className="rounded-full bg-red-50 px-2 py-0.5 text-[12px] font-semibold text-red-700 tabular-nums">{items.length}</span></Tooltip> : undefined}
    >
      {items.length === 0 ? (
        <div className="flex items-center gap-3 px-4 py-4">
          <CheckCircle2 className="size-5 text-emerald-500" />
          <p className="text-sm font-medium text-ink-900">No failed updates</p>
        </div>
      ) : (
        <ul className="divide-y divide-ink-100">
          {items.map((a) => {
            const moved = !!a.agent_version && a.agent_version !== a.from_version && a.agent_version !== a.version;
            return (
              <li key={a.id} className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-2.5">
                <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-red-50 text-red-600"><AlertTriangle className="size-4" /></span>
                <div className="min-w-0 flex-1 basis-72">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                    <DeviceWithClient id={a.device_id} clientId={a.client_id} name={a.device_name} online={a.online} />
                    {a.client_name && <span className="hidden text-[12.5px] text-ink-500 min-[1600px]:inline">{a.client_name}</span>}
                    <AttemptStatusBadge status={a.status} />
                    <span className="text-[12.5px] text-ink-600">
                      {a.from_version ? <><span className="font-mono">{a.from_version}</span> to </> : "to "}<span className="font-mono">{a.version}</span> · {sourceLabel[a.source] ?? a.source}
                    </span>
                  </div>
                  <p className="mt-0.5 text-[12.5px] text-red-700">{reasonSentence(a.reason) || "No reason was reported."}</p>
                  <p className="mt-0.5 text-[12px] text-ink-500">
                    <Ago ts={a.finished_at ?? a.offered_at} /> · {plural(a.failures, "failure")}
                    {a.source !== "manual" && (a.failures >= 5 ? " · no more automatic tries" : a.next_offer_at ? <> · <NextTry ts={a.next_offer_at} /></> : null)}
                    {leftOut(a, pauses) && " · could not download it, so it does not count toward the pause"}
                    {moved && <> · now runs <span className="font-mono">{a.agent_version}</span></>}
                    {older.has(a.id) && <> · also failed to update to <span className="font-mono">{older.get(a.id)!.join(", ")}</span></>}
                  </p>
                </div>
                {onRetry && <Button size="sm" icon={AgentUpdateIcon} onClick={() => onRetry({ id: a.device_id, name: a.device_name, current: a.agent_version, version: a.version })}>Update now</Button>}
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- page

// ---------------------------------------------------------------- updating automatically

const AUTO_OPTIONS: { value: AutoRollout; label: string }[] = [{ value: "off", label: "Off" }, { value: "pilot", label: "Pilot first" }, { value: "all", label: "Every device" }];
const autoHelp = (auto: AutoRollout, pauses: boolean) => ({
  off: "A new agent build waits until you start its rollout. A banner says when one is waiting.",
  pilot: `A new agent build goes to 10% of devices first, then to every device after 24 hours${pauses ? ", if none of the first ones failed to install it" : ""}.`,
  all: "A new agent build goes to every device at once.",
})[auto];

type YesNo = "yes" | "no";
const YES_NO: { value: YesNo; label: string }[] = [{ value: "yes", label: "Yes" }, { value: "no", label: "No" }];

const KEEP_OPTIONS = [2, 3, 5, 10, 0];
const keepLabel = (n: number) => (n === 0 ? "Keep every build" : `Keep the newest ${n}`);

/** How many failed devices pause a rollout. Typing changes nothing until it is saved. */
function FailureLimit({ value, disabled, onSave }: { value: number; disabled: boolean; onSave: (n: number) => void }) {
  const [text, setText] = useState(String(value));
  useEffect(() => setText(String(value)), [value]);
  const n = /^\d+$/.test(text.trim()) ? Number(text.trim()) : NaN;
  const valid = n >= 1 && n <= 1000;
  return (
    <form className="flex flex-wrap items-center gap-2 text-[13px] text-ink-700" onSubmit={(e) => { e.preventDefault(); if (valid && n !== value) onSave(n); }}>
      after
      <span className="inline-block w-20"><Input type="number" min={1} max={1000} aria-label="Failed devices that pause a rollout" value={text} disabled={disabled} onChange={(e) => setText(e.target.value)} /></span>
      {n === 1 ? "failed device" : "failed devices"}
      {text !== String(value) && <Button size="sm" variant="primary" type="submit" disabled={disabled || !valid || n === value}>Save</Button>}
      {!valid && <span className="text-red-700">Enter a whole number from 1 to 1000.</span>}
    </form>
  );
}

/**
 * The "agent_updates" setting: start each new agent build's rollout without waiting for a technician, whether failed
 * devices pause a rollout, and how many builds to keep per platform before older ones are deleted. `halted` are the
 * versions whose rollout has paused itself: no change here resumes them.
 */
function AutoUpdateCard({ isAdmin, halted, onChanged }: { isAdmin: boolean; halted: string[]; onChanged: () => void }) {
  const setting = useAgentUpdateSettings();
  const { toast, confirm } = useFeedback();
  const [busy, setBusy] = useState(false);
  const value = setting.data?.auto_rollout ?? "off";
  const keep = setting.data?.keep_builds ?? 3;
  const pauses = setting.data?.pause_on_failures ?? true;
  const limit = setting.data?.max_failures ?? 2;
  const save = async (body: Partial<AgentUpdateSettings>) => {
    // Everything takes effect at once: a waiting build starts rolling out, running rollouts follow the new pause
    // setting, and builds beyond the new limit are deleted.
    if (body.auto_rollout && body.auto_rollout !== "off" && value === "off" && !(await confirm({
      title: "Update agents automatically?",
      message: `${autoHelp(body.auto_rollout, pauses)} ${pauses ? `The rollout pauses after ${plural(limit, "failed device")}.` : "Failed devices do not pause the rollout."} A build that is waiting now starts rolling out right away.`,
      confirmLabel: "Update automatically",
    }))) return;
    if (body.pause_on_failures === false && !(await confirm({
      title: "Keep rolling out when updates fail?",
      message: "The pause protects your devices from a bad agent build. Without it, every rollout goes on to all its devices, however many fail. A pilot that promotes itself does so even after failures, once at least one device has updated. Failed updates are still listed on this page.",
      confirmLabel: "Do not pause rollouts", danger: true,
    }))) return;
    if (body.keep_builds !== undefined && body.keep_builds !== 0 && (keep === 0 || body.keep_builds < keep) && !(await confirm({
      title: `Keep only the newest ${body.keep_builds} agent builds?`,
      message: "Older agent builds of each platform are deleted now, with their tray builds, unless a policy pins one, Update now asks for it, or its rollout is still in use. Devices that run a deleted build keep running it.",
      confirmLabel: "Delete older builds", danger: true,
    }))) return;
    setBusy(true);
    try {
      const res = await api.put<AgentUpdateSettings & { started: string[]; deleted: string[] }>("/rmm/agent-updates/settings", body);
      if (body.auto_rollout) {
        toast(res.started.length
          ? `Agents now update automatically. The rollout of agent ${res.started.join(" and ")} started.`
          : body.auto_rollout === "off" ? "Agents now update when you start a rollout" : "Agents now update automatically");
      } else if (body.pause_on_failures !== undefined || body.max_failures !== undefined) {
        toast(res.pause_on_failures ? `Rollouts pause after ${plural(res.max_failures, "failed device")}` : "Failed devices no longer pause a rollout");
      } else {
        toast(res.deleted.length
          ? `Deleted old agent ${res.deleted.length === 1 ? "build" : "builds"} ${res.deleted.join(", ")}`
          : res.keep_builds === 0 ? "Every agent build is kept" : `The newest ${res.keep_builds} agent builds per platform are kept`);
      }
      onChanged();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  const disabled = !isAdmin || busy || setting.isLoading;
  const label = "text-sm font-medium text-ink-900";
  return (
    <Card
      title="Update settings"
      className="mb-4"
      help="A new agent build comes with a server update or an upload. Each policy's update window and pinned version still apply, and a policy can turn agent updates off."
    >
      <div className="grid items-center gap-x-4 gap-y-3 sm:grid-cols-[9.5rem_auto_minmax(0,1fr)]">
        <span className={label}>Update automatically</span>
        <div className="justify-self-start"><Segmented<AutoRollout> label="Update agents automatically" value={value} options={AUTO_OPTIONS} onChange={(v) => void save({ auto_rollout: v })} disabled={disabled} /></div>
        <p className="min-w-0 text-[13px] text-ink-600">{autoHelp(value, pauses)}</p>
        <span className={cx(label, "border-ink-100 max-sm:border-t max-sm:pt-3")}>Pause after failures</span>
        {/* A fixed width: Save and the error wrap below instead of pushing the text beside it. */}
        <div className="flex max-w-80 flex-wrap items-center gap-x-3 gap-y-2">
          <Segmented<YesNo> label="Pause a rollout after failures" value={pauses ? "yes" : "no"} options={YES_NO} onChange={(v) => { if ((v === "yes") !== pauses) void save({ pause_on_failures: v === "yes" }); }} disabled={disabled} />
          {pauses && <FailureLimit value={limit} disabled={disabled} onSave={(n) => void save({ max_failures: n })} />}
        </div>
        <div className="min-w-0 text-[13px] text-ink-600">
          {pauses
            ? "Protects the other devices from a bad agent build: the rollout halts and raises an alert. Devices that could not download the update do not count, because nothing was installed on them. When a rollout reaches several clients, the failed devices must belong to at least two of them."
            : "A rollout goes on however many devices fail, so a bad agent build can reach every device. Failed updates are still listed below."}
          {halted.length > 0 && (
            <p className="mt-1 font-medium text-amber-700">
              Agent {halted.join(" and ")} stays halted, whatever you change here, until you resume its rollout below.
            </p>
          )}
        </div>
        <label htmlFor="keep-builds" className={cx(label, "border-ink-100 max-sm:border-t max-sm:pt-3")}>Old builds</label>
        <Select id="keep-builds" className="w-48" value={String(keep)} onChange={(e) => void save({ keep_builds: Number(e.target.value) })} disabled={disabled}>
          {KEEP_OPTIONS.map((n) => <option key={n} value={n}>{keepLabel(n)}</option>)}
        </Select>
        <p className="min-w-0 text-[13px] text-ink-600">
          {keep === 0
            ? "Every agent and tray build stays on the server."
            : "Per platform. Older agent builds are deleted with their tray builds, unless a policy pins one, Update now asks for it, or its rollout is still in use."}
        </p>
      </div>
      {!isAdmin && <p className="mt-3 text-[12px] text-ink-500">Only administrators can change these.</p>}
    </Card>
  );
}

export default function AgentUpdates() {
  const scope = useScope();
  const isAdmin = useIsAdmin();
  const canWrite = useCan("devices.manage"); // Retry sends the bulk update_agent action, which needs it
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const overview = useUpdatesOverview({ refetchInterval: 15_000 });
  const files = useQuery({ queryKey: ["list", "/rmm/agent-releases"], queryFn: () => api.get<List<BuildFile>>("/rmm/agent-releases"), refetchInterval: 60_000 });
  const pauses = useAgentUpdateSettings().data?.pause_on_failures ?? true;
  const bundle = useBuildBundle();
  const canUpload = isAdmin && !!bundle.data?.uploads_allowed;
  const bundledAgent = bundledVersion(bundle.data, "agent");
  const [uploading, setUploading] = useState(false);
  const [rolloutFor, setRolloutFor] = useState<AgentRelease | null>(null);
  const [open, setOpen] = useState<Opened | null>(null);
  const [retry, setRetry] = useState<UpdateTarget | null>(null);

  const releases = overview.data?.releases ?? [];
  const versions = overview.data?.versions ?? [];
  const builds = files.data?.items ?? [];
  const waitingTrays = builds.filter((b) => b.component === "tray" && !builds.some((a) => a.component === "agent" && a.version === b.version && a.os === b.os && a.arch === b.arch));
  const attention = (overview.data?.attention ?? []).filter((a) => !scope.clientId || a.client_id === scope.clientId);
  const refresh = () => invalidate(UPDATES_KEY, "list", "rmm-device");

  const run: Run = async (fn, done, ask) => {
    if (ask && !(await confirm(ask))) return;
    try {
      await fn();
      toast(done);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      refresh();
    }
  };

  const uploadButton = canUpload && <Button variant="primary" icon={Upload} onClick={() => setUploading(true)}>Upload build</Button>;
  const d = overview.data;
  return (
    <>
      <PageHeader
        icon={AgentUpdateIcon}
        title="Agent updates"
        subtitle={
          <>
            {bundledAgent && <span className="text-ink-500">This server comes with agent <span className="font-mono">{bundledAgent}</span></span>}
            {d && d.requested > 0 && <Badge tone="blue">{plural(d.requested, "Update now request")} waiting for the device</Badge>}
          </>
        }
        actions={uploadButton}
      />
      {scope.client && (
        <InfoNote className="mb-4">
          Builds, rollouts, and the version spread cover every client. The device lists on this page (needs attention, update attempts) show {scope.client.name} only.{" "}
          <Link to="/admin/agent-updates" className="font-semibold underline-offset-2 hover:underline">Show all clients</Link>
        </InfoNote>
      )}
      {overview.error ? <ErrorNote error={overview.error} /> : overview.isLoading || !d ? <Loading /> : (
        <>
          <VersionSpread versions={versions} releases={releases} devices={d.devices} onOpen={setOpen} />
          <AutoUpdateCard isAdmin={isAdmin} halted={releases.filter((r) => r.rollout?.state === "halted" && !r.superseded_by).map((r) => r.version)} onChanged={refresh} />
          <Card title="Agent builds" pad={false} className="mb-4">
            {releases.length === 0 ? (
              <>
                <EmptyState icon={PackageOpen} title="No agent build is published yet" action={uploadButton || undefined}>
                  Install commands and updates download the agent from this server.{" "}
                  {canUpload
                    ? "Upload the tray build of a version first, then its agent build."
                    : bundledAgent
                      ? "The server publishes the agent that comes with it when it starts. If it does not appear, the activity feed says why."
                      : "This server has no agent build of its own. Releases from GitHub include one."}
                </EmptyState>
                <WaitingTrayBuilds trays={waitingTrays} isAdmin={isAdmin} run={run} />
                <HowItWorks />
              </>
            ) : (
              <>
                <ReleasesTable releases={releases} builds={builds} isAdmin={isAdmin} pauses={pauses} run={run} onOpen={(r) => setOpen({ release: r.id })} onRollout={setRolloutFor} />
                <WaitingTrayBuilds trays={waitingTrays} isAdmin={isAdmin} run={run} />
                <p className="border-t border-ink-100 bg-ink-50/50 px-4 py-2 text-[12px] text-ink-500">
                  A build that is not rolling out is still used for new installs, pinned versions, and Update now.
                </p>
              </>
            )}
          </Card>
          {(releases.length > 0 || attention.length > 0) && <Attention items={attention} pauses={pauses} onRetry={canWrite ? setRetry : undefined} />}
        </>
      )}

      <DevicesDrawer opened={open} releases={releases} versions={versions} pauses={pauses} onClose={() => setOpen(null)} onUpdate={canWrite ? setRetry : undefined} />
      <RolloutDialog release={rolloutFor} devices={d?.devices} onClose={() => setRolloutFor(null)} onDone={refresh} />
      <UploadBuildDialog open={uploading} onClose={() => setUploading(false)} builds={builds} devices={d?.devices} onDone={refresh} />
      <UpdateNowDialog
        open={!!retry}
        onClose={() => setRetry(null)}
        targets={{ ids: retry ? [retry.id] : [], label: retry?.name ?? "", current: retry?.current }}
        initialVersion={retry?.version}
        onDone={refresh}
      />
    </>
  );
}
