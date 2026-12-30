// BitLocker page, BitLocker ready tab: Windows drives that meet every prerequisite but BitLocker does not protect yet,
// each with Turn on BitLocker, and drives whose protection is suspended, each with Resume protection. A request for an
// offline device waits in the queue. The other views show the drives that cannot be turned on yet (and why) and the
// ones being encrypted.
import { useQuery } from "@tanstack/react-query";
import { Lock, ShieldCheck } from "lucide-react";
import { useState } from "react";
import { JobDrawer, isJobActive } from "@/components/jobs";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, EmptyState, HelpTip, Select } from "@/components/ui";
import { api } from "@/lib/api";
import { plural, timeAgo } from "@/lib/format";
import { useCan, useScope } from "@/lib/scope";
import { isFailedAttempt, methodLabel, queueNote, RESUME_JOB, TurnOnBitLockerDialog, type Check, type Readiness } from "./device/BitLockerEnable";
import { useParam } from "./lists";
import { Chips, clientColumn, ClientLink, dash, DeviceLink } from "./parts";

/** Drives per readiness state. suspended: BitLocker is set up, but its protection is off. */
type BitLockerCounts = { ready: number; suspended: number; blocked: number; protected: number; in_progress: number; pending_restart: number };
/** An agent check that fails on drives that are not ready, and how many drives it stops. */
type BitLockerReason = { id: string; label: string; devices: number };
export type BitLockerSummary = BitLockerCounts & {
  /** The servers' drives in each state, whatever the role filter says. Servers before 0.1.17 leave it out. */
  servers?: BitLockerCounts;
  /** Why drives are not ready, most drives first. */
  reasons?: BitLockerReason[];
};

/** The role the list shows when the address names none: Windows Server stays out unless asked for. "all" shows both. */
export const DEFAULT_ROLE = "workstation";

/** The drives of the Ready view: BitLocker can be turned on for them, or its protection resumed. */
export const startable = (c: BitLockerCounts) => c.ready + c.suspended;

/** Ready drives for a role filter, from a summary without one (the BitLocker ready tab's count). */
export function readyFor(s: BitLockerSummary, role: string): number {
  const servers = s.servers ? startable(s.servers) : 0;
  return role === "all" ? startable(s) : role === "server" ? servers : startable(s) - servers;
}

/** The readiness states each view lists (bitlockerViews in server/internal/rmm/bitlocker_fleet.go). */
const viewStates: Record<string, (keyof BitLockerCounts)[]> = {
  ready: ["ready", "suspended"], blocked: ["blocked"], in_progress: ["in_progress", "pending_restart"],
};

type Row = {
  id: number; name: string; client_id: number; client_name: string | null; online: boolean; os_name: string | null; agent_version: string | null;
  reported_at: string | null; readiness: Readiness;
  volume: { status: string; percent: number; method: string; protection: string; protectors: string[] } | null;
  /** The drive's method when Windows encrypted it already but nothing protects it yet. */
  encrypted_by_windows: string | null;
  /** This server's checks that did not pass: what stops it (agent, recovery key storage, a job), and that an offline device's request waits. */
  server_checks: Check[];
  /** BitLocker can be turned on or resumed: now, or when an offline device is back. */
  can_enable: boolean;
  enable_job: { id: number; kind: string; status: string; error: string | null; finished_at: string | null } | null;
};

const failedJob = (j: Row["enable_job"]) => (j && isFailedAttempt(j.status) ? j : null);
const suspended = (r: Row) => r.readiness.state === "suspended";

/** Why BitLocker cannot be turned on right now: the first failed check, the agent's before this server's. */
function blocker(r: Row): Check | null {
  return [...r.readiness.checks, ...r.server_checks].find((c) => c.status === "fail") ?? null;
}

function ReadyStatus({ r, onJob }: { r: Row; onJob: (id: number) => void }) {
  const job = r.enable_job;
  if (job && isJobActive(job.status)) {
    return (
      <div className="flex flex-wrap items-center gap-2">
        {job.status === "queued" && !r.online
          ? <Badge tone="gray" dot>Queued until it is online</Badge>
          : <Badge tone="blue" dot>{job.kind === RESUME_JOB ? "Being resumed" : "Being turned on"}</Badge>}
        <button className="text-[12.5px] font-medium text-brand-700 hover:underline" onClick={() => onJob(job.id)}>View job</button>
      </div>
    );
  }
  const b = blocker(r);
  const failed = failedJob(job);
  return (
    <div className="max-w-md min-w-56 space-y-0.5">
      {b ? (
        <>
          <Badge tone="gray">{b.label}</Badge>
          <div className="text-[12.5px] text-ink-600">{b.detail}{b.fix ? ` ${b.fix}` : ""}</div>
        </>
      ) : (
        <>
          {suspended(r) ? <Badge tone="yellow" dot>Protection suspended</Badge> : <Badge tone="green" dot>Can be turned on</Badge>}
          {suspended(r) && (
            <div className="text-[12.5px] text-ink-600">BitLocker is set up on {r.readiness.mount_point}, but its key is unprotected until protection is resumed.</div>
          )}
          {r.encrypted_by_windows !== null && (
            <div className="text-[12.5px] text-ink-600">Windows encrypted {r.readiness.mount_point} already but has not protected it; turning BitLocker on protects it.</div>
          )}
          {queueNote(r.server_checks) && <div className="text-[12.5px] text-ink-500">Offline: a request waits in the queue until the device is online.</div>}
        </>
      )}
      {failed && (
        <div className="text-[12.5px] text-red-700">
          The last attempt{failed.finished_at ? ` ${timeAgo(failed.finished_at)}` : ""} failed{failed.error ? `: ${failed.error}` : "."}{" "}
          <button className="font-medium underline" onClick={() => onJob(failed.id)}>View job</button>
        </div>
      )}
    </div>
  );
}

function Warnings({ r }: { r: Row }) {
  // The suspended drive's own check is its status, not a warning beside it.
  const warns = r.readiness.checks.filter((c) => c.status === "warn" && !(suspended(r) && c.id === "os_volume"));
  if (warns.length === 0) return <span className="text-ink-400">None</span>;
  return (
    <span className="inline-flex items-center gap-1">
      <Badge tone="yellow">{warns.length}</Badge>
      <HelpTip label="Warnings">
        <ul className="space-y-1">
          {warns.map((w) => <li key={w.id}><span className="font-medium">{w.label}:</span> {w.detail}{w.fix ? ` ${w.fix}` : ""}</li>)}
        </ul>
      </HelpTip>
    </span>
  );
}

function WhyNot({ r }: { r: Row }) {
  const fails = [...r.readiness.checks, ...r.server_checks].filter((c) => c.status === "fail");
  if (fails.length === 0) return dash;
  return (
    <ul className="max-w-xl min-w-64 space-y-1">
      {fails.map((c) => (
        <li key={`${c.id}-${c.label}`} className="text-[13px]">
          <span className="font-medium text-ink-900">{c.label}:</span> <span className="text-ink-700">{c.detail}</span>
          {c.fix && <div className="text-[12.5px] text-ink-500">{c.fix}</div>}
        </li>
      ))}
    </ul>
  );
}

function Progress({ r }: { r: Row }) {
  const v = r.volume;
  if (r.readiness.state === "pending_restart") return <Badge tone="yellow" dot>Starts after a restart</Badge>;
  if (!v) return dash;
  const label = v.status === "encryption_in_progress" ? `Encrypting, ${v.percent}%`
    : v.status === "decryption_in_progress" ? `Decrypting, ${v.percent}%`
      : v.status === "encryption_paused" ? `Encryption paused at ${v.percent}%`
        : v.status === "decryption_paused" ? `Decryption paused at ${v.percent}%` : v.status.replaceAll("_", " ");
  return <Badge tone={v.status.endsWith("_paused") ? "yellow" : "blue"} dot>{label}</Badge>;
}

export default function BitLockerReady() {
  const scope = useScope();
  const allowed = useCan("devices.encrypt");
  const [view, setView] = useParam("view", "ready");
  const [role, setRole] = useParam("role", DEFAULT_ROLE);
  const [type, setType] = useParam("device_type");
  const [online, setOnline] = useParam("online");
  const [reason, setReason] = useParam("reason");
  // The reason narrows the Not ready view only; the chips count each view with the other filters.
  const filters = { role: role === "all" ? "" : role, device_type: type, online };
  const summaryQuery = useQuery({
    queryKey: ["rmm-bitlocker-summary", scope.clientId ?? 0, filters],
    queryFn: ({ signal }) => api.get<BitLockerSummary>("/rmm/bitlocker/summary", { ...scope.query, ...filters }, signal),
    refetchInterval: 60_000,
  });
  const summary = summaryQuery.data;
  const list = useList<Row>("/rmm/bitlocker/devices", { ...scope.query, ...filters, view, reason: view === "blocked" ? reason : "" },
    { pageSize: 25, refetchInterval: 60_000 });
  const [turnOn, setTurnOn] = useState<Row | null>(null);
  const [jobId, setJobId] = useState<number | null>(null);

  const device: Column<Row> = {
    key: "name", header: "Device",
    cell: (r) => (
      <div className="min-w-0">
        <DeviceLink id={r.id} clientId={r.client_id} name={r.name} online={r.online} tab="encryption" />
        {/* The Windows drive is C: almost everywhere; it is worth a mention only when it is not. */}
        <div className="pl-[18px] text-[12px] whitespace-nowrap text-ink-500">{[r.os_name, r.readiness.mount_point !== "C:" && `Windows on ${r.readiness.mount_point}`].filter(Boolean).join(" · ")}</div>
        {/* Below 1600px the Client column is hidden, as on the other lists; the client shows here. */}
        {!scope.clientId && <div className="pl-[18px] text-[12px] whitespace-nowrap text-ink-500 min-[1600px]:hidden">{r.client_name}</div>}
      </div>
    ),
  };
  const client: Column<Row> = { key: "client_name", header: "Client", className: clientColumn, cell: (r) => <ClientLink id={r.client_id} name={r.client_name} /> };
  // From 1280px, so Turn on BitLocker stays in view at 1024px.
  const reported: Column<Row> = {
    key: "reported_at", header: "Checked", className: "hidden xl:table-cell",
    help: "When the agent last checked the device. It checks with each inventory, every hour.",
    cell: (r) => (r.reported_at ? <span className="whitespace-nowrap text-ink-600">{timeAgo(r.reported_at)}</span> : dash),
  };
  const columns: Column<Row>[] = [device, ...(scope.clientId ? [] : [client])];
  if (view === "ready") {
    columns.push(
      { key: "status", header: "Status", cell: (r) => <ReadyStatus r={r} onJob={setJobId} /> },
      { key: "warnings", header: "Warnings", className: "hidden lg:table-cell", help: "Checks worth fixing that do not stop BitLocker.", cell: (r) => <Warnings r={r} /> },
      reported,
      // Without devices.encrypt there is no button at all; the note above the list says why.
      ...(allowed ? [{
        key: "action", header: "", className: "text-right",
        cell: (r: Row) => (r.enable_job && isJobActive(r.enable_job.status) ? null : (
          <Button size="sm" variant={r.can_enable ? "primary" : "secondary"} icon={Lock} disabled={!r.can_enable} onClick={() => setTurnOn(r)}
            title={!r.can_enable ? "Fix what stops it first." : undefined}>
            {suspended(r) ? "Resume protection" : "Turn on BitLocker"}
          </Button>
        )),
      } satisfies Column<Row>] : []),
    );
  } else if (view === "blocked") {
    columns.push({ key: "why", header: "What stops it", cell: (r) => <WhyNot r={r} /> }, reported);
  } else {
    columns.push(
      { key: "progress", header: "Status", cell: (r) => <Progress r={r} /> },
      { key: "method", header: "Method", className: "hidden md:table-cell", cell: (r) => (r.volume && methodLabel[r.volume.method]) || dash },
      reported,
    );
  }

  const busy = summary ? summary.in_progress + summary.pending_restart : null;
  const reasonFilter = view === "blocked" ? reason : "";
  const reasons = summary?.reasons ?? [];
  // With Windows Server hidden by default, say how many of its drives this view leaves out.
  const hiddenServers = role === DEFAULT_ROLE && summary?.servers ? viewStates[view]!.reduce((n, s) => n + summary.servers![s], 0) : 0;
  const narrowed = !!(list.q || type || online || reasonFilter);
  return (
    <>
      <DataTable
        columns={columns}
        list={list}
        searchPlaceholder={scope.clientId ? "Device or serial…" : "Device, serial, or client…"}
        toolbar={
          <>
            <Chips
              value={view}
              onChange={setView}
              options={[
                { id: "ready", label: "Ready", count: summary && startable(summary) },
                { id: "blocked", label: "Not ready", count: summary?.blocked },
                { id: "in_progress", label: "Being encrypted", count: busy },
              ]}
            />
            <Select className="w-36" aria-label="Role" value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="workstation">Workstations</option>
              <option value="server">Servers</option>
              <option value="all">All roles</option>
            </Select>
            <Select className="w-40" aria-label="Device type" value={type} onChange={(e) => setType(e.target.value)}>
              <option value="">Any type</option>
              <option value="laptop">Laptops</option>
              <option value="desktop">Desktops</option>
              <option value="tablet">Tablets</option>
              <option value="vm">Virtual machines</option>
            </Select>
            <Select className="w-32" aria-label="Online state" value={online} onChange={(e) => setOnline(e.target.value)}>
              <option value="">Any state</option>
              <option value="true">Online</option>
              <option value="false">Offline</option>
            </Select>
            {view === "blocked" && (
              <Select className="w-56" aria-label="What stops it" value={reason} onChange={(e) => setReason(e.target.value)}>
                <option value="">Any reason</option>
                {reasons.map((r) => <option key={r.id} value={r.id}>{r.label} ({r.devices})</option>)}
                {reason && !reasons.some((r) => r.id === reason) && <option value={reason}>{reason} (0)</option>}
              </Select>
            )}
          </>
        }
        actions={
          <>
            {hiddenServers > 0 && (
              <span className="text-[12.5px] whitespace-nowrap text-ink-500">
                {plural(hiddenServers, "server")} hidden{" "}
                <button className="font-medium text-brand-700 hover:underline" onClick={() => setRole("all")}>Show</button>
              </span>
            )}
            {!allowed && view === "ready" && <span className="text-[12.5px] text-ink-500">Your role cannot turn BitLocker on.</span>}
          </>
        }
        empty={
          <EmptyState icon={ShieldCheck} title={narrowed ? "No device matches" : view === "ready" ? "No Windows drive is waiting for BitLocker" : view === "blocked" ? "Nothing stops BitLocker anywhere" : "No drive is being encrypted"}>
            {narrowed ? null : view === "ready"
              ? "Drives that meet every prerequisite but BitLocker does not protect yet show here, and drives whose protection is suspended. Agents check with each inventory."
              : view === "blocked" ? "Drives that BitLocker does not protect and that fail a prerequisite show here, with what to fix." : null}
            {hiddenServers > 0 && <> {plural(hiddenServers, "server")} {hiddenServers === 1 ? "is" : "are"} hidden: choose All roles to see {hiddenServers === 1 ? "it" : "them"}.</>}
          </EmptyState>
        }
      />
      {turnOn && (
        <TurnOnBitLockerDialog
          device={{ id: turnOn.id, name: turnOn.name }}
          readiness={turnOn.readiness}
          encryptedByWindows={turnOn.encrypted_by_windows}
          offline={queueNote(turnOn.server_checks)}
          onClose={() => setTurnOn(null)}
          onStarted={setJobId}
        />
      )}
      <JobDrawer jobId={jobId} onClose={() => setJobId(null)} />
    </>
  );
}
