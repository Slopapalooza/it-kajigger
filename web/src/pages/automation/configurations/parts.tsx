// How configuration states, device counts, users, and sources are shown, on the configuration pages and the device page.
import { AlertTriangle, User } from "lucide-react";
import { Link } from "react-router";
import { Badge, Tooltip } from "@/components/ui";
import { plural } from "@/lib/format";
import { keyLabel, stateOf, typeIcon, type ConfigDeviceCounts, type ConfigKeyState, type ConfigSource, type ConfigUserState } from "@/lib/configurations";
import { useScope } from "@/lib/scope";

export function ConfigStateBadge({ state }: { state: string | null | undefined }) {
  const s = stateOf(state);
  return (
    <Tooltip content={s.help || s.label}>
      <span><Badge tone={s.tone} dot>{s.label}</Badge></span>
    </Tooltip>
  );
}

export function TypeIcon({ type, className = "size-4" }: { type: string; className?: string }) {
  const Icon = typeIcon(type);
  return <Icon className={className} aria-hidden />;
}

/** Applied, waiting, and failed devices, as a short line (failed in red). */
export function DeviceCountsLine({ d }: { d: ConfigDeviceCounts | null | undefined }) {
  const applied = d?.applied ?? 0;
  const waiting = d?.waiting ?? 0;
  const failed = d?.failed ?? 0;
  const other = d?.other ?? 0;
  if (!applied && !waiting && !failed && !other) return <span className="text-ink-300">None</span>;
  const total = applied + waiting + failed + other;
  const pct = (n: number) => `${(n / total) * 100}%`;
  return (
    <div className="min-w-36">
      <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-ink-100" aria-hidden>
        <span className="h-full bg-red-500" style={{ width: pct(failed) }} />
        <span className="h-full bg-sky-400" style={{ width: pct(waiting) }} />
        <span className="h-full bg-emerald-500" style={{ width: pct(applied) }} />
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px] whitespace-nowrap">
        {failed > 0 && <span className="font-medium text-red-700 tabular-nums">{failed} failed</span>}
        <span className="text-ink-700 tabular-nums">{applied} applied</span>
        {waiting > 0 && <Tooltip content="Pending, waiting for a sign-in or for the server, or being undone"><span className="text-ink-500 tabular-nums">{waiting} waiting</span></Tooltip>}
        {other > 0 && <Tooltip content="Not applicable, overridden by a stronger configuration, or the agent is too old"><span className="text-ink-400 tabular-nums">{other} other</span></Tooltip>}
      </div>
    </div>
  );
}

/** Per-user rows of a user-scope configuration. */
export function UsersList({ users }: { users: ConfigUserState[] | null | undefined }) {
  if (!users?.length) return null;
  return (
    <ul className="mt-1.5 space-y-1">
      {users.map((u) => (
        <li key={u.sid} className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px]">
          <User className="size-3.5 text-ink-400" aria-hidden />
          <Tooltip content={u.sid}><span className="font-medium text-ink-800">{u.account || u.sid}</span></Tooltip>
          <ConfigStateBadge state={u.state} />
          {u.detail && <span className={u.state === "failed" ? "text-red-700" : "text-ink-500"}>{u.detail}</span>}
        </li>
      ))}
    </ul>
  );
}

/** Settings with a state of their own (failed or contested); applied ones are not repeated. */
export function KeysList({ keys }: { keys: ConfigKeyState[] | null | undefined }) {
  const shown = (keys ?? []).filter((k) => k.state !== "applied" && k.state !== "not_applicable");
  if (!shown.length) return null;
  return (
    <ul className="mt-1.5 space-y-1">
      {shown.map((k) => (
        <li key={k.key} className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px]">
          <span className="font-medium text-ink-800">{keyLabel(k.key)}</span>
          <ConfigStateBadge state={k.state} />
          {k.detail && <span className={k.state === "failed" ? "text-red-700" : "text-ink-500"}>{k.detail}</span>}
        </li>
      ))}
    </ul>
  );
}

export function Warnings({ warnings }: { warnings: string[] | null | undefined }) {
  if (!warnings?.length) return null;
  return (
    <ul className="mt-1 space-y-0.5">
      {warnings.map((w, i) => (
        <li key={i} className="flex items-start gap-1.5 text-[12.5px] text-amber-800">
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />{w}
        </li>
      ))}
    </ul>
  );
}

/** Where a configuration comes from on a device: the policies that list it, or the device itself. */
export function SourcesText({ sources }: { sources: ConfigSource[] | null | undefined }) {
  const scope = useScope();
  if (!sources?.length) return <span className="text-ink-300">—</span>;
  return (
    <span className="text-[12.5px] text-ink-600">
      {sources.map((s, i) => (
        <span key={i}>
          {i > 0 && ", "}
          {s.kind === "policy"
            ? <Link to={scope.to(`/policies/${s.policy_id}?section=configurations`)} className="text-brand-700 hover:underline">{s.policy_name}</Link>
            : <span>this device</span>}
        </span>
      ))}
    </span>
  );
}

export const driftText = (n: number) => (n > 0 ? `${plural(n, "correction")} after something changed it` : "");
