// How configuration states, device counts, users, and sources are shown, on the configuration pages and the device page.
import { AlertTriangle, Check, ChevronDown, ChevronRight, User } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge, Button, cx, Tooltip } from "@/components/ui";
import { fmtDate, fmtDateTime, plural, timeAgo } from "@/lib/format";
import {
  CONFIG_TYPE_ORDER, CONFIG_TYPES, keyLabel, stateOf, typeIcon,
  type ConfigDeviceCounts, type ConfigKeyState, type ConfigPartState, type ConfigRotation, type ConfigSource, type ConfigType, type ConfigUserState,
} from "@/lib/configurations";
import { useScope } from "@/lib/scope";

/** `report`: of a report-only configuration, whose "applied" means the device already has what it sets. */
export function ConfigStateBadge({ state, report }: { state: string | null | undefined; report?: boolean }) {
  const s = report && state === "applied" ? { label: "As set", tone: "green" as const, help: "Report only: the device already has what the configuration sets." } : stateOf(state);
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

/** Failed, differing, waiting, and applied devices, as a bar and a line in the same order (failed in red). */
export function DeviceCountsLine({ d, empty = "None", report }: { d: ConfigDeviceCounts | null | undefined; empty?: string; report?: boolean }) {
  const applied = d?.applied ?? 0;
  const waiting = d?.waiting ?? 0;
  const failed = d?.failed ?? 0;
  const differs = d?.differs ?? 0;
  const other = d?.other ?? 0;
  const total = applied + waiting + differs + failed + other;
  if (!total) return <span className={empty === "None" ? "text-ink-300" : "text-[12.5px] text-ink-500"}>{empty}</span>;
  const pct = (n: number) => `${(n / total) * 100}%`;
  return (
    <div className="min-w-36">
      <div className="flex h-1.5 w-full overflow-hidden rounded-full bg-ink-100" aria-hidden>
        <span className="h-full bg-red-500" style={{ width: pct(failed) }} />
        <span className="h-full bg-amber-400" style={{ width: pct(differs) }} />
        <span className="h-full bg-sky-400" style={{ width: pct(waiting) }} />
        <span className="h-full bg-emerald-500" style={{ width: pct(applied) }} />
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px] whitespace-nowrap">
        {failed > 0 && <span className="font-medium text-red-700 tabular-nums">{failed} failed</span>}
        {differs > 0 && <Tooltip content="Report only: these devices have something else than the configuration sets"><span className="font-medium text-amber-800 tabular-nums">{differs} differ</span></Tooltip>}
        {waiting > 0 && <Tooltip content="Pending, being encrypted, waiting for a sign-in, the server, the network, or a restart, or being undone"><span className="text-ink-500 tabular-nums">{waiting} waiting</span></Tooltip>}
        <span className="text-ink-700 tabular-nums">{applied} {report ? "as set" : "applied"}</span>
        {other > 0 && <Tooltip content="Not applicable, acknowledged failures, overridden by a stronger configuration, or the agent is too old"><span className="text-ink-400 tabular-nums">{other} other</span></Tooltip>}
      </div>
    </div>
  );
}

/** A line that opens to what is not worth showing at once. */
function Fold({ label, children }: { label: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const Icon = open ? ChevronDown : ChevronRight;
  return (
    <div className="mt-1">
      <button type="button" data-noclick aria-expanded={open} onClick={(e) => { e.stopPropagation(); setOpen((o) => !o); }}
        className="inline-flex items-center gap-1 text-[12.5px] text-ink-500 hover:text-ink-900">
        <Icon className="size-3.5" aria-hidden />{label}
      </button>
      {open && <div className="pl-[18px]">{children}</div>}
    </div>
  );
}

/** Users a user-scope part failed for, and the others folded. */
export function UsersList({ users }: { users: ConfigUserState[] | null | undefined }) {
  const failed = (users ?? []).filter((u) => u.state === "failed");
  const rest = (users ?? []).filter((u) => u.state !== "failed");
  return (
    <>
      <UserRows users={failed} />
      {rest.length === 1 && !failed.length ? <UserRows users={rest} />
        : rest.length > 0 && <Fold label={failed.length ? plural(rest.length, "other user") : plural(rest.length, "user")}><UserRows users={rest} /></Fold>}
    </>
  );
}

function UserRows({ users }: { users: ConfigUserState[] }) {
  if (!users.length) return null;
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

/** A conflict key in words: a Group Policy setting by its name, anything else by what the key says. */
const keyName = (key: string, part?: { key_labels?: Record<string, string> }) => part?.key_labels?.[key.toLowerCase()] ?? keyLabel(key);

/**
 * Settings with a state of their own (failed or contested; those not applicable here are folded). Applied ones are not repeated, and
 * neither is the only setting of a part (a domain join, a device name) when it says what the part already does.
 */
export function KeysList({ keys, part }: { keys: ConfigKeyState[] | null | undefined; part?: { state: string; detail: string | null; key_labels?: Record<string, string> } }) {
  const all = keys ?? [];
  const same = (k: ConfigKeyState) => all.length === 1 && k.state === part?.state && (!k.detail || k.detail === part.detail);
  const shown = all.filter((k) => k.state !== "applied" && !same(k));
  const na = shown.filter((k) => k.state === "not_applicable");
  return (
    <>
      <KeyRows keys={shown.filter((k) => k.state !== "not_applicable")} part={part} />
      {na.length > 0 && <Fold label={`${plural(na.length, "setting")} ${na.length === 1 ? "does" : "do"} not apply here`}><KeyRows keys={na} part={part} /></Fold>}
    </>
  );
}

function KeyRows({ keys, part }: { keys: ConfigKeyState[]; part?: { key_labels?: Record<string, string> } }) {
  if (!keys.length) return null;
  return (
    <ul className="mt-1.5 space-y-1">
      {keys.map((k) => (
        <li key={k.key} className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12.5px]">
          <span className="font-medium text-ink-800">{keyName(k.key, part)}</span>
          <ConfigStateBadge state={k.state} />
          {k.detail && <span className={cx("inline-block first-letter:uppercase", k.state === "failed" ? "text-red-700" : "text-ink-500")}>{k.detail}</span>}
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

/** What a bundle holds, as one chip per part type ("Wi-Fi (2)", "Firefox", "Taskbar"). */
export function TypeChips({ parts, className, max = 4 }: { parts: { type: string }[] | null | undefined; className?: string; max?: number }) {
  const counts = CONFIG_TYPE_ORDER.map((t) => ({ t, n: (parts ?? []).filter((p) => p.type === t).length })).filter((x) => x.n > 0);
  if (!counts.length) return <span className="text-[12px] text-ink-400">Nothing configured</span>;
  const shown = counts.length > max ? counts.slice(0, max - 1) : counts;
  const rest = counts.slice(shown.length);
  return (
    <span className={cx("inline-flex flex-wrap gap-1", className)}>
      {shown.map(({ t, n }) => {
        const Icon = typeIcon(t);
        return (
          <span key={t} className="inline-flex items-center gap-1 rounded-md bg-ink-100 px-1.5 py-0.5 text-[11.5px] font-medium text-ink-700">
            <Icon className="size-3 text-ink-500" aria-hidden />
            {CONFIG_TYPES[t as ConfigType].short}{n > 1 ? ` (${n})` : ""}
          </span>
        );
      })}
      {rest.length > 0 && (
        <Tooltip content={rest.map(({ t }) => CONFIG_TYPES[t as ConfigType].section).join(", ")}>
          <span className="inline-flex items-center rounded-md bg-ink-100 px-1.5 py-0.5 text-[11.5px] font-medium text-ink-600">+{rest.length} more</span>
        </Tooltip>
      )}
    </span>
  );
}

/** A local admin password part on one device: the account, and when it was and is next rotated (never the password). */
export function RotationLine({ r }: { r: ConfigRotation }) {
  return (
    <p className="mt-0.5 text-[12.5px] text-ink-600">
      <span className="font-medium text-ink-800">{r.account}</span>
      {r.rotated_at
        ? <> · rotated <Tooltip content={fmtDateTime(r.rotated_at)}><span>{timeAgo(r.rotated_at)}</span></Tooltip></>
        : " · not rotated yet"}
      {r.due_at && <> · next {fmtDate(r.due_at)}</>}
    </p>
  );
}

/** Acknowledging a part's failure on the device shown, excusing it from compliance as well, and taking that back. Absent for those who may not. */
export type AckActions = { onAcknowledge: (part: ConfigPartState) => void; onExcuse?: (part: ConfigPartState) => void; onUndo: (part: ConfigPartState) => void };

function AckLine({ part, ack }: { part: ConfigPartState; ack?: AckActions }) {
  if (part.state === "failed" && ack) {
    return <span data-noclick className="mt-1 block"><Button size="sm" icon={Check} onClick={() => ack.onAcknowledge(part)}>Acknowledge…</Button></span>;
  }
  const a = part.acknowledged;
  if (!a) return null;
  const link = (label: string, onClick: () => void) => (
    <> · <button type="button" data-noclick onClick={(e) => { e.stopPropagation(); onClick(); }} className="font-medium text-brand-700 hover:underline">{label}</button></>
  );
  // The encryption check reports BitLocker's failures, so there is nothing to excuse here.
  const excuse = part.type === "bitlocker" ? undefined : ack?.onExcuse;
  return (
    <p className="mt-0.5 text-[12.5px] break-words text-ink-500">
      Acknowledged{a.excused ? " and excused from compliance" : ""} {a.by_name ? `by ${a.by_name} ` : ""}<Tooltip content={fmtDateTime(a.at)}><span>{timeAgo(a.at)}</span></Tooltip>{a.note && `: ${a.note}`}
      {excuse && link(a.excused ? "Change…" : "Excuse from compliance…", () => excuse(part))}
      {ack && link("Show as failed again", () => ack.onUndo(part))}
    </p>
  );
}

/** What an acknowledged part failed with, without the red. */
const quiet = <T extends { state: string }>(list: T[] | null | undefined) => (list ?? []).map((x) => (x.state === "failed" ? { ...x, state: "acknowledged" } : x));

/** The detail of one part on one device: what failed, warnings, settings with a state of their own, users. */
function PartDetail({ part: given, ack }: { part: ConfigPartState; ack?: AckActions }) {
  const scope = useScope();
  const part = given.state === "acknowledged" ? { ...given, keys: quiet(given.keys), users: quiet(given.users) } : given;
  return (
    <>
      {part.detail && <p className={cx("mt-0.5 text-[12.5px] break-words", part.state === "failed" ? "text-red-700" : "text-ink-600")}>{part.detail}</p>}
      {part.rotation && <RotationLine r={part.rotation} />}
      <AckLine part={part} ack={ack} />
      <Warnings warnings={part.warnings} />
      <KeysList keys={part.keys} part={part} />
      <UsersList users={part.users} />
      {(part.overridden_by?.length ?? 0) > 0 && (
        <ul className="mt-1 space-y-0.5 text-[12.5px] text-ink-500">
          {part.overridden_by!.map((o) => (
            <li key={o.key}>
              {keyName(o.key, part)}: set by <Link to={scope.to(`/configurations/${o.configuration_id}`)} className="text-brand-700 hover:underline">{o.name}</Link> instead
            </li>
          ))}
        </ul>
      )}
      {part.drift_corrections > 0 && (
        <Tooltip content={part.last_drift_at ? `Last ${fmtDateTime(part.last_drift_at)}` : ""}>
          <span className="mt-0.5 block text-[12px] text-amber-700">{driftText(part.drift_corrections)}</span>
        </Tooltip>
      )}
    </>
  );
}

const needsLook = (p: ConfigPartState) => p.state !== "acknowledged" && (p.state === "failed" || p.state === "differs" || (p.keys ?? []).some((k) => k.state === "contested" || k.state === "failed"));

/**
 * The parts of a bundle on one device. One part shows its detail directly; several fold into a line that says how
 * they are doing and opens to a row per part (open from the start when one needs a look). Parts that do not apply to the
 * device are folded and not counted.
 */
export function PartStates({ parts, report, ack }: { parts: ConfigPartState[] | null | undefined; report?: boolean; ack?: AckActions }) {
  const list = parts ?? [];
  const [open, setOpen] = useState(() => list.some(needsLook));
  if (list.length === 0) return null;
  if (list.length === 1) return <PartDetail part={list[0]!} ack={ack} />;
  const here = list.filter((p) => p.state !== "not_applicable");
  const na = list.filter((p) => p.state === "not_applicable");
  const applied = list.filter((p) => p.state === "applied").length;
  const failed = list.filter((p) => p.state === "failed").length;
  const differ = list.filter((p) => p.state === "differs").length;
  const known = list.filter((p) => p.state === "acknowledged").length;
  const row = (p: ConfigPartState) => (
    <li key={p.part_id}>
      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[13px]">
        <TypeIcon type={p.type} className="size-3.5 text-ink-400" />
        <span className="font-medium text-ink-800">{p.label}</span>
        <ConfigStateBadge state={p.state} report={report} />
      </div>
      <PartDetail part={p} ack={ack} />
    </li>
  );
  const checked = list.map((p) => p.checked_at).filter(Boolean).sort().pop();
  return (
    <div className="mt-1">
      <button type="button" data-noclick aria-expanded={open} onClick={(e) => { e.stopPropagation(); setOpen((o) => !o); }}
        className="inline-flex items-center gap-1 text-[12.5px] text-ink-600 hover:text-ink-900">
        {open ? <ChevronDown className="size-3.5" aria-hidden /> : <ChevronRight className="size-3.5" aria-hidden />}
        <span>
          {here.length ? <>{applied} of {plural(here.length, "part")} {report ? "as set" : "applied"}</> : `None of the ${list.length} parts applies here`}{differ ? <span className="font-medium text-amber-800">, {differ} {differ === 1 ? "differs" : "differ"}</span> : null}{failed ? <span className="font-medium text-red-700">, {failed} failed</span> : null}{known ? `, ${known} acknowledged` : ""}
          {checked && !open && <span className="text-ink-400"> · checked {timeAgo(checked)}</span>}
        </span>
      </button>
      {open && (
        <div className="mt-1 border-l-2 border-ink-100 pl-3">
          {here.length > 0 && <ul className="space-y-2">{here.map(row)}</ul>}
          {na.length > 0 && (here.length
            ? <Fold label={`${plural(na.length, "part")} ${na.length === 1 ? "does" : "do"} not apply here`}><ul className="mt-1 space-y-2">{na.map(row)}</ul></Fold>
            : <ul className="space-y-2">{na.map(row)}</ul>)}
        </div>
      )}
    </div>
  );
}
