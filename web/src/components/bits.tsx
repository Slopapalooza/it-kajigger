// Domain-specific display pieces shared across pages (status badges, stat tiles, activity feed).
import { AlertOctagon, AlertTriangle, CheckCircle2, CircleHelp, Info, Wrench, XCircle, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { timeAgo, titleCase } from "@/lib/format";
import { Badge, cx, Dot, HelpTip, Tooltip, type Tone } from "./ui";

export const healthTone: Record<string, Tone> = { healthy: "green", attention: "yellow", unhealthy: "red", unknown: "gray" };
export const healthLabel: Record<string, string> = { healthy: "Healthy", attention: "Needs attention", unhealthy: "Unhealthy", unknown: "Unknown" };

export function HealthIcon({ health, maintenance, className }: { health: string; maintenance?: boolean; className?: string }) {
  if (maintenance) {
    return <Tooltip content="In maintenance mode"><Wrench className={cx("size-4 text-sky-600", className)} /></Tooltip>;
  }
  const map: Record<string, [LucideIcon, string]> = {
    healthy: [CheckCircle2, "text-emerald-500"], attention: [AlertTriangle, "text-amber-500"],
    unhealthy: [AlertOctagon, "text-red-500"], unknown: [CircleHelp, "text-ink-300"],
  };
  const [Icon, color] = map[health] ?? map.unknown!;
  return <Tooltip content={healthLabel[health] ?? "Unknown"}><Icon className={cx("size-4", color, className)} /></Tooltip>;
}

export const ticketStatusTone: Record<string, Tone> = { new: "brand", open: "blue", on_hold: "yellow", resolved: "green", closed: "gray" };
export const priorityTone: Record<string, Tone> = { low: "gray", medium: "blue", high: "yellow", critical: "red" };
export const severityTone: Record<string, Tone> = { none: "gray", minor: "blue", moderate: "yellow", major: "red", critical: "red", low: "gray", high: "red", severe: "red", important: "yellow", unspecified: "gray", unknown: "gray" };
export const jobStatusTone: Record<string, Tone> = { queued: "gray", sent: "blue", running: "blue", success: "green", failed: "red", timeout: "red", canceled: "yellow", expired: "gray" };

export function StatusBadge({ value, tones, dot = true }: { value: string | null | undefined; tones: Record<string, Tone>; dot?: boolean }) {
  if (!value) return <span className="text-ink-300">—</span>;
  return <Badge tone={tones[value] ?? "gray"} dot={dot}>{titleCase(value)}</Badge>;
}

export function OnlineDot({ online }: { online: boolean }) {
  return <Tooltip content={online ? "Online" : "Offline"}><span><Dot tone={online ? "green" : "gray"} /></span></Tooltip>;
}

/** Big number tile for dashboards. `help` puts a "?" after the label, as on Card. */
export function Stat({ label, help, value, sub, tone, icon: Icon, to }: {
  label: string; help?: ReactNode; value: ReactNode; sub?: ReactNode; tone?: Tone; icon?: LucideIcon; to?: string;
}) {
  const color = { gray: "text-ink-900", green: "text-emerald-600", yellow: "text-amber-600", red: "text-red-600", blue: "text-sky-600", brand: "text-brand-600", purple: "text-violet-600" }[tone ?? "gray"];
  const body = (
    <div className={cx("h-full rounded-xl border border-ink-200 bg-white p-4 shadow-card transition-shadow", to && "hover:border-ink-300 hover:shadow-md")}>
      <div className="flex items-center justify-between gap-2 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">
        {help ? <span className="flex min-w-0 items-center gap-1.5">{label}<HelpTip>{help}</HelpTip></span> : label}
        {Icon && <Icon className="size-4 shrink-0 text-ink-300" />}
      </div>
      <div className={cx("mt-1.5 text-[28px] leading-none font-semibold tabular-nums", color)}>{value}</div>
      {sub && <div className="mt-1.5 text-[12.5px] text-ink-500">{sub}</div>}
    </div>
  );
  return to ? <Link to={to} className="block">{body}</Link> : body;
}

/** Proportional health bar: healthy / attention / unhealthy / unknown. */
export function HealthBar({ healthy = 0, attention = 0, unhealthy = 0, unknown = 0 }: { healthy?: number; attention?: number; unhealthy?: number; unknown?: number }) {
  const total = healthy + attention + unhealthy + unknown;
  if (!total) return <div className="h-2 rounded-full bg-ink-100" />;
  const seg = (n: number, cls: string) => (n ? <div className={cls} style={{ width: `${(n / total) * 100}%` }} /> : null);
  return (
    <div className="flex h-2 gap-0.5 overflow-hidden rounded-full">
      {seg(healthy, "bg-emerald-500")}
      {seg(attention, "bg-amber-400")}
      {seg(unhealthy, "bg-red-500")}
      {seg(unknown, "bg-ink-200")}
    </div>
  );
}

export type ActivityItem = { id: number; ts: string; kind: string; severity: string; message: string; device_id?: number | null; device_name?: string | null; client_id?: number | null; client_name?: string | null };

const activityIcon: Record<string, [LucideIcon, string]> = {
  info: [Info, "text-sky-500"], success: [CheckCircle2, "text-emerald-500"], warning: [AlertTriangle, "text-amber-500"], error: [XCircle, "text-red-500"],
};

export function ActivityFeed({ items, showClient }: { items: ActivityItem[]; showClient?: boolean }) {
  if (!items.length) return <p className="py-6 text-center text-[13px] text-ink-500">No activity yet.</p>;
  return (
    <ul className="divide-y divide-ink-100">
      {items.map((a) => {
        const [Icon, color] = activityIcon[a.severity] ?? activityIcon.info!;
        return (
          <li key={a.id} className="flex gap-2.5 py-2 text-[13px]">
            <Icon className={cx("mt-0.5 size-4 shrink-0", color)} />
            <div className="min-w-0 flex-1">
              <p className="text-ink-800">{a.message}</p>
              <p className="mt-0.5 text-[12px] text-ink-500">
                {a.device_id && a.device_name && (
                  <>
                    <Link className="font-medium text-ink-700 hover:underline" to={`/c/${a.client_id}/devices/${a.device_id}`}>{a.device_name}</Link>
                    {" · "}
                  </>
                )}
                {showClient && a.client_name && <>{a.client_name} · </>}
                <Tooltip content={new Date(a.ts).toLocaleString()}><span>{timeAgo(a.ts)}</span></Tooltip>
              </p>
            </div>
          </li>
        );
      })}
    </ul>
  );
}

/** Colored "expires in N days" text. */
export function Expiry({ date }: { date: string | null | undefined }) {
  if (!date) return <span className="text-ink-300">—</span>;
  const days = Math.ceil((new Date(date).getTime() - Date.now()) / 86400000);
  const tone: Tone = days < 0 ? "red" : days <= 14 ? "red" : days <= 45 ? "yellow" : "gray";
  const text = days < 0 ? `Expired ${-days}d ago` : days === 0 ? "Expires today" : `${days}d left`;
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
      {/* Date-only values arrive as midnight UTC; show them in UTC so they do not slip a day west of Greenwich. */}
      <span className="whitespace-nowrap text-ink-800">{new Date(date).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric", timeZone: /T00:00:00(\.0+)?Z$/.test(date) ? "UTC" : undefined })}</span>
      {tone !== "gray" && <Badge tone={tone}>{text}</Badge>}
    </span>
  );
}
