// Display pieces the dashboard's cards share: list cards and their rows, a bar list, and two small charts.
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { Card, cx } from "@/components/ui";
import { fmtDate, fmtMinutes, parseDate } from "@/lib/format";
import { LINE, useWidth } from "@/pages/rmm/charts";

export const linkClass = "text-[13px] font-medium text-brand-700 hover:underline";

export type ListData<T> = { items: T[]; total: number };

/** A card with one row per record. The link says how many there are when the card shows only some of them. */
export function ListCard<T>({ title, help, to, list, rows, empty, note, children }: {
  title: string; help?: ReactNode; to?: string; list: ListData<T>; rows: number; empty: string; note?: ReactNode; children: (row: T) => ReactNode;
}) {
  const shown = list.items.slice(0, rows);
  return (
    <Card title={title} help={help} pad={false} actions={to && <Link to={to} className={linkClass}>{list.total > shown.length ? `View all ${list.total.toLocaleString()}` : "View all"}</Link>}>
      {note}
      {shown.length === 0 ? <p className="px-4 py-8 text-center text-[13px] text-ink-500">{empty}</p> : <ul className="divide-y divide-ink-100">{shown.map(children)}</ul>}
    </Card>
  );
}

/** One record: what it is, a line about it, and its state at the right. The whole row is the link. */
export function Row({ to, lead, title, sub, side }: { to?: string; lead?: ReactNode; title: ReactNode; sub?: ReactNode; side?: ReactNode }) {
  const body = (
    <>
      {lead}
      <span className="min-w-0 flex-1">
        <span className="block truncate text-sm text-ink-900">{title}</span>
        {sub && <span className="block truncate text-[12px] text-ink-500">{sub}</span>}
      </span>
      {side && <span className="shrink-0 text-right text-[12.5px] text-ink-600 tabular-nums">{side}</span>}
    </>
  );
  const cls = "flex items-center gap-3 px-4 py-2.5";
  return <li>{to ? <Link to={to} className={cx(cls, "hover:bg-ink-50")}>{body}</Link> : <div className={cls}>{body}</div>}</li>;
}

/** Joins the parts that are there with a middle dot. */
export const dots = (...parts: ReactNode[]) => {
  const there = parts.filter((p) => p !== null && p !== undefined && p !== false && p !== "");
  return there.map((p, i) => <span key={i}>{i > 0 && " · "}{p}</span>);
};

/** Counts by name, as bars against the largest one. */
export function BarList({ items }: { items: { key: string; label: ReactNode; count: number; note?: ReactNode; to?: string }[] }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <ul className="space-y-2.5">
      {items.map((i) => (
        <li key={i.key} className="text-[13px]">
          <div className="flex items-center justify-between gap-3">
            <span className="min-w-0 truncate text-ink-700">{i.to ? <Link to={i.to} className="hover:underline">{i.label}</Link> : i.label}{i.note && <span className="ml-1.5 text-ink-500">{i.note}</span>}</span>
            <span className="font-semibold text-ink-900 tabular-nums">{i.count.toLocaleString()}</span>
          </div>
          <div className="mt-1 h-1.5 rounded-r" style={{ width: `${Math.max(1.5, (i.count / max) * 100)}%`, background: LINE }} />
        </li>
      ))}
    </ul>
  );
}

const shortDay = (day: string) => parseDate(day)?.toLocaleDateString(undefined, { month: "short", day: "numeric" }) ?? "";

// The colors the app gives open and resolved tickets (ticketStatusTone), in steps that stay apart for color-blind readers.
const TREND = [["opened", "Opened", LINE], ["closed", "Closed", "#16a34a"]] as const;

/** Tickets opened and closed per day. Pointing at a day, or moving to it with the arrow keys, shows its numbers. */
export function TrendChart({ days }: { days: { day: string; opened: number; closed: number }[] }) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const H = 140, top = 8, bottom = 20, left = 26, right = 8;
  const max = Math.max(1, ...days.map((d) => Math.max(d.opened, d.closed)));
  const step = Math.max(1, Math.ceil(max / 3));
  const ceiling = Math.max(step, Math.ceil(max / step) * step);
  const inner = Math.max(10, width - left - right);
  const x = (i: number) => left + (days.length > 1 ? (i / (days.length - 1)) * inner : inner / 2);
  const y = (v: number) => top + (1 - v / ceiling) * (H - top - bottom);
  const at = hover === null ? undefined : days[hover];
  const sum = (k: "opened" | "closed") => days.reduce((s, d) => s + d[k], 0);
  return (
    <div>
      <div className="mb-2 flex flex-wrap items-baseline gap-x-4 gap-y-1 text-[13px] text-ink-600">
        {TREND.map(([key, label, color]) => (
          <span key={key} className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-3.5 rounded" style={{ background: color }} />{label}
            <span className="font-semibold text-ink-900 tabular-nums">{at ? at[key] : sum(key)}</span>
          </span>
        ))}
        <span className="ml-auto text-[12px] text-ink-500">{at ? fmtDate(at.day) : `last ${days.length} days`}</span>
      </div>
      <div ref={ref} style={{ height: H }}>
        {width > 0 && (
          <svg width={width} height={H} role="img" tabIndex={0} aria-label={`${sum("opened")} tickets opened and ${sum("closed")} closed in the last ${days.length} days`}
            onMouseMove={(e) => {
              const px = e.clientX - e.currentTarget.getBoundingClientRect().left - left;
              setHover(Math.min(days.length - 1, Math.max(0, Math.round((px / inner) * (days.length - 1)))));
            }}
            onMouseLeave={() => setHover(null)} onBlur={() => setHover(null)}
            onKeyDown={(e) => {
              if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
              e.preventDefault();
              setHover((h) => Math.min(days.length - 1, Math.max(0, h === null ? days.length - 1 : h + (e.key === "ArrowLeft" ? -1 : 1))));
            }}>
            {Array.from({ length: ceiling / step + 1 }, (_, i) => i * step).map((v) => (
              <g key={v}>
                <line x1={left} x2={width - right} y1={y(v)} y2={y(v)} stroke="var(--color-ink-100)" />
                <text x={left - 6} y={y(v) + 3.5} textAnchor="end" fontSize={10.5} fill="var(--color-ink-500)" className="tabular-nums">{v}</text>
              </g>
            ))}
            {days.length > 1 && [0, Math.floor((days.length - 1) / 2), days.length - 1].map((i, n) => (
              <text key={n} x={x(i)} y={H - 5} textAnchor={n === 0 ? "start" : n === 2 ? "end" : "middle"} fontSize={10.5} fill="var(--color-ink-500)">{n === 2 ? "today" : shortDay(days[i]!.day)}</text>
            ))}
            {hover !== null && <line x1={x(hover)} x2={x(hover)} y1={top} y2={y(0)} stroke="var(--color-ink-300)" />}
            {TREND.map(([key, , color]) => (
              <g key={key}>
                <path d={days.map((d, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(d[key]).toFixed(1)}`).join("")} fill="none" stroke={color} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
                {at && <circle cx={x(hover!)} cy={y(at[key])} r={4} fill={color} stroke="#fff" strokeWidth={2} />}
              </g>
            ))}
          </svg>
        )}
      </div>
      <table className="sr-only">
        <caption>Tickets per day</caption>
        <thead><tr><th>Day</th><th>Opened</th><th>Closed</th></tr></thead>
        <tbody>{days.map((d) => <tr key={d.day}><td>{fmtDate(d.day)}</td><td>{d.opened}</td><td>{d.closed}</td></tr>)}</tbody>
      </table>
    </div>
  );
}

/** Logged time per day as columns, each with its time above it. */
export function DayColumns({ days }: { days: { day: string; minutes: number }[] }) {
  const max = Math.max(60, ...days.map((d) => d.minutes));
  return (
    <ul className="flex items-end gap-1" aria-label="Time per day">
      {days.map((d, i) => (
        <li key={d.day} className="flex min-w-0 flex-1 flex-col items-center" title={`${fmtDate(d.day)}: ${fmtMinutes(d.minutes)}`}>
          <span className="text-[11px] whitespace-nowrap text-ink-600 tabular-nums">{d.minutes ? fmtMinutes(d.minutes) : <span className="text-ink-400">0</span>}</span>
          <span className="mt-1 flex h-16 w-full items-end justify-center border-b border-ink-200">
            {d.minutes > 0 && <span className="w-full max-w-6 rounded-t" style={{ height: `${Math.max(3, (d.minutes / max) * 100)}%`, background: LINE }} />}
          </span>
          <span className="mt-1 text-[11px] text-ink-500">{i === days.length - 1 ? "Today" : parseDate(d.day)?.toLocaleDateString(undefined, { weekday: "short" })}</span>
        </li>
      ))}
    </ul>
  );
}
