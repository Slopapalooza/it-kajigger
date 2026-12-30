// Small hand-written SVG time-series chart for device metrics. One series per chart, a fixed 0-100% axis, hover readout.
import { useEffect, useMemo, useRef, useState } from "react";
import { cx } from "@/components/ui";
import { fmtBytes } from "@/lib/format";

export type Point = { t: number; v: number };

const H = 132;
const PAD = { top: 8, right: 8, bottom: 20, left: 34 };
export const LINE = "#2f6fb7"; // one calm blue for every metric; green/amber/red stay reserved for status

export function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => setWidth(Math.floor(entry!.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width] as const;
}

/** Averages points into at most `max` buckets so long ranges stay legible. */
function downsample(points: Point[], max: number): Point[] {
  if (points.length <= max) return points;
  const size = Math.ceil(points.length / max);
  const out: Point[] = [];
  for (let i = 0; i < points.length; i += size) {
    const chunk = points.slice(i, i + size);
    out.push({ t: chunk[Math.floor(chunk.length / 2)]!.t, v: chunk.reduce((s, p) => s + p.v, 0) / chunk.length });
  }
  return out;
}

function median(values: number[]): number {
  if (!values.length) return 0;
  const s = [...values].sort((a, b) => a - b);
  return s[Math.floor(s.length / 2)]!;
}

function fmtTick(t: number, spanMs: number): string {
  const d = new Date(t);
  if (spanMs > 48 * 3600_000) return d.toLocaleDateString(undefined, { month: "short", day: "numeric" });
  return d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" });
}

/**
 * Percentage over time. The x axis is a true time scale ending now, so a period when the device was offline shows as a visible gap
 * instead of a stretched line. With `total`, the size in bytes that 100% stands for, values also show how much that is.
 * `detail` is a line under the label; the amount takes its place, so charts side by side pass at least "" to stay level.
 */
export function PercentChart({ label, points, hours, total, detail, className }: {
  label: string; points: Point[]; hours: number; total?: number | null; detail?: string; className?: string;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const end = useMemo(() => Date.now(), [points]); // eslint-disable-line react-hooks/exhaustive-deps
  const from = end - hours * 3600_000;
  const data = useMemo(() => downsample(points.filter((p) => p.t >= from && isFinite(p.v)).sort((a, b) => a.t - b.t), 360), [points, from]);
  // A device enrolled an hour ago has no older samples: start the axis at its first sample instead of drawing an almost empty chart.
  const start = data.length ? Math.min(Math.max(from, data[0]!.t), end - 5 * 60_000) : from;

  const innerW = Math.max(10, width - PAD.left - PAD.right);
  const innerH = H - PAD.top - PAD.bottom;
  const x = (t: number) => PAD.left + ((t - start) / (end - start)) * innerW;
  const y = (v: number) => PAD.top + (1 - Math.max(0, Math.min(100, v)) / 100) * innerH;

  // Break the line where samples are missing (more than three typical intervals apart).
  const segments = useMemo(() => {
    const gaps = data.slice(1).map((p, i) => p.t - data[i]!.t);
    const limit = Math.max(median(gaps) * 3, 120_000);
    const out: Point[][] = [];
    for (const p of data) {
      const cur = out[out.length - 1];
      if (cur && p.t - cur[cur.length - 1]!.t <= limit) cur.push(p);
      else out.push([p]);
    }
    return out;
  }, [data]);

  const amount = (percent: number) => fmtBytes(((total ?? 0) * percent) / 100);

  const last = data[data.length - 1];
  const avg = data.length ? data.reduce((s, p) => s + p.v, 0) / data.length : null;
  const peak = data.length ? Math.max(...data.map((p) => p.v)) : null;
  const hovered = hover !== null ? data[hover] : undefined;
  const steps = innerW < 300 ? 2 : 3;
  const ticks = Array.from({ length: steps + 1 }, (_, i) => start + ((end - start) * i) / steps);

  const onMove = (clientX: number, rect: DOMRect) => {
    if (!data.length) return;
    const t = start + ((clientX - rect.left - PAD.left) / innerW) * (end - start);
    let best = 0;
    for (let i = 1; i < data.length; i++) if (Math.abs(data[i]!.t - t) < Math.abs(data[best]!.t - t)) best = i;
    setHover(best);
  };

  return (
    <div className={cx("min-w-0", className)}>
      <div className="flex items-baseline justify-between gap-2">
        <span className="truncate text-[13px] font-medium text-ink-700">{label}</span>
        <span className="text-[15px] font-semibold text-ink-900 tabular-nums">{last ? `${last.v.toFixed(0)}%` : "—"}</span>
      </div>
      {detail !== undefined && (
        <div className="h-4.5 truncate text-[12.5px] text-ink-700 tabular-nums">{last && total ? `${amount(last.v)} of ${fmtBytes(total)}` : detail}</div>
      )}
      <div className="mb-1 h-4 truncate text-[12px] text-ink-500 tabular-nums">
        {hovered ? (
          <><span className="font-semibold text-ink-900">{hovered.v.toFixed(0)}%{total ? ` · ${amount(hovered.v)}` : ""}</span> at {new Date(hovered.t).toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })}</>
        ) : last ? (
          <>Average {avg!.toFixed(0)}% · peak {peak!.toFixed(0)}%</>
        ) : null}
      </div>
      <div ref={ref} className="relative" style={{ height: H }}>
        {width > 0 && (
          <svg
            width={width}
            height={H}
            role="img"
            aria-label={`${label} over the last ${hours} hours${last ? `, currently ${last.v.toFixed(0)} percent${total ? `, ${amount(last.v)} of ${fmtBytes(total)}` : ""}` : ", no data"}`}
            onMouseMove={(e) => onMove(e.clientX, e.currentTarget.getBoundingClientRect())}
            onMouseLeave={() => setHover(null)}
          >
            {[0, 50, 100].map((v) => (
              <g key={v}>
                <line x1={PAD.left} x2={width - PAD.right} y1={y(v)} y2={y(v)} stroke="var(--color-ink-100)" strokeWidth={1} />
                <text x={PAD.left - 6} y={y(v) + 3.5} textAnchor="end" fontSize={10.5} fill="var(--color-ink-400)" className="tabular-nums">{v}%</text>
              </g>
            ))}
            {ticks.map((t, i) => (
              <text key={i} x={x(t)} y={H - 5} textAnchor={i === 0 ? "start" : i === ticks.length - 1 ? "end" : "middle"} fontSize={10.5} fill="var(--color-ink-400)">
                {i === ticks.length - 1 ? "now" : fmtTick(t, end - start)}
              </text>
            ))}
            {segments.map((seg, i) => {
              const line = seg.map((p, j) => `${j ? "L" : "M"}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`).join("");
              if (seg.length === 1) return <circle key={i} cx={x(seg[0]!.t)} cy={y(seg[0]!.v)} r={2} fill={LINE} />;
              return (
                <g key={i}>
                  <path d={`${line}L${x(seg[seg.length - 1]!.t).toFixed(1)},${y(0)}L${x(seg[0]!.t).toFixed(1)},${y(0)}Z`} fill={LINE} opacity={0.1} />
                  <path d={line} fill="none" stroke={LINE} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
                </g>
              );
            })}
            {hovered && (
              <g pointerEvents="none">
                <line x1={x(hovered.t)} x2={x(hovered.t)} y1={PAD.top} y2={y(0)} stroke="var(--color-ink-300)" strokeWidth={1} />
                <circle cx={x(hovered.t)} cy={y(hovered.v)} r={4} fill={LINE} stroke="#fff" strokeWidth={2} />
              </g>
            )}
          </svg>
        )}
        {width > 0 && data.length === 0 && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center pb-4 pl-8 text-[12.5px] text-ink-400">No samples in this period</div>
        )}
      </div>
    </div>
  );
}
