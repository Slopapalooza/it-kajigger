import { useRef, type KeyboardEvent, type PointerEvent } from "react";
import { cx } from "@/components/ui";

/** Windows update severities, lowest first, as the severity sliders show them. "unspecified" is an update with no rating. */
export const PATCH_LEVELS = [
  { key: "unspecified", label: "Unspecified" },
  { key: "low", label: "Low" },
  { key: "moderate", label: "Moderate" },
  { key: "important", label: "Important" },
  { key: "critical", label: "Critical" },
];

/** A slider over severities, lowest first: the chosen one and every one above it. With `none`, a last stop, None,
 * chooses no severity. `decisions` color each stop (approve, reject, or anything else for gray), by default green from
 * the chosen stop up; `level` is null for a mix the slider cannot show, which hides the handle. Used by a policy's
 * Approval by severity and by auto approve rules (Patching), so both read the same way. */
export function LevelSlider({ labels, decisions, level, onChoose, disabled = false, none: withNone = false, label: aria }: {
  labels: string[]; decisions?: (string | undefined)[]; level: number | null; onChoose: (t: number) => void; disabled?: boolean; none?: boolean; label: string;
}) {
  // The highest stop: None, or the top severity.
  const none = withNone ? labels.length : labels.length - 1;
  const top = labels.length - 1;
  const track = useRef<HTMLDivElement>(null);
  const choose = (t: number) => {
    if (!disabled && t !== level) onChoose(t);
  };
  const stopAt = (clientX: number) => {
    const r = track.current!.getBoundingClientRect();
    return Math.round(Math.min(1, Math.max(0, (clientX - r.left) / r.width)) * none);
  };
  const onPointer = (e: PointerEvent<HTMLDivElement>) => {
    if (disabled || (e.type === "pointermove" && !e.currentTarget.hasPointerCapture(e.pointerId))) return;
    if (e.type === "pointerdown") {
      e.currentTarget.setPointerCapture(e.pointerId);
      e.currentTarget.focus();
    }
    choose(stopAt(e.clientX));
  };
  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const cur = level ?? none;
    const next = ({ ArrowLeft: cur - 1, ArrowDown: cur - 1, ArrowRight: cur + 1, ArrowUp: cur + 1, Home: 0, End: none } as Record<string, number>)[e.key];
    if (next === undefined) return;
    e.preventDefault();
    choose(Math.min(none, Math.max(0, next)));
  };
  const at = (t: number) => `${(t / none) * 100}%`;
  const stopLabel = (t: number) => (withNone && t === none ? "None" : labels[t]!);
  const decision = (t: number) => (t > top ? null : decisions ? decisions[t] : level !== null && t >= level ? "approve" : undefined);
  return (
    <div className="max-w-xl">
      <div
        role="slider"
        tabIndex={disabled ? -1 : 0}
        aria-label={aria}
        aria-valuemin={0}
        aria-valuemax={none}
        aria-valuenow={level ?? undefined}
        aria-valuetext={level === null ? "A custom mix" : level > top ? "None" : `${stopLabel(level)} ${level === top ? "only" : "and above"}`}
        aria-disabled={disabled || undefined}
        onPointerDown={onPointer}
        onPointerMove={onPointer}
        onKeyDown={onKey}
        style={{ marginInline: `calc(100% / ${2 * (none + 1)})` }}
        className={cx(
          "relative h-7 touch-none rounded outline-none select-none",
          disabled ? "opacity-70" : "cursor-pointer focus-visible:ring-2 focus-visible:ring-brand-500 focus-visible:ring-offset-4",
        )}
      >
        <div ref={track} className="absolute inset-x-0 top-1/2 h-1.5 -translate-y-1/2 rounded-full bg-ink-200" />
        {level !== null && level <= top && (
          <div className="absolute top-1/2 h-1.5 -translate-y-1/2 rounded-full bg-emerald-500" style={{ left: at(level), right: `calc(100% - ${at(top)})` }} />
        )}
        {Array.from({ length: none + 1 }, (_, t) => {
          const d = decision(t);
          return (
            <span
              key={t}
              className={cx(
                "absolute top-1/2 size-2.5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-white",
                d === "approve" ? "bg-emerald-500" : d === "reject" ? "bg-red-500" : "bg-ink-300",
              )}
              style={{ left: at(t) }}
            />
          );
        })}
        {level !== null && (
          <span
            className="absolute top-1/2 size-5 -translate-x-1/2 -translate-y-1/2 rounded-full border-2 border-white bg-brand-600 shadow-[0_1px_3px_rgb(0_0_0/0.3)] transition-[left] duration-100"
            style={{ left: at(level) }}
          />
        )}
      </div>
      <div className="mt-1 grid gap-x-1 text-center text-[10px] leading-tight tracking-tight sm:text-[11.5px] sm:tracking-normal" style={{ gridTemplateColumns: `repeat(${none + 1}, minmax(0, 1fr))` }}>
        {Array.from({ length: none + 1 }, (_, t) => {
          const d = decision(t);
          return (
            <button
              key={t}
              type="button"
              tabIndex={-1}
              disabled={disabled}
              onClick={() => choose(t)}
              className={cx(
                "whitespace-nowrap",
                t === level ? "font-semibold text-ink-900" : d === "approve" ? "text-emerald-700" : d === "reject" ? "text-red-700" : "text-ink-500",
                !disabled && "enabled:hover:text-ink-900",
              )}
            >
              {stopLabel(t)}
            </button>
          );
        })}
      </div>
    </div>
  );
}
