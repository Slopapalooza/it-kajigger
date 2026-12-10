// A row of tabs that never scrolls sideways: tabs that do not fit move into a "More" menu at the end, and the
// selected tab always stays in the row.
import * as Dropdown from "@radix-ui/react-dropdown-menu";
import { ChevronDown } from "lucide-react";
import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { cx } from "./ui";

export type StripTab = { id: string; label: ReactNode; count?: number | null; alert?: boolean };

const GAP = 4; // gap-1
const tabClass = "flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2 text-sm font-medium whitespace-nowrap transition-colors";

function Count({ t }: { t: StripTab }) {
  return t.count ? (
    <span className={cx("rounded-full px-1.5 text-[11px] font-semibold tabular-nums", t.alert ? "bg-red-50 text-red-700" : "bg-ink-100 text-ink-600")}>{t.count}</span>
  ) : null;
}

/** Which tabs stay in the row: as many as fit (with room for "More" when some do not), always including the selected one. */
function visibleTabs(widths: number[], avail: number, moreWidth: number, selected: number): number[] {
  const all = widths.map((_, i) => i);
  const total = widths.reduce((s, w) => s + w + GAP, 0);
  if (total <= avail) return all;
  let used = moreWidth;
  const keep: number[] = [];
  if (selected >= 0) used += widths[selected] + GAP;
  for (const i of all) {
    if (i === selected) continue;
    if (used + widths[i] + GAP > avail) break;
    used += widths[i] + GAP;
    keep.push(i);
  }
  if (selected >= 0) keep.push(selected);
  return keep.sort((a, b) => a - b);
}

export function TabStrip({ value, onChange, tabs, className }: { value: string; onChange: (v: string) => void; tabs: StripTab[]; className?: string }) {
  const rowRef = useRef<HTMLDivElement>(null);
  const measureRef = useRef<HTMLDivElement>(null);
  const moreRef = useRef<HTMLSpanElement>(null);
  const [shown, setShown] = useState<number[] | null>(null);
  const selected = tabs.findIndex((t) => t.id === value);
  const key = tabs.map((t) => `${t.id}:${t.count ?? ""}`).join("|");

  useLayoutEffect(() => {
    const row = rowRef.current;
    const measure = measureRef.current;
    if (!row || !measure) return;
    const calc = () => {
      const widths = [...measure.children].map((c) => (c as HTMLElement).offsetWidth);
      const next = visibleTabs(widths, row.clientWidth, (moreRef.current?.offsetWidth ?? 80) + GAP, selected);
      setShown((cur) => (cur && cur.length === next.length && cur.every((v, i) => v === next[i]) ? cur : next));
    };
    calc();
    // The row's width, and the tabs' own widths: a label change or a web font that loads late resizes the copy.
    const ro = new ResizeObserver(calc);
    ro.observe(row);
    ro.observe(measure);
    return () => ro.disconnect();
  }, [key, selected]);

  // Indices from the last measurement can outlive a shorter tab list until the next layout pass.
  const visible = (shown ?? tabs.map((_, i) => i)).filter((i) => i < tabs.length);
  const hidden = tabs.map((_, i) => i).filter((i) => !visible.includes(i));
  const hiddenAlert = hidden.some((i) => tabs[i].alert && tabs[i].count);

  return (
    <div className={cx("relative mb-4", className)}>
      {/* An invisible copy of every tab and of "More", for measuring. The zero-size box keeps it from widening the page. */}
      <div aria-hidden className="pointer-events-none invisible absolute top-0 left-0 size-0 overflow-hidden">
        <div ref={measureRef} className="flex w-max">
          {tabs.map((t) => <span key={t.id} className={tabClass}>{t.label}<Count t={t} /></span>)}
        </div>
        <span ref={moreRef} className={cx(tabClass, "w-max")}>More<span className="size-1.5" /><ChevronDown className="size-3.5" /></span>
      </div>
      <div ref={rowRef} role="tablist" className="flex gap-1 overflow-hidden shadow-[inset_0_-1px_0_var(--color-ink-200)]">
        {visible.map((i) => {
          const t = tabs[i];
          const active = t.id === value;
          return (
            <button key={t.id} type="button" role="tab" aria-selected={active} onClick={() => onChange(t.id)}
              className={cx(tabClass, active ? "border-brand-600 text-brand-700" : "border-transparent text-ink-500 hover:text-ink-800")}>
              {t.label}
              <Count t={t} />
            </button>
          );
        })}
        {hidden.length > 0 && (
          <Dropdown.Root>
            <Dropdown.Trigger asChild>
              <button type="button" className={cx(tabClass, "border-transparent text-ink-500 hover:text-ink-800 data-[state=open]:text-ink-800")}>
                More
                {hiddenAlert && <span className="size-1.5 rounded-full bg-red-500" />}
                <ChevronDown className="size-3.5" />
              </button>
            </Dropdown.Trigger>
            <Dropdown.Portal>
              <Dropdown.Content align="end" sideOffset={4} className="animate-in z-50 min-w-44 rounded-lg border border-ink-200 bg-white p-1 shadow-pop">
                {hidden.map((i) => (
                  <Dropdown.Item key={tabs[i].id} onSelect={() => onChange(tabs[i].id)}
                    className="flex cursor-pointer items-center justify-between gap-3 rounded-md px-2.5 py-1.5 text-sm text-ink-800 outline-none data-[highlighted]:bg-ink-100">
                    <span className="flex items-center gap-1.5">{tabs[i].label}</span>
                    <Count t={tabs[i]} />
                  </Dropdown.Item>
                ))}
              </Dropdown.Content>
            </Dropdown.Portal>
          </Dropdown.Root>
        )}
      </div>
    </div>
  );
}
