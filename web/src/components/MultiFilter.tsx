// A list filter that picks several values: a button showing what is picked, opening a menu of checkboxes. Picking
// nothing, or everything, means any value.
import * as Dropdown from "@radix-ui/react-dropdown-menu";
import { Check, ChevronDown } from "lucide-react";
import type { ReactNode } from "react";
import { cx } from "./ui";

export type FilterOption = { value: string; label: string; icon?: ReactNode };

export function MultiFilter({ label, anyLabel, options, value, onChange, presets, className }: {
  /** Accessible name, and the menu's heading. */
  label: string;
  /** Shown when nothing (or everything) is picked: "Any status". */
  anyLabel: string;
  options: FilterOption[];
  value: string[];
  onChange: (v: string[]) => void;
  /** Shortcuts at the bottom of the menu, such as the default selection. */
  presets?: { label: string; value: string[] }[];
  className?: string;
}) {
  const picked = options.filter((o) => value.includes(o.value));
  const any = picked.length === 0 || picked.length === options.length;
  const text = any ? anyLabel : picked.map((o) => o.label).join(", ");
  const toggle = (v: string) => onChange(value.includes(v) ? value.filter((x) => x !== v) : options.map((o) => o.value).filter((x) => x === v || value.includes(x)));
  const same = (a: string[]) => a.length === picked.length && a.every((x) => value.includes(x));
  return (
    <Dropdown.Root modal={false}>
      <Dropdown.Trigger asChild>
        <button
          type="button"
          aria-label={`${label}: ${text}`}
          title={any ? undefined : text}
          className={cx(
            "relative flex h-9 items-center rounded-md border border-ink-200 bg-white pr-8 pl-3 text-left text-sm text-ink-900 shadow-sm",
            "focus:border-brand-500 focus:ring-2 focus:ring-brand-500/20 focus:outline-none data-[state=open]:border-brand-500",
            className,
          )}
        >
          <span className="min-w-0 truncate">{text}</span>
          <ChevronDown className="pointer-events-none absolute top-1/2 right-2.5 size-4 -translate-y-1/2 text-ink-400" />
        </button>
      </Dropdown.Trigger>
      <Dropdown.Portal>
        <Dropdown.Content align="start" sideOffset={4} className="animate-in z-50 min-w-48 rounded-lg border border-ink-200 bg-white p-1 shadow-pop">
          <Dropdown.Label className="px-2.5 pt-1.5 pb-1 text-[11px] font-semibold tracking-wide text-ink-400 uppercase">{label}</Dropdown.Label>
          {options.map((o) => (
            <Dropdown.CheckboxItem
              key={o.value}
              checked={value.includes(o.value)}
              // Keep the menu open so several can be picked in a row.
              onSelect={(e) => { e.preventDefault(); toggle(o.value); }}
              className="flex cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-sm text-ink-800 outline-none data-[highlighted]:bg-ink-100"
            >
              <span className={cx("flex size-4 shrink-0 items-center justify-center rounded border", value.includes(o.value) ? "border-brand-600 bg-brand-600 text-white" : "border-ink-300 bg-white")}>
                <Dropdown.ItemIndicator><Check className="size-3" strokeWidth={3} /></Dropdown.ItemIndicator>
              </span>
              {o.icon}
              {o.label}
            </Dropdown.CheckboxItem>
          ))}
          {(presets?.length || !any) && <Dropdown.Separator className="my-1 h-px bg-ink-100" />}
          {presets?.filter((p) => !same(p.value)).map((p) => (
            <Dropdown.Item key={p.label} onSelect={() => onChange(p.value)} className="cursor-pointer rounded-md px-2.5 py-1.5 text-[13px] text-brand-700 outline-none data-[highlighted]:bg-ink-100">
              {p.label}
            </Dropdown.Item>
          ))}
          {!any && (
            <Dropdown.Item onSelect={() => onChange([])} className="cursor-pointer rounded-md px-2.5 py-1.5 text-[13px] text-brand-700 outline-none data-[highlighted]:bg-ink-100">
              {anyLabel}
            </Dropdown.Item>
          )}
        </Dropdown.Content>
      </Dropdown.Portal>
    </Dropdown.Root>
  );
}
