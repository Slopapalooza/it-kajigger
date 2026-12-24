// The small set of UI primitives every page uses. Keep visual decisions here so pages stay consistent.
import * as Dialog from "@radix-ui/react-dialog";
import * as Dropdown from "@radix-ui/react-dropdown-menu";
import * as RPopover from "@radix-ui/react-popover";
import * as RTabs from "@radix-ui/react-tabs";
import * as RTooltip from "@radix-ui/react-tooltip";
import * as RSwitch from "@radix-ui/react-switch";
import clsx from "clsx";
import { AlertTriangle, Check, ChevronDown, CircleHelp, Loader2, X, type LucideIcon } from "lucide-react";
import {
  Children, createContext, forwardRef, useCallback, useContext, useEffect, useMemo, useRef, useState,
  type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes, type MouseEvent,
} from "react";
import breakdownPicture from "@/assets/broken.webp";
import { ApiError } from "@/lib/api";

export const cx = clsx;

// ---------------------------------------------------------------- buttons

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger" | "subtle";
  size?: "sm" | "md";
  icon?: LucideIcon;
  loading?: boolean;
};

const buttonStyles: Record<NonNullable<ButtonProps["variant"]>, string> = {
  primary: "bg-brand-600 text-white hover:bg-brand-700 shadow-sm disabled:bg-brand-300",
  secondary: "bg-white text-ink-800 border border-ink-200 hover:bg-ink-50 shadow-sm disabled:text-ink-400",
  ghost: "text-ink-600 hover:bg-ink-100 hover:text-ink-900 disabled:text-ink-300",
  subtle: "bg-ink-100 text-ink-800 hover:bg-ink-200 disabled:text-ink-400",
  danger: "bg-red-600 text-white hover:bg-red-700 shadow-sm disabled:bg-red-300",
};

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "secondary", size = "md", icon: Icon, loading, className, children, disabled, type = "button", ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      className={cx(
        "inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md font-medium whitespace-nowrap transition-colors",
        size === "sm" ? "h-7 text-[13px]" : "h-9 text-sm",
        children ? (size === "sm" ? "px-2.5" : "px-3.5") : size === "sm" ? "w-7" : "w-9",
        buttonStyles[variant],
        className,
      )}
      {...rest}
    >
      {loading ? <Loader2 className="size-4 animate-spin" /> : Icon ? <Icon className={size === "sm" ? "size-3.5" : "size-4"} /> : null}
      {children}
    </button>
  );
});

export function IconButton({ label, icon, ...rest }: Omit<ButtonProps, "children" | "icon"> & { label: string; icon: LucideIcon }) {
  return (
    <Tooltip content={label}>
      <Button aria-label={label} icon={icon} variant={rest.variant ?? "ghost"} {...rest} />
    </Tooltip>
  );
}

// ---------------------------------------------------------------- form controls

const controlBase =
  "rounded-md border border-ink-200 bg-white px-3 text-sm text-ink-900 shadow-sm placeholder:text-ink-400 " +
  "focus:border-brand-500 focus:ring-2 focus:ring-brand-500/20 focus:outline-none disabled:bg-ink-50 disabled:text-ink-500";

// A width passed in className replaces the default full width (w-full would otherwise win in the CSS order).
const hasOwnWidth = (className?: string) => !!className && /(^|\s)w-/.test(className);

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input({ className, ...rest }, ref) {
  return <input ref={ref} className={cx(controlBase, !hasOwnWidth(className) && "w-full", "h-9", className)} {...rest} />;
});

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(function Textarea(
  { className, rows = 4, ...rest },
  ref,
) {
  return <textarea ref={ref} rows={rows} className={cx(controlBase, "w-full py-2 leading-relaxed", className)} {...rest} />;
});

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(function Select(
  { className, children, ...rest },
  ref,
) {
  return (
    <div className={cx("relative", className)}>
      <select ref={ref} className={cx(controlBase, "h-9 w-full appearance-none pr-8")} {...rest}>
        {children}
      </select>
      <ChevronDown className="pointer-events-none absolute top-1/2 right-2.5 size-4 -translate-y-1/2 text-ink-400" />
    </div>
  );
});

/**
 * The browser passes a click on a label's text on to the first control in the label. That suits a text box, but it must never
 * press a button: the X of a list's first entry, or the first of several choices.
 */
function pressNoButton(e: MouseEvent<HTMLLabelElement>) {
  const own = (e.target as Element).closest("label, button, a, input, select, textarea, [role=button], [contenteditable]") === e.currentTarget;
  if (own && e.currentTarget.control instanceof HTMLButtonElement) e.preventDefault();
}

/** `help` puts a "?" after the label (see HelpTip); `hint` is a line under the input that is always visible. */
export function Field({ label, hint, help, error, required, children, className }: {
  label?: ReactNode; hint?: ReactNode; help?: ReactNode; error?: ReactNode; required?: boolean; children: ReactNode; className?: string;
}) {
  return (
    <label className={cx("block", className)} onClick={pressNoButton}>
      {label && (
        <span className="mb-1 block text-[13px] font-medium text-ink-700">
          {label}
          {required && <span className="ml-0.5 text-brand-600">*</span>}
          {help && <HelpTip className="ml-1">{help}</HelpTip>}
        </span>
      )}
      {children}
      {error ? <span className="mt-1 block text-xs text-red-600">{error}</span> : hint ? <span className="mt-1 block text-xs text-ink-500">{hint}</span> : null}
    </label>
  );
}

/** `ariaLabel` names a checkbox that has no visible label (a table row, a column of boxes) for screen readers. */
export function Checkbox({ checked, onChange, label, help, disabled, ariaLabel }: {
  checked: boolean; onChange: (v: boolean) => void; label?: ReactNode; help?: ReactNode; disabled?: boolean; ariaLabel?: string;
}) {
  return (
    // relative: the visually hidden input stays inside the label, so focusing it never scrolls the page.
    // items-start, with mt-0.5 on the box: a label that wraps keeps the box on its first line, at full size. The "?"
    // follows the label's last word. The input comes first so the drawn box can show its keyboard focus (peer).
    <label className={cx("relative inline-flex items-start gap-2 text-sm", disabled ? "text-ink-400" : "cursor-pointer text-ink-800")}>
      <input type="checkbox" className="peer sr-only" checked={checked} disabled={disabled} aria-label={ariaLabel} onChange={(e) => onChange(e.target.checked)} />
      <span className={cx(
        "flex size-4 shrink-0 items-center justify-center rounded border transition-colors peer-focus-visible:ring-2 peer-focus-visible:ring-brand-500 peer-focus-visible:ring-offset-1",
        label != null && "mt-0.5", checked ? "border-brand-600 bg-brand-600" : "border-ink-300 bg-white",
      )}>
        {checked && <Check className="size-3 text-white" strokeWidth={3} />}
      </span>
      {help ? <span className="min-w-0">{label}<HelpTip className="ml-1">{help}</HelpTip></span> : label}
    </label>
  );
}

/** `ariaLabel` names a switch that has no visible label (a table row) for screen readers. */
export function Switch({ checked, onChange, label, help, disabled, ariaLabel }: {
  checked: boolean; onChange: (v: boolean) => void; label?: ReactNode; help?: ReactNode; disabled?: boolean; ariaLabel?: string;
}) {
  return (
    // items-start: a label that wraps keeps the track (20px, one line of text) on its first line, at full size.
    <label className="inline-flex cursor-pointer items-start gap-2.5 text-sm text-ink-800">
      <RSwitch.Root
        checked={checked}
        onCheckedChange={onChange}
        disabled={disabled}
        aria-label={ariaLabel}
        className="relative h-5 w-9 shrink-0 rounded-full bg-ink-300 transition-colors data-[state=checked]:bg-brand-600 disabled:opacity-50"
      >
        <RSwitch.Thumb className="block size-4 translate-x-0.5 rounded-full bg-white shadow transition-transform data-[state=checked]:translate-x-[18px]" />
      </RSwitch.Root>
      {help ? <span className="min-w-0">{label}<HelpTip className="ml-1">{help}</HelpTip></span> : label}
    </label>
  );
}

// ---------------------------------------------------------------- display

export type Tone = "gray" | "green" | "yellow" | "red" | "blue" | "brand" | "purple";

const toneStyles: Record<Tone, string> = {
  gray: "bg-ink-100 text-ink-700",
  green: "bg-emerald-50 text-emerald-700",
  yellow: "bg-amber-50 text-amber-800",
  red: "bg-red-50 text-red-700",
  blue: "bg-sky-50 text-sky-700",
  brand: "bg-brand-50 text-brand-700",
  purple: "bg-violet-50 text-violet-700",
};

const dotStyles: Record<Tone, string> = {
  gray: "bg-ink-400", green: "bg-emerald-500", yellow: "bg-amber-500", red: "bg-red-500", blue: "bg-sky-500", brand: "bg-brand-500", purple: "bg-violet-500",
};

export function Badge({ tone = "gray", dot, children, className }: { tone?: Tone; dot?: boolean; children: ReactNode; className?: string }) {
  return (
    <span className={cx("inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap", toneStyles[tone], className)}>
      {dot && <span className={cx("size-1.5 rounded-full", dotStyles[tone])} />}
      {children}
    </span>
  );
}

export function Dot({ tone = "gray", pulse, className }: { tone?: Tone; pulse?: boolean; className?: string }) {
  return (
    <span className={cx("relative inline-flex size-2.5 shrink-0", className)}>
      {pulse && <span className={cx("absolute inline-flex size-full animate-ping rounded-full opacity-60", dotStyles[tone])} />}
      <span className={cx("relative inline-flex size-2.5 rounded-full", dotStyles[tone])} />
    </span>
  );
}

export function Card({ title, help, actions, children, className, pad = true }: {
  title?: ReactNode; help?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; pad?: boolean;
}) {
  return (
    <section className={cx("rounded-xl border border-ink-200 bg-white shadow-card", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-ink-100 px-4 py-2.5">
          <h3 className={cx("text-[13px] font-semibold tracking-wide text-ink-700 uppercase", help && "flex items-center gap-1.5")}>
            {title}
            {help && <HelpTip>{help}</HelpTip>}
          </h3>
          <div className="flex flex-wrap items-center gap-1.5">{actions}</div>
        </header>
      )}
      <div className={pad ? "p-4" : ""}>{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, actions, icon: Icon }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode; icon?: LucideIcon }) {
  return (
    <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div className="flex min-w-0 items-center gap-3">
        {Icon && (
          <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-white text-brand-600 shadow-card ring-1 ring-ink-200">
            <Icon className="size-5" />
          </span>
        )}
        <div className="min-w-0">
          <h1 className="truncate text-[22px] leading-tight font-semibold text-ink-900">{title}</h1>
          {subtitle && <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px] text-ink-500">{subtitle}</div>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

/**
 * Subtitle facts separated by dots ("Windows 11 · Last user ana · Connected 5m ago"). A line that wraps starts
 * with a fact, not with a dot: each fact carries its dot in front, and the dot of the first fact on a line falls in
 * the clipped margin.
 */
export function MetaList({ children, className }: { children: ReactNode; className?: string }) {
  const items = Children.toArray(children).filter((c) => c !== ""); // toArray already drops null, undefined and booleans
  return (
    <span className={cx("block min-w-0 overflow-hidden", className)}>
      <span className="-ml-4 flex flex-wrap items-center gap-y-1">
        {items.map((c, i) => (
          <span key={i} className="inline-flex min-w-0 items-center before:inline-block before:w-4 before:shrink-0 before:text-center before:text-ink-300 before:content-['·']">{c}</span>
        ))}
      </span>
    </span>
  );
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cx("size-5 animate-spin text-ink-400", className)} />;
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-16 text-sm text-ink-500">
      <Spinner /> {label}…
    </div>
  );
}

export function EmptyState({ icon: Icon, title, children, action }: { icon?: LucideIcon; title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center px-6 py-14 text-center">
      {Icon && (
        <span className="mb-3 flex size-11 items-center justify-center rounded-full bg-ink-100 text-ink-500">
          <Icon className="size-5" />
        </span>
      )}
      <p className="font-medium text-ink-800">{title}</p>
      {children && <p className="mt-1 max-w-md text-[13px] text-ink-500">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

// ---------------------------------------------------------------- errors

/** What the internal pages say when the server fails or cannot be reached, or a page crashes. */
export const BREAKDOWN_LINE = "The whole kajigger's done broke its whatchacallit. Scram while I whack it with a stick";

const CustomerFacingContext = createContext(false);

/** Marks pages customers see (the portal, payment and quote links): their errors stay plain, without the picture. */
export function CustomerFacing({ children }: { children: ReactNode }) {
  return <CustomerFacingContext.Provider value={true}>{children}</CustomerFacingContext.Provider>;
}

export function useCustomerFacing() {
  return useContext(CustomerFacingContext);
}

/** A failure on the server's side (it answered 5xx, or could not be reached), as opposed to a request it refused. */
export function isBreakdown(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 0 || error.status >= 500);
}

/** The compact breakdown note: the picture, the line, and what actually failed. */
export function BreakdownNote({ message, className }: { message: string; className?: string }) {
  return (
    <div role="alert" className={cx("flex items-center gap-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2", className)}>
      <img src={breakdownPicture} alt="" width={40} height={92} className="h-[92px] w-auto shrink-0" />
      <div className="min-w-0">
        <p className="text-[13.5px] font-medium text-ink-900">{BREAKDOWN_LINE}</p>
        <p className="mt-1 text-[12.5px] text-ink-600">{message}</p>
      </div>
    </div>
  );
}

export function ErrorNote({ error, className }: { error: unknown; className?: string }) {
  const customerFacing = useCustomerFacing();
  if (!error) return null;
  const msg = error instanceof Error ? error.message : String(error);
  if (!customerFacing && isBreakdown(error)) return <BreakdownNote message={msg} className={className} />;
  return (
    <div className={cx("flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2 text-[13px] text-red-800", className)}>
      <AlertTriangle className="mt-0.5 size-4 shrink-0" />
      <span>{msg}</span>
    </div>
  );
}

export function Tooltip({ content, children, side }: { content: ReactNode; children: ReactNode; side?: "top" | "right" | "bottom" | "left" }) {
  return (
    <RTooltip.Root delayDuration={250}>
      <RTooltip.Trigger asChild>{children}</RTooltip.Trigger>
      <RTooltip.Portal>
        <RTooltip.Content side={side} sideOffset={6} className="animate-in z-50 max-w-xs rounded-md bg-ink-900 px-2 py-1 text-xs text-white shadow-pop">
          {content}
        </RTooltip.Content>
      </RTooltip.Portal>
    </RTooltip.Root>
  );
}

/** Closes the HelpTip that is open, if any (see HelpTip). */
let openHelpTip: (() => void) | null = null;

/**
 * A small "?" after a label, heading or column name that explains it: on hover with a mouse, on tap on a phone, and
 * with Enter or Space from the keyboard (a tap or click keeps it open until the next click elsewhere). Use it for a
 * meaning the label cannot carry: a term of art, what a setting changes, how a value is worked out, where it comes
 * from, a limit. Never to restate the label, and never for a warning the user must see (that goes on the page).
 * Field, Card, Switch and Checkbox take it as their `help` prop; so do DataTable columns and RecordForm fields.
 */

export function HelpTip({ children, label = "What is this?", side = "top", className }: {
  children: ReactNode; label?: string; side?: "top" | "right" | "bottom" | "left"; className?: string;
}) {
  const [open, setOpen] = useState(false);
  const [pinned, setPinned] = useState(false);
  const close = useCallback(() => { setOpen(false); setPinned(false); }, []);
  // One tip at a time. A tap on a phone reaches Radix's "tapped outside" check only through a document click
  // listener, which the stopPropagation below hides it from, so opening a tip closes the one already open.
  useEffect(() => {
    if (!open) return;
    if (openHelpTip !== close) openHelpTip?.();
    openHelpTip = close;
    return () => { if (openHelpTip === close) openHelpTip = null; };
  }, [open, close]);
  const toggle = () => {
    const keep = !pinned;
    setPinned(keep);
    setOpen(keep);
  };
  return (
    <RPopover.Root open={open} onOpenChange={(o) => { setOpen(o); if (!o) setPinned(false); }}>
      <RPopover.Trigger asChild>
        {/* A span with a button role, not a <button>: a <button> inside a <label> becomes the label's target (a Field
            label would then point at the "?" instead of its input). The ::before widens the touch target to 28px. */}
        <span
          role="button"
          tabIndex={0}
          aria-label={label}
          className={cx(
            "relative inline-flex size-4 shrink-0 cursor-help items-center justify-center rounded-full align-[-3px] normal-case transition-colors",
            "before:absolute before:-inset-1.5 before:content-['']",
            "hover:text-ink-700 focus-visible:text-ink-700 focus-visible:ring-2 focus-visible:ring-brand-300 focus-visible:outline-none",
            open ? "text-ink-700" : "text-ink-400",
            className,
          )}
          onPointerEnter={(e) => { if (e.pointerType === "mouse") setOpen(true); }}
          onPointerLeave={(e) => { if (e.pointerType === "mouse" && !pinned) setOpen(false); }}
          onClick={(e) => {
            // Handled here, not by Radix's toggle (which would close a tip the hover just opened). preventDefault keeps
            // a surrounding label from focusing its input or toggling its checkbox or switch; stopPropagation keeps a
            // clickable row, sortable column header or card header from acting on the click.
            e.preventDefault();
            e.stopPropagation();
            toggle();
          }}
          onKeyDown={(e) => {
            if (e.key !== "Enter" && e.key !== " ") return;
            e.preventDefault();
            e.stopPropagation();
            toggle();
          }}
        >
          <CircleHelp className="size-3.5" aria-hidden />
        </span>
      </RPopover.Trigger>
      <RPopover.Portal>
        <RPopover.Content
          side={side}
          sideOffset={6}
          collisionPadding={8}
          // Focus stays on the "?" throughout, so there is nothing to return it to on close. Returning it anyway would
          // pull focus away from a tip opened by tapping another "?", which then closes too.
          onOpenAutoFocus={(e) => e.preventDefault()}
          onCloseAutoFocus={(e) => e.preventDefault()}
          className="animate-in z-50 max-w-xs rounded-md bg-ink-900 px-2.5 py-1.5 text-xs leading-snug font-normal tracking-normal text-white normal-case shadow-pop"
        >
          {children}
        </RPopover.Content>
      </RPopover.Portal>
    </RPopover.Root>
  );
}

/** Label/value rows for detail panels. */
export function DL({ items, cols = 1 }: { items: [ReactNode, ReactNode][]; cols?: 1 | 2 }) {
  return (
    <dl className={cx("grid gap-x-6 gap-y-2 text-[13px]", cols === 2 ? "sm:grid-cols-2" : "")}>
      {items.map(([k, v], i) => (
        <div key={i} className="flex min-w-0 gap-3">
          <dt className="w-32 shrink-0 text-ink-500">{k}</dt>
          <dd className="min-w-0 flex-1 break-words text-ink-900">{v === null || v === undefined || v === "" ? <span className="text-ink-300">—</span> : v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Meter({ value, tone, className }: { value: number; tone?: Tone; className?: string }) {
  const v = Math.max(0, Math.min(100, value || 0));
  const t = tone ?? (v >= 90 ? "red" : v >= 75 ? "yellow" : "green");
  return (
    <div className={cx("h-1.5 w-full overflow-hidden rounded-full bg-ink-100", className)}>
      <div className={cx("h-full rounded-full transition-all", dotStyles[t])} style={{ width: `${v}%` }} />
    </div>
  );
}

// ---------------------------------------------------------------- tabs, menus

export function Tabs({ value, onChange, tabs, children }: {
  value: string; onChange: (v: string) => void; tabs: { id: string; label: ReactNode; count?: number | null }[]; children?: ReactNode;
}) {
  const listRef = useRef<HTMLDivElement>(null);
  // On a phone the row scrolls sideways: keep the selected tab in view, also when a link opens a later tab. Only the
  // row scrolls (scrollIntoView would also move the page).
  // Checked again when the row changes size or the web font arrives: either moves the tab after the first check.
  useEffect(() => {
    const list = listRef.current;
    if (!list) return;
    const reveal = () => {
      const tab = list.querySelector<HTMLElement>("[data-state=active]");
      if (!tab) return;
      const left = tab.getBoundingClientRect().left - list.getBoundingClientRect().left + list.scrollLeft;
      if (left < list.scrollLeft || left + tab.offsetWidth > list.scrollLeft + list.clientWidth) {
        list.scrollLeft = left - (list.clientWidth - tab.offsetWidth) / 2;
      }
    };
    reveal();
    let live = true;
    void document.fonts?.ready.then(() => { if (live) reveal(); });
    const ro = new ResizeObserver(reveal);
    ro.observe(list);
    return () => { live = false; ro.disconnect(); };
  }, [value, tabs.length]);
  return (
    <RTabs.Root value={value} onValueChange={onChange}>
      <RTabs.List ref={listRef} className="mb-4 flex gap-1 overflow-x-auto overflow-y-hidden border-b border-ink-200">
        {tabs.map((t) => (
          <RTabs.Trigger
            key={t.id}
            value={t.id}
            className="flex items-center gap-1.5 border-b-2 border-transparent px-3 py-2 text-sm font-medium whitespace-nowrap text-ink-500 transition-colors hover:text-ink-800 data-[state=active]:border-brand-600 data-[state=active]:text-brand-700"
          >
            {t.label}
            {t.count ? <span className="rounded-full bg-ink-100 px-1.5 text-[11px] font-semibold text-ink-600">{t.count}</span> : null}
          </RTabs.Trigger>
        ))}
      </RTabs.List>
      {children}
    </RTabs.Root>
  );
}

export type MenuItem =
  | { label: ReactNode; icon?: LucideIcon; onSelect: () => void; danger?: boolean; disabled?: boolean }
  | "separator"
  | { heading: string };

export function Menu({ trigger, items, align = "end" }: { trigger: ReactNode; items: MenuItem[]; align?: "start" | "end" }) {
  return (
    <Dropdown.Root>
      <Dropdown.Trigger asChild>{trigger}</Dropdown.Trigger>
      <Dropdown.Portal>
        <Dropdown.Content align={align} sideOffset={6} className="animate-in z-50 min-w-48 rounded-lg border border-ink-200 bg-white p-1 shadow-pop">
          {items.map((it, i) =>
            it === "separator" ? (
              <Dropdown.Separator key={i} className="my-1 h-px bg-ink-100" />
            ) : "heading" in it ? (
              <Dropdown.Label key={i} className="px-2.5 pt-1.5 pb-1 text-[11px] font-semibold tracking-wide text-ink-400 uppercase">{it.heading}</Dropdown.Label>
            ) : (
              <Dropdown.Item
                key={i}
                disabled={it.disabled}
                onSelect={it.onSelect}
                className={cx(
                  "flex cursor-pointer items-center gap-2 rounded-md px-2.5 py-1.5 text-sm outline-none data-[disabled]:cursor-not-allowed data-[disabled]:opacity-40",
                  it.danger ? "text-red-700 data-[highlighted]:bg-red-50" : "text-ink-800 data-[highlighted]:bg-ink-100",
                )}
              >
                {it.icon && <it.icon className="size-4 opacity-70" />}
                {it.label}
              </Dropdown.Item>
            ),
          )}
        </Dropdown.Content>
      </Dropdown.Portal>
    </Dropdown.Root>
  );
}

// ---------------------------------------------------------------- modal, drawer

/**
 * Opening a modal puts the cursor in its first field instead of on the close button, which Radix would focus first.
 * (Radix skips this when an element with autoFocus already took focus.)
 */
function focusFirstField(e: Event) {
  const root = e.currentTarget as HTMLElement;
  const target = root.querySelector<HTMLElement>(
    "[data-dialog-body] :is(input:not([type=hidden]):not(.sr-only), select, textarea):not([disabled]):not([readonly])",
  );
  e.preventDefault();
  (target ?? root).focus();
}

/** Opening a drawer focuses the drawer itself, not its close button (which then shows a focus ring for no reason). */
function focusPanel(e: Event) {
  e.preventDefault();
  (e.currentTarget as HTMLElement).focus();
}

export function Modal({ open, onClose, title, description, children, footer, size = "md" }: {
  open: boolean; onClose: () => void; title: ReactNode; description?: ReactNode; children: ReactNode; footer?: ReactNode; size?: "sm" | "md" | "lg" | "xl";
}) {
  const width = { sm: "max-w-md", md: "max-w-xl", lg: "max-w-3xl", xl: "max-w-5xl" }[size];
  return (
    <Dialog.Root open={open} onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-ink-950/45 backdrop-blur-[1px]" />
        <Dialog.Content
          aria-describedby={undefined}
          onOpenAutoFocus={focusFirstField}
          className={cx("animate-in fixed top-[8vh] left-1/2 z-50 flex max-h-[84vh] w-[calc(100vw-2rem)] -translate-x-1/2 flex-col rounded-xl bg-white shadow-pop outline-none", width)}
        >
          <header className="flex items-start justify-between gap-4 border-b border-ink-100 px-5 py-3.5">
            <div>
              <Dialog.Title className="text-base font-semibold text-ink-900">{title}</Dialog.Title>
              {description && <p className="mt-0.5 text-[13px] text-ink-500">{description}</p>}
            </div>
            <Dialog.Close asChild>
              <Button variant="ghost" size="sm" icon={X} aria-label="Close" />
            </Dialog.Close>
          </header>
          <div data-dialog-body className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
          {footer && <footer className="flex items-center justify-end gap-2 rounded-b-xl border-t border-ink-100 bg-ink-50 px-5 py-3">{footer}</footer>}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function Drawer({ open, onClose, title, subtitle, children, footer, width = "max-w-2xl" }: {
  open: boolean; onClose: () => void; title: ReactNode; subtitle?: ReactNode; children: ReactNode; footer?: ReactNode; width?: string;
}) {
  return (
    <Dialog.Root open={open} onOpenChange={(o) => !o && onClose()}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-ink-950/35" />
        <Dialog.Content aria-describedby={undefined} onOpenAutoFocus={focusPanel} className={cx("fixed inset-y-0 right-0 z-50 flex w-full flex-col bg-white shadow-pop outline-none", width)}>
          <header className="flex items-start justify-between gap-4 border-b border-ink-100 px-5 py-3.5">
            <div className="min-w-0">
              {/* Long titles (Windows update names) wrap to two lines; the full text is in the tooltip. */}
              <Dialog.Title className="line-clamp-2 text-base font-semibold break-words text-ink-900" title={typeof title === "string" ? title : undefined}>{title}</Dialog.Title>
              {subtitle && <div className="mt-0.5 text-[13px] text-ink-500">{subtitle}</div>}
            </div>
            <Dialog.Close asChild>
              <Button variant="ghost" size="sm" icon={X} aria-label="Close" />
            </Dialog.Close>
          </header>
          <div data-dialog-body className="min-h-0 flex-1 overflow-y-auto px-5 py-4">{children}</div>
          {footer && <footer className="flex items-center justify-end gap-2 border-t border-ink-100 bg-ink-50 px-5 py-3">{footer}</footer>}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

// ---------------------------------------------------------------- toasts and confirm

/** A button on a toast. A toast with one stays longer and can be closed. */
export type ToastAction = { label: string; onClick: () => void };
/** `icon` replaces the tone's icon; `durationMs` how long the toast stays (an action makes the default 20 seconds). */
export type ToastOptions = { action?: ToastAction; durationMs?: number; icon?: LucideIcon };
type Toast = { id: number; tone: "success" | "error" | "info"; message: ReactNode; action?: ToastAction; icon?: LucideIcon };
type ConfirmOptions = { title: string; message?: ReactNode; confirmLabel?: string; danger?: boolean };

const FeedbackContext = createContext<{
  toast: (message: ReactNode, tone?: Toast["tone"], opts?: ToastOptions) => void;
  confirm: (opts: ConfirmOptions) => Promise<boolean>;
} | null>(null);

export function useFeedback() {
  const ctx = useContext(FeedbackContext);
  if (!ctx) throw new Error("FeedbackProvider is missing");
  return ctx;
}

export function FeedbackProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [pending, setPending] = useState<(ConfirmOptions & { resolve: (v: boolean) => void }) | null>(null);
  const nextId = useRef(1);

  const dismiss = useCallback((id: number) => setToasts((t) => t.filter((x) => x.id !== id)), []);
  const toast = useCallback((message: ReactNode, tone: Toast["tone"] = "success", opts?: ToastOptions) => {
    const id = nextId.current++;
    // At most five at once: the oldest goes first.
    setToasts((t) => [...t, { id, tone, message, action: opts?.action, icon: opts?.icon }].slice(-5));
    setTimeout(() => dismiss(id), opts?.durationMs ?? (opts?.action ? 20_000 : tone === "error" ? 7000 : 3500));
  }, [dismiss]);
  const confirm = useCallback((opts: ConfirmOptions) => new Promise<boolean>((resolve) => setPending({ ...opts, resolve })), []);
  const value = useMemo(() => ({ toast, confirm }), [toast, confirm]);
  const settle = (v: boolean) => {
    pending?.resolve(v);
    setPending(null);
  };

  return (
    <FeedbackContext.Provider value={value}>
      <RTooltip.Provider>{children}</RTooltip.Provider>
      <div className="pointer-events-none fixed right-4 bottom-4 z-[60] flex w-80 flex-col gap-2" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div
            key={t.id}
            className={cx(
              "animate-in pointer-events-auto flex items-start gap-2 rounded-lg px-3.5 py-2.5 text-[13px] shadow-pop",
              t.tone === "error" ? "bg-red-600 text-white" : t.tone === "info" ? "bg-ink-800 text-white" : "bg-emerald-600 text-white",
            )}
          >
            {t.icon ? <t.icon className="mt-0.5 size-4 shrink-0" aria-hidden /> : t.tone === "error" ? <AlertTriangle className="mt-0.5 size-4 shrink-0" /> : <Check className="mt-0.5 size-4 shrink-0" />}
            <span className="min-w-0 flex-1">
              {t.message}
              {t.action && (
                <button
                  type="button"
                  className="mt-1 block font-medium underline underline-offset-2 hover:no-underline"
                  onClick={() => {
                    dismiss(t.id);
                    t.action!.onClick();
                  }}
                >
                  {t.action.label}
                </button>
              )}
            </span>
            {t.action && (
              <button type="button" aria-label="Close" className="-mr-1 shrink-0 rounded p-0.5 opacity-80 hover:opacity-100" onClick={() => dismiss(t.id)}>
                <X className="size-3.5" />
              </button>
            )}
          </div>
        ))}
      </div>
      <Modal
        open={!!pending}
        onClose={() => settle(false)}
        title={pending?.title ?? ""}
        size="sm"
        footer={
          <>
            <Button onClick={() => settle(false)}>Cancel</Button>
            <Button variant={pending?.danger ? "danger" : "primary"} onClick={() => settle(true)} autoFocus>
              {pending?.confirmLabel ?? "Confirm"}
            </Button>
          </>
        }
      >
        <div className="text-sm text-ink-700">{pending?.message}</div>
      </Modal>
    </FeedbackContext.Provider>
  );
}

// ---------------------------------------------------------------- misc hooks

export function useDebounced<T>(value: T, ms = 250): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}
