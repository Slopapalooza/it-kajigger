// Small display pieces shared by the RMM pages.
import { TabStrip, type StripTab } from "@/components/tabstrip";
import * as Popover from "@radix-ui/react-popover";
import { Box, CheckCircle2, Laptop, Lock, LockOpen, Monitor, RotateCw, Server, ShieldAlert, Tablet, UserCheck, Wrench, X, XCircle, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { OnlineDot } from "@/components/bits";
import { Badge, cx, Meter, Tooltip, type Tone } from "@/components/ui";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { patchSeverityTone, UNRATED_COUNTS_AS } from "./patchTerms";
import type { Device, DeviceType } from "./types";

export const dash = <span className="text-ink-300">—</span>;

/** What each device type is called, in the order a picker lists them. */
export const DEVICE_TYPES: { value: DeviceType; label: string; icon: LucideIcon }[] = [
  { value: "laptop", label: "Laptop", icon: Laptop },
  { value: "desktop", label: "Desktop", icon: Monitor },
  { value: "tablet", label: "Tablet", icon: Tablet },
  { value: "server", label: "Server", icon: Server },
  { value: "vm", label: "Virtual machine", icon: Box },
];
export const deviceTypeLabel = (t: DeviceType) => DEVICE_TYPES.find((x) => x.value === t)?.label ?? "Desktop";

/** The type a device shows; older servers send none, so the role decides. */
export function deviceTypeOf(d: Pick<Device, "device_type" | "role" | "is_virtual">): DeviceType {
  return d.device_type ?? (d.is_virtual ? "vm" : d.role === "server" ? "server" : "desktop");
}

export function deviceTypeIcon(t: DeviceType): LucideIcon {
  return DEVICE_TYPES.find((x) => x.value === t)?.icon ?? Monitor;
}

/** A small icon for what the device is (laptop, desktop, tablet, server, or virtual machine), named on hover. */
export function DeviceTypeIcon({ device, className }: { device: Pick<Device, "device_type" | "role" | "is_virtual">; className?: string }) {
  const t = deviceTypeOf(device);
  const Icon = deviceTypeIcon(t);
  return <Icon role="img" aria-label={deviceTypeLabel(t)} className={cx("size-3.5 shrink-0 text-ink-400", className)}><title>{deviceTypeLabel(t)}</title></Icon>;
}

/** "start_pending" or "device.enrolled" as a sentence-case label: "Start pending", "Device enrolled". */
export function sentence(v: unknown): string {
  const s = String(v ?? "").replace(/[._-]+/g, " ").trim();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/** Relative time with the exact time in a tooltip. */
export function Ago({ ts, className, empty }: { ts: string | null | undefined; className?: string; empty?: ReactNode }) {
  if (!ts) return <>{empty ?? dash}</>;
  return (
    <Tooltip content={new Date(ts).toLocaleString()}>
      <span className={cx("whitespace-nowrap", className)}>{timeAgo(ts)}</span>
    </Tooltip>
  );
}

export const alertStatusTone: Record<string, Tone> = { open: "red", acknowledged: "yellow", resolved: "green" };
export const threatStatusTone: Record<string, Tone> = { active: "red", failed: "red", quarantined: "yellow", removed: "green", allowed: "gray" };

export function LabelBadge({ value, tones, labels }: { value: string | null | undefined; tones: Record<string, Tone>; labels?: Record<string, string> }) {
  if (!value) return dash;
  return <Badge tone={tones[value] ?? "gray"} dot>{labels?.[value] ?? sentence(value)}</Badge>;
}

/** The severity a Windows update counts as; pointing at it says when Microsoft gave none. */
export function SeverityBadge({ update: u }: { update: { severity: string; rated_severity: string } }) {
  const badge = <LabelBadge value={u.rated_severity} tones={patchSeverityTone} />;
  return u.rated_severity === u.severity ? badge : <Tooltip content={`Microsoft gave this update no rating. ${UNRATED_COUNTS_AS}`}><span>{badge}</span></Tooltip>;
}

function IconBadge({ tone, icon: Icon, children, tip }: { tone: Tone; icon: LucideIcon; children: ReactNode; tip?: ReactNode }) {
  const badge = (
    <span>
      <Badge tone={tone}><Icon className="size-3" />{children}</Badge>
    </span>
  );
  return tip ? <Tooltip content={tip}>{badge}</Tooltip> : badge;
}

/** Lockdown state as one badge; covers the in-between states while the agent applies a change. */
export function LockdownBadge({ desired, actual, reason }: { desired: boolean; actual: boolean; reason?: string | null }) {
  if (!desired && !actual) return null;
  if (desired && actual) return <IconBadge tone="red" icon={Lock} tip={reason ? `Lockdown: ${reason}` : "Network isolation is active"}>Lockdown</IconBadge>;
  if (desired) return <IconBadge tone="red" icon={Lock} tip="Lockdown requested; waiting for the agent to apply it">Lockdown pending</IconBadge>;
  return <IconBadge tone="yellow" icon={LockOpen} tip="Release requested; waiting for the agent to lift the isolation">Releasing lockdown</IconBadge>;
}

/** The state badges shown in the device grid and the device header. */
export function DeviceBadges({ d, compact }: { d: Device; compact?: boolean }) {
  const any = d.isolation_desired || d.isolation_actual || d.in_maintenance || d.approval !== "approved" || d.reboot_pending || d.active_threats > 0 || !!d.claims_waiting;
  if (!any) return null;
  return (
    <span className="inline-flex flex-wrap items-center gap-1">
      <LockdownBadge desired={d.isolation_desired} actual={d.isolation_actual} reason={d.isolation_reason} />
      {d.active_threats > 0 && <IconBadge tone="red" icon={ShieldAlert} tip="Active threats reported by antivirus">{d.active_threats} {d.active_threats === 1 ? "threat" : "threats"}</IconBadge>}
      {d.approval === "pending" && <IconBadge tone="purple" icon={UserCheck} tip="The agent stays dormant until a technician approves this device">Pending approval</IconBadge>}
      {!!d.claims_waiting && <IconBadge tone="purple" icon={UserCheck} tip="A computer enrolled as this device without proving it. Accept or reject it on the device's page.">To confirm</IconBadge>}
      {d.approval === "rejected" && <IconBadge tone="gray" icon={XCircle}>Rejected</IconBadge>}
      {d.reboot_pending && <IconBadge tone="yellow" icon={RotateCw} tip="Windows is waiting for a restart">{compact ? "Restart" : "Restart pending"}</IconBadge>}
      {d.in_maintenance && (
        <IconBadge tone="blue" icon={Wrench} tip={<>No alerts and no scheduled work{d.maintenance_until ? ` until ${fmtDateTime(d.maintenance_until)}` : ""}{d.maintenance_reason ? `: ${d.maintenance_reason}` : ""}</>}>
          Maintenance
        </IconBadge>
      )}
    </span>
  );
}

/** Percent value over a thin meter, for table cells. */
export function MiniMeter({ value, dim }: { value: number | null | undefined; dim?: boolean }) {
  if (value === null || value === undefined || !isFinite(value)) return <div className="w-11">{dash}</div>;
  return (
    <div className={cx("w-11", dim && "opacity-45")}>
      <div className="mb-0.5 text-[12px] leading-none text-ink-700 tabular-nums">{Math.round(value)}%</div>
      <Meter value={value} className="h-1" />
    </div>
  );
}

/** Device name with an online dot, linking to the device page in its client's scope. */
export function DeviceLink({ id, clientId, name, online, tab }: { id: number | null; clientId: number | null | undefined; name: string | null; online?: boolean | null; tab?: string }) {
  if (!id) return dash;
  return (
    <span className="inline-flex min-w-0 items-center gap-2">
      {online !== undefined && online !== null && <OnlineDot online={online} />}
      <Link to={`${clientId ? `/c/${clientId}` : ""}/devices/${id}${tab ? `?tab=${tab}` : ""}`} className="truncate font-medium text-ink-900 hover:text-brand-700">{name ?? `Device ${id}`}</Link>
    </span>
  );
}

export function ClientLink({ id, name }: { id: number | null | undefined; name: string | null | undefined }) {
  if (!id || !name) return dash;
  return <Link to={`/c/${id}`} className="whitespace-nowrap text-ink-700 hover:text-brand-700 hover:underline">{name}</Link>;
}

/**
 * Class for a table's Client column on all-clients pages: hidden below 1600px so the row's actions stay in view at 1280px.
 * Pair it with DeviceWithClient, which shows the client under the device name while the column is hidden.
 */
export const clientColumn = "hidden min-[1600px]:table-cell";

export function DeviceWithClient({ clientName, ...link }: Parameters<typeof DeviceLink>[0] & { clientName?: string | null }) {
  return (
    <div className="min-w-0">
      <DeviceLink {...link} />
      {clientName && <div className={cx("text-[12px] whitespace-nowrap text-ink-500 min-[1600px]:hidden", link.online !== undefined && link.online !== null && "pl-[18px]")}>{clientName}</div>}
    </div>
  );
}

/** Single-select filter chips with optional counts. */
export function Chips({ value, onChange, options }: { value: string; onChange: (v: string) => void; options: { id: string; label: string; count?: number | null; tone?: Tone }[] }) {
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      {options.map((o) => {
        const active = o.id === value;
        return (
          <button
            key={o.id}
            onClick={() => onChange(o.id)}
            aria-pressed={active}
            className={cx(
              "inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-[13px] font-medium transition-colors",
              active ? "border-brand-600 bg-brand-600 text-white" : "border-ink-200 bg-white text-ink-700 hover:bg-ink-50",
            )}
          >
            {o.label}
            {o.count !== undefined && o.count !== null && (
              <span className={cx("rounded-full px-1.5 text-[11px] font-semibold tabular-nums", active ? "bg-white/20 text-white" : o.count > 0 && o.tone === "red" ? "bg-red-50 text-red-700" : "bg-ink-100 text-ink-600")}>{o.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

/**
 * Page-level tab strip. Same look as the shared Tabs, but controlled by plain buttons and without the stray vertical
 * scrollbar the shared one shows (its list scrolls horizontally, which makes the 1px underline overlap scroll vertically).
 */
/** The device page's tabs. Tabs that do not fit move into a "More" menu (shared TabStrip). */
export function TabBar({ value, onChange, tabs }: { value: string; onChange: (v: string) => void; tabs: StripTab[] }) {
  return <TabStrip value={value} onChange={onChange} tabs={tabs} />;
}

/** A removable chip that shows one active filter. */
export function FilterChip({ label, onRemove }: { label: ReactNode; onRemove: () => void }) {
  return (
    <span className="inline-flex h-7 items-center gap-1 rounded-full bg-brand-50 pr-1 pl-2.5 text-[12.5px] font-medium text-brand-800">
      {label}
      <button aria-label="Remove filter" onClick={onRemove} className="rounded-full p-0.5 text-brand-600 hover:bg-brand-100 hover:text-brand-900"><X className="size-3.5" /></button>
    </span>
  );
}

export function Pop({ trigger, children, align = "start", className }: { trigger: ReactNode; children: ReactNode; align?: "start" | "end" | "center"; className?: string }) {
  return (
    <Popover.Root>
      <Popover.Trigger asChild>{trigger}</Popover.Trigger>
      <Popover.Portal>
        <Popover.Content align={align} sideOffset={6} collisionPadding={16} className={cx("animate-in z-50 rounded-lg border border-ink-200 bg-white p-4 shadow-pop", className)}>
          {children}
        </Popover.Content>
      </Popover.Portal>
    </Popover.Root>
  );
}

/** A good/bad state row: green check when `ok`, red cross otherwise. `null` means the agent did not report it. */
/** An on/off state. `action` sits at the end of the row (a "Turn on" button); `note` explains it below. */
export function StateRow({ label, ok, good = "On", bad = "Off", hint, action, note }: {
  label: ReactNode; ok: boolean | null | undefined; good?: string; bad?: string; hint?: ReactNode; action?: ReactNode; note?: ReactNode;
}) {
  const unknown = ok === null || ok === undefined;
  return (
    <div className={cx("rounded-lg border px-3 py-2", unknown ? "border-ink-200 bg-white" : ok ? "border-emerald-200 bg-emerald-50/50" : "border-red-200 bg-red-50")}>
      {/* With an action, the label keeps a readable width and the status and action wrap to their own line instead. */}
      <div className={cx("flex items-center gap-x-2.5", action && "flex-wrap gap-y-1.5")}>
        {unknown ? <span className="size-4 rounded-full border-2 border-ink-200" /> : ok ? <CheckCircle2 className="size-4 shrink-0 text-emerald-600" /> : <XCircle className="size-4 shrink-0 text-red-600" />}
        <div className={cx("flex-1", action ? "min-w-[11rem]" : "min-w-0")}>
          <div className={cx("text-[13px] font-medium text-ink-900", !action && "truncate")}>{label}</div>
          {hint && <div className={cx("text-[12px] text-ink-500", !action && "truncate")}>{hint}</div>}
        </div>
        <div className="ml-auto flex shrink-0 items-center gap-2.5">
          <span className={cx("text-[12.5px] font-semibold whitespace-nowrap", unknown ? "text-ink-400" : ok ? "text-emerald-700" : "text-red-700")}>{unknown ? "Not reported" : ok ? good : bad}</span>
          {action}
        </div>
      </div>
      {note && <div className="mt-1.5 space-y-1 pl-[26px] text-[12px] leading-snug text-ink-700">{note}</div>}
    </div>
  );
}

/** Banner strip above a page's content. */
export function Banner({ tone, icon: Icon, children, action }: { tone: "blue" | "red" | "yellow" | "purple"; icon: LucideIcon; children: ReactNode; action?: ReactNode }) {
  const style = {
    blue: "border-sky-200 bg-sky-50 text-sky-900", red: "border-red-200 bg-red-50 text-red-900",
    yellow: "border-amber-200 bg-amber-50 text-amber-900", purple: "border-violet-200 bg-violet-50 text-violet-900",
  }[tone];
  return (
    <div className={cx("mb-3 flex flex-wrap items-center gap-x-3 gap-y-2 rounded-lg border px-3.5 py-2.5 text-[13px]", style)}>
      <Icon className="size-4 shrink-0" />
      <div className="min-w-0 flex-1">{children}</div>
      {action}
    </div>
  );
}

export function definitionsTone(ageDays: number | null | undefined): Tone {
  if (ageDays === null || ageDays === undefined) return "gray";
  return ageDays > 7 ? "red" : ageDays > 3 ? "yellow" : "green";
}

export function fmtAgeDays(ageDays: number | null | undefined): string {
  if (ageDays === null || ageDays === undefined) return "unknown age";
  if (ageDays < 1) return `${Math.max(1, Math.round(ageDays * 24))} h old`;
  return `${Math.round(ageDays)} d old`;
}

export function fmtBps(bps: number | null | undefined): string {
  const v = Number(bps) || 0;
  if (v >= 1e9) return `${(v / 1e9).toFixed(1)} Gbps`;
  if (v >= 1e6) return `${(v / 1e6).toFixed(1)} Mbps`;
  if (v >= 1e3) return `${(v / 1e3).toFixed(0)} kbps`;
  return `${v.toFixed(0)} bps`;
}
