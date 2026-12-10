// Renders any value found in a NetBox record: choices, nested objects, booleans, lists, addresses, dates.
// Nothing here knows about a specific object type; it only looks at the shape of the value and the field name.
import { Check, Minus } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router";
import { Badge, cx, Tooltip, type Tone } from "@/components/ui";
import { fmtDate, fmtDateTime, timeAgo } from "@/lib/format";
import { pagePath, refOf, type Registry } from "./registry";

// ---------------------------------------------------------------- status colors

/** Tone for a NetBox choice value used as a state (status, journal kind, change action). */
export const STATUS_TONES: Record<string, Tone> = {
  active: "green", connected: "green", online: "green", enabled: "green", available: "green", success: "green", create: "green",
  planned: "blue", staging: "blue", staged: "blue", reserved: "blue", provisioning: "blue", info: "blue", update: "blue",
  container: "purple", dhcp: "purple", slaac: "purple", anycast: "purple",
  offline: "yellow", decommissioning: "yellow", deprovisioning: "yellow", deprecated: "yellow", paused: "yellow", warning: "yellow",
  failed: "red", danger: "red", delete: "red",
  inventory: "gray", retired: "gray", decommissioned: "gray", disabled: "gray",
};

/** Choice fields that describe a state and get a colored badge. Other choices render as plain text. */
const STATE_FIELDS = new Set(["status", "kind", "action"]);

export function isChoice(v: unknown): v is { value: string | number; label: string } {
  return !!v && typeof v === "object" && !Array.isArray(v) && "value" in v && "label" in v && Object.keys(v).length <= 3;
}

export function ChoiceBadge({ choice, dot = true }: { choice: { value: string | number; label: string }; dot?: boolean }) {
  return <Badge tone={STATUS_TONES[String(choice.value)] ?? "gray"} dot={dot}>{choice.label}</Badge>;
}

// ---------------------------------------------------------------- value shapes

const ISO_DATETIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const IPV4 = /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/;
const IPV6 = /^[0-9a-f]*:[0-9a-f:]*(\/\d{1,3})?$/i;
const MAC = /^([0-9a-f]{2}[:-]){5,7}[0-9a-f]{2}$/i;
const HEX_COLOR = /^[0-9a-f]{6}$/i;

/** Field names whose values are identifiers that read best in a monospaced font. */
const MONO_FIELDS = new Set(["address", "prefix", "start_address", "end_address", "mac_address", "serial", "asset_tag", "rd", "wwn", "cid", "slug", "request_id"]);

export function isAddress(s: string): boolean {
  return IPV4.test(s) || MAC.test(s) || (s.includes(":") && IPV6.test(s));
}

const fix1 = (n: number) => n.toLocaleString(undefined, { maximumFractionDigits: 1 });

/** Scales a size given in megabytes. Round binary values (8192) read as binary gigabytes, others as decimal. */
function megabytes(n: number): string {
  if (n >= 1024 * 1024 && n % (1024 * 1024) === 0) return `${fix1(n / 1024 / 1024)} TB`;
  if (n >= 1_000_000 && n % 1024 !== 0) return `${fix1(n / 1_000_000)} TB`;
  if (n >= 1024 && n % 1024 === 0) return `${fix1(n / 1024)} GB`;
  if (n >= 1000) return `${fix1(n / 1000)} GB`;
  return `${n.toLocaleString()} MB`;
}

/** Formats a bare number with its unit. The unit comes from the field metadata, or from the field name as a fallback. */
function withUnit(name: string, n: number, unit?: string): string | null {
  switch (unit) {
    case "MB":
      return megabytes(n);
    case "KB":
      return megabytes(n / 1000);
    case "GB":
      return megabytes(n * 1000);
    case "Kbps":
      if (n >= 1_000_000) return `${fix1(n / 1_000_000)} Gbps`;
      if (n >= 1000) return `${fix1(n / 1000)} Mbps`;
      return `${n.toLocaleString()} Kbps`;
    case "Mbps":
      return n >= 1000 ? `${fix1(n / 1000)} Gbps` : `${n.toLocaleString()} Mbps`;
  }
  switch (name) {
    case "memory":
    case "disk":
      return megabytes(n);
    case "voltage":
      return `${n} V`;
    case "amperage":
      return `${n} A`;
    case "maximum_draw":
    case "allocated_draw":
      return `${n} W`;
    case "max_utilization":
      return `${n}%`;
    case "u_height":
      return `${n}U`;
    default:
      return null;
  }
}

/** Fields that hold identifiers or years where thousands separators would be wrong. */
const RAW_NUMBER_FIELDS = new Set(["id", "vid", "asn", "identifier", "tunnel_id", "group_id", "channel_id", "position", "vc_position", "start", "end", "object_id", "weight", "mtu"]);

export const DASH = <span className="text-ink-300">—</span>;

export function isEmpty(v: unknown): boolean {
  return v === null || v === undefined || v === "" || (Array.isArray(v) && v.length === 0);
}

/** Text for a nested object: its display name, with the owning device or VM in front for components. */
export function objectText(o: Record<string, any>): string {
  const own = o.display ?? o.name ?? o.label ?? o.model ?? o.address ?? o.prefix ?? o.cid ?? o.username ?? (o.id !== undefined ? `#${o.id}` : "");
  const owner = o.device?.display ?? o.virtual_machine?.display;
  return owner && own !== owner ? `${owner} · ${own}` : String(own);
}

export type RenderCtx = {
  registry?: Registry;
  /** Builds an in-scope link ("/netbox/…" -> "/c/3/netbox/…"). */
  to: (path: string) => string;
  /** Tables truncate long text; detail pages wrap it. */
  compact?: boolean;
  /** Units of the record's own numeric fields, by field name (see metaUnits). */
  units?: Record<string, string>;
};

/** Link to a nested object's page when its type is in the registry, plain text otherwise. */
export function ObjectLink({ obj, text, ctx, mono }: { obj: Record<string, any>; text?: ReactNode; ctx: RenderCtx; mono?: boolean }) {
  const ref = refOf(obj);
  const label = text ?? objectText(obj);
  const cls = cx(mono && "font-mono text-[12.5px]", ctx.compact && "whitespace-nowrap");
  if (ref && ctx.registry?.byEndpoint[ref.endpoint]) {
    return <Link to={ctx.to(pagePath(ref.endpoint, ref.id))} className={cx("text-ink-900 underline-offset-2 hover:text-brand-700 hover:underline", cls)}>{label}</Link>;
  }
  return <span className={cls}>{label}</span>;
}

function Chip({ children, color }: { children: ReactNode; color?: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded bg-ink-100 px-1.5 py-0.5 text-[12px] text-ink-800">
      {color && HEX_COLOR.test(color) && <span className="size-2 rounded-full" style={{ backgroundColor: `#${color}` }} />}
      {children}
    </span>
  );
}

function scalarText(name: string, v: string | number, unit?: string): { text: string; mono: boolean } {
  if (typeof v === "number") {
    return { text: withUnit(name, v, unit) ?? (RAW_NUMBER_FIELDS.has(name) || name.endsWith("_id") ? String(v) : v.toLocaleString()), mono: false };
  }
  return { text: v, mono: MONO_FIELDS.has(name) || isAddress(v) };
}

/** Renders one value. `name` is the field it came from and only steers formatting. */
export function NbValue({ value, name = "", ctx }: { value: unknown; name?: string; ctx: RenderCtx }): ReactNode {
  if (isEmpty(value)) return DASH;

  if (typeof value === "boolean") {
    if (!ctx.compact) return value ? "Yes" : "No";
    return value
      ? <Check className="size-4 text-emerald-600" aria-label="Yes" />
      : <Minus className="size-4 text-ink-300" aria-label="No" />;
  }

  if (typeof value === "number") {
    return <span className="tabular-nums">{scalarText(name, value, ctx.units?.[name]).text}</span>;
  }

  if (typeof value === "string") {
    if (ISO_DATETIME.test(value)) {
      return <Tooltip content={timeAgo(value)}><span className="whitespace-nowrap">{fmtDateTime(value)}</span></Tooltip>;
    }
    if (ISO_DATE.test(value)) return <span className="whitespace-nowrap">{fmtDate(value + "T00:00:00")}</span>;
    if (name === "color" && HEX_COLOR.test(value)) {
      return (
        <span className="inline-flex items-center gap-2">
          <span className="size-3.5 rounded border border-ink-200" style={{ backgroundColor: `#${value}` }} />
          <span className="font-mono text-[12.5px] text-ink-600">#{value}</span>
        </span>
      );
    }
    if (/^https?:\/\//.test(value)) {
      return <a href={value} target="_blank" rel="noreferrer" className="break-all text-brand-700 hover:underline">{value}</a>;
    }
    const { text, mono } = scalarText(name, value);
    if (mono) return <span className="font-mono text-[12.5px] whitespace-nowrap">{text}</span>;
    if (ctx.compact) {
      // Short values stay on one line (the table scrolls sideways); long text is cut with the full value on hover.
      if (text.length > 48) return <span className="block max-w-[24rem] min-w-[12rem] truncate" title={text}>{text}</span>;
      return <span className="whitespace-nowrap">{text}</span>;
    }
    return <span className="whitespace-pre-wrap">{text}</span>;
  }

  if (Array.isArray(value)) {
    const shown = ctx.compact ? value.slice(0, 4) : value;
    return (
      <span className="inline-flex flex-wrap items-center gap-1">
        {shown.map((item, i) => {
          if (Array.isArray(item)) return <Chip key={i}>{item.join("–")}</Chip>;
          if (isChoice(item)) return <Chip key={i}>{item.label}</Chip>;
          if (item && typeof item === "object") {
            const o = item as Record<string, any>;
            return <Chip key={i} color={o.color}><ObjectLink obj={o} ctx={ctx} /></Chip>;
          }
          return <Chip key={i}>{String(item)}</Chip>;
        })}
        {shown.length < value.length && <span className="text-[12px] text-ink-500">+{value.length - shown.length}</span>}
      </span>
    );
  }

  if (isChoice(value)) {
    return STATE_FIELDS.has(name) ? <ChoiceBadge choice={value} /> : <span className={ctx.compact ? "whitespace-nowrap" : undefined}>{value.label}</span>;
  }

  if (typeof value === "object") {
    const o = value as Record<string, any>;
    if (o.id !== undefined || o.display !== undefined || o.url !== undefined) {
      const text = objectText(o);
      return <ObjectLink obj={o} ctx={ctx} mono={isAddress(text)} />;
    }
    // Free-form JSON (config context, custom data).
    const json = JSON.stringify(o, null, ctx.compact ? 0 : 2);
    if (ctx.compact) return <span className="block max-w-[20rem] truncate font-mono text-[12px] text-ink-600" title={json}>{json}</span>;
    return <pre className="max-h-72 overflow-auto rounded-md bg-ink-50 p-2 font-mono text-[12px] text-ink-800">{json}</pre>;
  }

  return String(value);
}

// ---------------------------------------------------------------- column paths

/**
 * Follows a registry column path ("site.name", "primary_ip4.address") into a record.
 * `owner` is the deepest nested object on the way, which is what the cell links to.
 */
export function resolvePath(row: Record<string, any>, path: string): { value: unknown; owner: Record<string, any> | null; leaf: string } {
  const parts = path.split(".");
  let cur: any = row;
  let owner: Record<string, any> | null = null;
  for (let i = 0; i < parts.length; i++) {
    if (cur === null || cur === undefined) return { value: null, owner: null, leaf: parts[parts.length - 1]! };
    if (i > 0 && typeof cur === "object" && !Array.isArray(cur)) owner = cur;
    cur = cur[parts[i]!];
  }
  return { value: cur, owner, leaf: parts[parts.length - 1]! };
}

/** One table cell for a registry column path. */
export function PathCell({ row, path, ctx }: { row: Record<string, any>; path: string; ctx: RenderCtx }): ReactNode {
  const { value, owner, leaf } = resolvePath(row, path);
  if (isEmpty(value)) return DASH;
  // A scalar reached through a nested object links to that object ("site.name" -> the site).
  if (owner && (typeof value === "string" || typeof value === "number")) {
    const { text, mono } = scalarText(leaf, value);
    const label = leaf === "display" ? objectText(owner) : text;
    return <ObjectLink obj={owner} text={label} ctx={ctx} mono={mono} />;
  }
  // Units belong to the record's own fields, not to fields of a nested object that happen to share a name.
  return <NbValue value={value} name={leaf} ctx={path.includes(".") ? { ...ctx, units: undefined } : ctx} />;
}
