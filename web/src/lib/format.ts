// Display formatting helpers shared by all pages.

const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

export function parseDate(v: unknown): Date | null {
  if (!v) return null;
  // A plain date (2027-03-31) is a calendar day, not UTC midnight: read it as local so it never shows the day before.
  const day = typeof v === "string" ? /^(\d{4})-(\d{2})-(\d{2})$/.exec(v) : null;
  if (day) return new Date(Number(day[1]), Number(day[2]) - 1, Number(day[3]));
  const d = new Date(v as string);
  return isNaN(d.getTime()) ? null : d;
}

/** "3 minutes ago", "in 2 days". */
export function timeAgo(v: unknown): string {
  const d = parseDate(v);
  if (!d) return "never";
  const diff = (d.getTime() - Date.now()) / 1000;
  const abs = Math.abs(diff);
  if (abs < 45) return "just now";
  const units: [number, Intl.RelativeTimeFormatUnit][] = [
    [60, "second"], [60, "minute"], [24, "hour"], [7, "day"], [4.345, "week"], [12, "month"], [Infinity, "year"],
  ];
  let n = diff;
  for (const [step, unit] of units) {
    if (Math.abs(n) < step) return rtf.format(Math.round(n), unit);
    n /= step;
  }
  return d.toLocaleDateString();
}

export function fmtDate(v: unknown): string {
  const d = parseDate(v);
  return d ? d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "";
}

export function fmtDateTime(v: unknown): string {
  const d = parseDate(v);
  return d ? d.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) : "";
}

/** Value for <input type="date"> from an API date/timestamp. */
export function dateInput(v: unknown): string {
  return typeof v === "string" ? v.slice(0, 10) : "";
}

/** Value for <input type="date">: today in the browser's time zone, or that many days later. */
export function dayInput(later = 0): string {
  const d = new Date();
  d.setDate(d.getDate() + later);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

export function fmtBytes(n: unknown, digits = 1): string {
  const v = Number(n);
  if (!isFinite(v) || v <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(v) / Math.log(1024)));
  return `${(v / 1024 ** i).toFixed(i === 0 ? 0 : digits)} ${units[i]}`;
}

export function fmtDuration(seconds: unknown): string {
  let s = Math.max(0, Math.floor(Number(seconds) || 0));
  const d = Math.floor(s / 86400);
  s -= d * 86400;
  const h = Math.floor(s / 3600);
  s -= h * 3600;
  const m = Math.floor(s / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  if (m) return `${m}m`;
  return `${s - m * 60}s`;
}

/** How long nobody used a device, as the agent reports it (metrics.idle_seconds). */
export function fmtIdle(seconds: number): string {
  return seconds < 60 ? "less than a minute" : fmtDuration(seconds);
}

export function fmtMinutes(min: unknown): string {
  const m = Number(min) || 0;
  if (m < 60) return `${m}m`;
  return `${Math.floor(m / 60)}h ${m % 60 ? (m % 60) + "m" : ""}`.trim();
}

/** Days until a date (negative when past). null when no date. */
export function daysUntil(v: unknown): number | null {
  const d = parseDate(v);
  return d ? Math.ceil((d.getTime() - Date.now()) / 86400000) : null;
}

export function titleCase(s: unknown): string {
  return String(s ?? "")
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function plural(n: number, one: string, many = one + "s"): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

export function initials(name: string): string {
  return name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0]!.toUpperCase())
    .join("");
}

/**
 * A web address that is safe to put in an href, or null. Only http and https pass, so a stored or remote value such
 * as `javascript:...` never becomes a clickable link, whatever the server checked.
 */
export function httpUrl(v: unknown): string | null {
  return typeof v === "string" && /^https?:\/\/[^\s]/i.test(v.trim()) ? v.trim() : null;
}
