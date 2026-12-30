// The dashboard's added cards (GET /dashboard/cards), counted from the same tables the other pages read, and the
// default layout an administrator can set. Fields and order follow server/internal/core/dashboard_cards.go.

import { AGENT_VERSION, clientName, devices, me, type DemoDevice } from "./base";
import { configurationStates } from "./configurations";
import { certificates, contacts, domains, isUnbilled, replies, software, ticketById, ticketRow, tickets, timeEntries } from "./psa";
import { alerts, patches, threats } from "./rmm";
import { daysAgo, dispatch, get, on } from "../server";

type Row = Record<string, any>;
type Scope = { mine: (r: { client_id?: unknown }) => boolean; dev: DemoDevice[]; query: URLSearchParams };

const top = (items: Row[], extra: Row = {}) => ({ items: items.slice(0, 20), total: items.length, ...extra });
const by = <T extends Row>(key: string, dir: 1 | -1 = 1) => (a: T, b: T) => dir * (String(a[key] ?? "") < String(b[key] ?? "") ? -1 : String(a[key] ?? "") > String(b[key] ?? "") ? 1 : 0);
const deviceOf = (d: DemoDevice) => ({ device_id: d.id, device_name: d.display_name ?? d.hostname, client_id: d.client_id, client_name: d.client_name });
/** A calendar day of the visitor, `n` days ago. */
const dayKey = (t: number) => { const d = new Date(t); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`; };
const lastDays = (n: number) => Array.from({ length: n }, (_, i) => { const d = new Date(); d.setDate(d.getDate() - (n - 1 - i)); return dayKey(d.getTime()); });
const tally = (values: string[]) => [...values.reduce((m, v) => m.set(v, (m.get(v) ?? 0) + 1), new Map<string, number>())].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
const items = (path: string, query: URLSearchParams) => (dispatch("GET", path, query, null) as { items: Row[] }).items;

const openTickets = (s: Scope): Row[] => tickets.filter((t) => s.mine(t) && t.status !== "resolved" && t.status !== "closed").map(ticketRow);
const PRIORITY = ["critical", "high", "medium", "low"];

const cards: Record<string, (s: Scope) => unknown> = {
  my_tickets: (s) => top(openTickets(s).filter((t) => t.assigned_to === me.id).sort((a, b) => PRIORITY.indexOf(a.priority) - PRIORITY.indexOf(b.priority) || by("updated_at", -1)(a, b))),
  unassigned_tickets: (s) => top(openTickets(s).filter((t) => !t.assigned_to).sort(by("created_at"))),
  late_tickets: (s) => top(openTickets(s).map((t): Row => ({
    ...t, target_at: [t.due_at, t.first_response_at ? null : t.response_due_at, t.sla_paused_at ? null : t.resolve_due_at].filter(Boolean).sort()[0],
  })).filter((t) => t.target_at && Date.parse(t.target_at) < Date.now() + 2 * 3600_000).sort(by("target_at"))),
  waiting_tickets: (s) => top(openTickets(s).filter((t) => t.status === "on_hold").map((t): Row => ({
    ...t, waiting_since: replies.filter((r) => r.ticket_id === t.id && r.kind === "public").map((r) => r.created_at).sort().at(-1) ?? t.created_at,
  })).sort(by("waiting_since"))),
  ticket_trend: (s) => {
    const own = tickets.filter((t) => s.mine(t));
    const on = (v: string | null, day: string) => !!v && dayKey(Date.parse(v)) === day;
    return { days: lastDays(30).map((day) => ({ day, opened: own.filter((t) => on(t.created_at, day)).length, closed: own.filter((t) => on(t.resolved_at ?? t.closed_at, day)).length })) };
  },
  my_time: () => {
    const own = timeEntries.filter((e) => e.user_id === me.id);
    const days = lastDays(7).map((day) => ({ day, minutes: own.filter((e) => dayKey(Date.parse(e.started_at)) === day).reduce((n, e) => n + e.minutes, 0) }));
    const sinceMonday = (new Date().getDay() + 6) % 7;
    return { today: days.at(-1)!.minutes, week: days.slice(6 - sinceMonday).reduce((n, d) => n + d.minutes, 0), timer_started_at: null, days };
  },
  unbilled_time: (s) => {
    const sums = new Map<number, Row>();
    for (const e of timeEntries.filter(isUnbilled)) {
      const client = (ticketById(e.ticket_id)?.client_id ?? e.client_id)!;
      if (!s.mine({ client_id: client })) continue;
      const row = sums.get(client) ?? { client_id: client, client_name: clientName(client), minutes: 0, oldest_at: e.started_at };
      sums.set(client, { ...row, minutes: row.minutes + e.minutes, oldest_at: e.started_at < row.oldest_at ? e.started_at : row.oldest_at });
    }
    const rows = [...sums.values()].sort((a, b) => b.minutes - a.minutes);
    return top(rows, { minutes: rows.reduce((n, r) => n + r.minutes, 0) });
  },

  alerts: (s) => top(alerts.filter((a) => a.status !== "resolved" && s.mine(a)).sort(by("triggered_at", -1))
    .map((a) => ({ ...a, device_name: devices.find((d) => d.id === a.device_id)?.hostname ?? null, client_name: clientName(a.client_id) }))),
  servers_offline: (s) => top(s.dev.filter((d) => d.role === "server" && !d.online).map((d) => ({ ...deviceOf(d), last_seen_at: d.last_seen_at, in_maintenance: d.in_maintenance }))),
  stale_devices: (s) => top(s.dev.filter((d) => !d.online && d.last_seen_at < daysAgo(30)).map((d) => ({ ...deviceOf(d), last_seen_at: d.last_seen_at }))),
  full_disks: (s) => top(s.dev.flatMap((d) => (d.metrics?.volumes ?? []).filter((v) => v.free <= v.total * 0.1)
    .map((v) => ({ ...deviceOf(d), online: d.online, volume: v.name, free: v.free, total: v.total, used_percent: 100 * (1 - v.free / v.total) }))).sort((a, b) => b.used_percent - a.used_percent)),
  restarts: (s) => top(s.dev.filter((d) => d.reboot_pending).map((d) => ({ ...deviceOf(d), online: d.online, reboot_pending_since: daysAgo(2 + (d.id % 6)) })).sort(by("reboot_pending_since"))),
  new_devices: () => top([]),
  device_types: (s) => ({
    types: tally(s.dev.map((d) => d.device_type)).map(([type, n]) => ({ type, devices: n })),
    systems: tally(s.dev.map((d) => d.os_name)).slice(0, 8).map(([name, n]) => ({ name, devices: n })),
  }),
  agent_versions: (s) => ({
    versions: tally(s.dev.map((d) => d.agent_version)).map(([version, n]) => ({ version, devices: n })),
    latest: { version: AGENT_VERSION, rollout_state: "active", rollout_stage: "all", halted_reason: null },
  }),
  failed_updates: (s) => {
    const failed = patches.filter((p) => p.status === "failed" && s.dev.some((d) => d.id === p.device_id));
    return top(tally(failed.map((p) => p.update_id)).map(([id, n]) => {
      const p = failed.find((x) => x.update_id === id)!;
      const d = devices.find((x) => x.id === p.device_id)!;
      return { kind: p.kind, update_id: id, title: p.title, kb: p.kb, failure_code: /0x[0-9a-f]{8}/i.exec(p.error ?? "")?.[0] ?? null, devices: n, failed_at: p.last_failed_at ?? p.detected_at,
        ...(n === 1 ? { device_id: d.id, device_name: d.hostname, client_id: d.client_id } : { device_id: null, device_name: null, client_id: null }) };
    }));
  },
  most_updates: (s) => top(s.dev.map((d) => ({ ...deviceOf(d), online: d.online, pending: patches.filter((p) => p.device_id === d.id && ["pending", "approved"].includes(p.status)).length }))
    .filter((d) => d.pending).sort((a, b) => b.pending - a.pending)),
  threats: (s) => top(threats.filter((t) => t.status === "active").flatMap((t) => {
    const d = s.dev.find((x) => x.id === t.device_id);
    return d ? [{ ...deviceOf(d), id: t.id, name: t.name, severity: t.severity, detected_at: t.detected_at }] : [];
  }), { locked: top(s.dev.filter((d) => d.isolation_actual).map((d) => ({ ...deviceOf(d), isolation_changed_at: null, isolation_reason: d.isolation_reason }))) }),
  remote_sessions: () => top([]),
  backup_problems: (s) => {
    const all = items("/rmm/backups", s.query);
    return top(all.filter((b) => ["failed", "blocked", "missed", "warning"].includes(b.health)), { monitors: all.length });
  },
  configuration_failures: (s) => top(tally(s.dev.flatMap((d) => configurationStates(d).filter((c) => c.state === "failed").map((c) => c.name)))
    .map(([name, n]) => ({ id: items("/rmm/configurations", new URLSearchParams()).find((g) => g.name === name)?.id, name, devices: n, since: daysAgo(1) }))),
  admin_requests: (s) => top(items("/jit/requests", s.query).filter((r) => ["awaiting_approval", "awaiting_confirmation"].includes(r.state)).sort(by("created_at"))),

  renewals: (s) => top([
    ...domains.map((r): Row => ({ ...r, kind: "domain" })), ...certificates.map((r): Row => ({ ...r, kind: "certificate" })), ...software.map((r): Row => ({ ...r, kind: "software" })),
  ].filter((r) => r.expires_at && Date.parse(r.expires_at) < Date.now() + 45 * 86400_000 && s.mine(r)).sort(by("expires_at"))
    .map(({ kind, id, name, expires_at, client_id }) => ({ kind, id, name, expires_at, client_id, client_name: clientName(client_id) }))),
  contacts: (s) => top(contacts.filter((k) => s.mine(k)).sort((a, b) => Number(!!b.is_primary) - Number(!!a.is_primary) || Number(!!b.is_technical) - Number(!!a.is_technical) || by("name")(a, b))
    .map((k): Row => ({ ...k, phone: k.phone || k.mobile }))),
  server: () => ({ email_failed: 0, email_retrying: 0 }),
};

let shared: Row = {};

export function register() {
  get("/dashboard/cards", (c) => {
    const client = Number(c.query.get("client_id")) || null;
    const scope: Scope = {
      mine: (r) => !client || r.client_id === client,
      dev: devices.filter((d) => !client || d.client_id === client),
      query: new URLSearchParams(client ? { client_id: String(client) } : {}),
    };
    return { cards: Object.fromEntries((c.query.get("cards") ?? "").split(",").filter((n) => cards[n]).map((n) => [n, cards[n]!(scope)])) };
  });
  get("/settings/dashboard", () => shared);
  on("PUT", "/settings/dashboard", (c) => (shared = c.body ?? {}));
}
