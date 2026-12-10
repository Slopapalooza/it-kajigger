// SLA state of a ticket: the badge in ticket lists and the card on the ticket page.
import { useQuery } from "@tanstack/react-query";
import { AlarmClock, CheckCircle2, PauseCircle, XCircle } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Badge, Card, Select, Tooltip, type Tone } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useIsAdmin } from "@/lib/scope";
import type { TicketCtx } from "./Thread";
import { EditLink } from "./EditLink";
import type { Ticket } from "./types";

export type SlaPolicyRow = { id: number; name: string; is_default: boolean };

/** "in 25m", "in 3h 10m", "2d ago" */
export function until(ts: string): string {
  const ms = new Date(ts).getTime() - Date.now();
  const abs = Math.abs(ms);
  const m = Math.round(abs / 60000);
  const text = m < 60 ? `${m}m` : m < 60 * 48 ? `${Math.floor(m / 60)}h${m % 60 ? ` ${m % 60}m` : ""}` : `${Math.round(m / 1440)}d`;
  return ms >= 0 ? `in ${text}` : `${text} ago`;
}

type SlaState = { label: string; tone: Tone; tip: string } | null;

/** The one thing to show about a ticket's SLA in a list. */
export function slaState(t: Ticket): SlaState {
  if (!t.sla_policy_id) return null;
  const open = t.status !== "resolved" && t.status !== "closed";
  if (t.sla_response_breached || t.sla_resolve_breached) {
    return { label: "Missed", tone: "red", tip: t.sla_response_breached ? "The first response target was missed." : "The resolution target was missed." };
  }
  if (!open) {
    if (t.resolve_due_at && t.resolved_at && new Date(t.resolved_at) > new Date(t.resolve_due_at)) return { label: "Late", tone: "red", tip: "Resolved after the target." };
    return t.resolve_due_at ? { label: "Met", tone: "green", tip: "Resolved within the target." } : null;
  }
  if (t.sla_paused_at) return { label: "Paused", tone: "gray", tip: "On hold: the resolution clock is stopped." };
  const due = !t.first_response_at && t.response_due_at ? t.response_due_at : t.resolve_due_at;
  if (!due) return null;
  const left = new Date(due).getTime() - Date.now();
  const what = !t.first_response_at && t.response_due_at ? "First response" : "Resolution";
  return { label: until(due), tone: left < 0 ? "red" : left < 3_600_000 ? "yellow" : "gray", tip: `${what} due ${fmtDateTime(due)}` };
}

export function SlaBadge({ ticket }: { ticket: Ticket }) {
  const s = slaState(ticket);
  if (!s) return <span className="text-ink-300">—</span>;
  return <Tooltip content={s.tip}><span><Badge tone={s.tone}>{s.label}</Badge></span></Tooltip>;
}

function Target({ label, due, done, breached, paused }: { label: string; due: string | null; done: string | null; breached: boolean; paused?: boolean }) {
  if (!due) return <div className="flex justify-between text-[13px]"><span className="text-ink-600">{label}</span><span className="text-ink-400">No target</span></div>;
  const late = done ? new Date(done) > new Date(due) : breached;
  let state: React.ReactNode;
  if (done) state = late
    ? <span className="inline-flex items-center gap-1 text-red-700"><XCircle className="size-3.5" />Missed</span>
    : <span className="inline-flex items-center gap-1 text-emerald-700"><CheckCircle2 className="size-3.5" />Met</span>;
  else if (paused) state = <span className="inline-flex items-center gap-1 text-ink-500"><PauseCircle className="size-3.5" />Paused</span>;
  else state = <span className={late ? "inline-flex items-center gap-1 font-medium text-red-700" : "inline-flex items-center gap-1 text-ink-700"}><AlarmClock className="size-3.5" />{late ? `Overdue ${until(due).replace(" ago", "")}` : `Due ${until(due)}`}</span>;
  return (
    <div className="text-[13px]">
      <div className="flex justify-between gap-2"><span className="text-ink-600">{label}</span>{state}</div>
      <div className="text-right text-[12px] text-ink-400">{fmtDateTime(due)}</div>
    </div>
  );
}

export function SlaCard({ ctx }: { ctx: TicketCtx }) {
  const t = ctx.ticket;
  const [editing, setEditing] = useState(false);
  const policies = useQuery({ queryKey: ["list", "/sla/policies"], queryFn: () => api.get<List<SlaPolicyRow>>("/sla/policies"), enabled: editing });
  const isAdmin = useIsAdmin();
  const resolvedAt = t.resolved_at ?? (t.status === "closed" ? t.closed_at : null);
  return (
    <Card title="SLA" help="Response and resolution targets from the ticket's SLA policy, counted in the policy's business hours. A new ticket gets its client's policy, or the default one." actions={ctx.canEdit && !editing ? <EditLink label="Change SLA policy" onClick={() => setEditing(true)} /> : undefined}>
      {editing ? (
        <div className="space-y-2">
          <Select value={t.sla_policy_id ?? ""} autoFocus onBlur={() => setEditing(false)}
            onChange={(e) => { void ctx.patch({ sla_policy_id: e.target.value ? Number(e.target.value) : null }, "SLA policy changed"); setEditing(false); }}>
            <option value="">No SLA</option>
            {(policies.data?.items ?? []).map((p) => <option key={p.id} value={p.id}>{p.name}{p.is_default ? " (default)" : ""}</option>)}
          </Select>
          {isAdmin && <Link to="/admin/sla" onMouseDown={(e) => e.preventDefault()} className="inline-block text-[12.5px] font-medium text-brand-700 hover:underline">Manage SLA policies</Link>}
        </div>
      ) : !t.sla_policy_id ? (
        <p className="text-[13px] text-ink-500">No SLA applies to this ticket.</p>
      ) : (
        <div className="space-y-2.5">
          <p className="text-[13px] font-medium text-ink-800">{t.sla_policy_name}</p>
          <Target label="First response" due={t.response_due_at} done={t.first_response_at} breached={t.sla_response_breached} />
          <Target label="Resolution" due={t.resolve_due_at} done={resolvedAt} breached={t.sla_resolve_breached} paused={!!t.sla_paused_at} />
        </div>
      )}
    </Card>
  );
}

/** The project a ticket belongs to, and changing it. */
export function ProjectCard({ ctx }: { ctx: TicketCtx }) {
  const t = ctx.ticket as Ticket & { project_id?: number | null };
  const [editing, setEditing] = useState(false);
  const projects = useQuery({
    queryKey: ["list", "/projects", t.client_id, "ticket"],
    queryFn: () => api.get<List<{ id: number; name: string; status: string }>>("/projects", { client_id: t.client_id ?? undefined, limit: 500 }),
    enabled: !!t.client_id && (editing || !!t.project_id),
  });
  if (!t.client_id || (!t.project_id && !ctx.canEdit)) return null;
  const current = projects.data?.items.find((p) => p.id === t.project_id);
  return (
    <Card title="Project" actions={ctx.canEdit && !editing ? <EditLink label={t.project_id ? "Change project" : "Add to a project"} onClick={() => setEditing(true)} /> : undefined}>
      {editing ? (
        <Select value={t.project_id ?? ""} autoFocus onBlur={() => setEditing(false)}
          onChange={(e) => { void ctx.patch({ project_id: e.target.value ? Number(e.target.value) : null }, "Project changed"); setEditing(false); }}>
          <option value="">No project</option>
          {(projects.data?.items ?? []).filter((p) => !["completed", "canceled"].includes(p.status) || p.id === t.project_id).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </Select>
      ) : t.project_id ? (
        <Link to={`/c/${t.client_id}/projects/${t.project_id}`} className="text-[13px] font-medium text-brand-700 hover:underline">{current?.name ?? "Open the project"}</Link>
      ) : (
        <p className="text-[13px] text-ink-500">Not part of a project.</p>
      )}
    </Card>
  );
}
