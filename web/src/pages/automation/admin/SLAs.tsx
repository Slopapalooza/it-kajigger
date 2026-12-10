// SLAs: business-hours calendars and SLA policies (first response and resolution targets by priority).
import { useQuery } from "@tanstack/react-query";
import { CalendarClock, Gauge, Pencil, Plus, Star, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Badge, Button, Card, Checkbox, EmptyState, ErrorNote, Field, Input, Loading, Modal, PageHeader, Select, Switch, Tabs, Textarea, useFeedback, type MenuItem } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useInvalidate } from "@/lib/scope";
import { AdminOnly, RowMenu, StringList } from "../shared";

type Calendar = { id: number; name: string; timezone: string; hours: Record<string, [string, string][]>; holidays: string[]; policies: number };
type Policy = {
  id: number; name: string; description: string | null; calendar_id: number | null; calendar_name: string | null; pause_on_hold: boolean; escalate_to: string[]; is_default: boolean;
  response_low: number | null; response_medium: number | null; response_high: number | null; response_critical: number | null;
  resolve_low: number | null; resolve_medium: number | null; resolve_high: number | null; resolve_critical: number | null;
  clients: number; open_tickets: number;
};

const PRIOS = ["critical", "high", "medium", "low"] as const;
const DAYS = [["mon", "Monday"], ["tue", "Tuesday"], ["wed", "Wednesday"], ["thu", "Thursday"], ["fri", "Friday"], ["sat", "Saturday"], ["sun", "Sunday"]] as const;

/** Minutes as "1h 30m", "2d" style text. */
export function fmtTarget(min: number | null): string {
  if (!min) return "—";
  if (min % 1440 === 0) return `${min / 1440}d`;
  const h = Math.floor(min / 60), m = min % 60;
  return h ? `${h}h${m ? ` ${m}m` : ""}` : `${m}m`;
}

/** Hours and minutes inputs for a target in minutes (empty = no target). */
function TargetInput({ value, onChange, label }: { value: number | null; onChange: (v: number | null) => void; label: string }) {
  const h = value ? Math.floor(value / 60) : "";
  const m = value ? value % 60 : "";
  const set = (hh: string, mm: string) => {
    const total = (Number(hh) || 0) * 60 + (Number(mm) || 0);
    onChange(total > 0 ? total : null);
  };
  return (
    <div className="flex items-center gap-1" aria-label={label}>
      <Input inputMode="numeric" value={h} onChange={(e) => set(e.target.value.replace(/\D/g, ""), String(m))} className="h-8! w-14! px-2! text-right" placeholder="—" aria-label={`${label} hours`} />
      <span className="text-[12px] text-ink-500">h</span>
      <Input inputMode="numeric" value={m} onChange={(e) => set(String(h), e.target.value.replace(/\D/g, ""))} className="h-8! w-12! px-2! text-right" placeholder="0" aria-label={`${label} minutes`} />
      <span className="text-[12px] text-ink-500">m</span>
    </div>
  );
}

function PolicyDialog({ open, onClose, policy, calendars, onSaved }: { open: boolean; onClose: () => void; policy: Policy | null; calendars: Calendar[]; onSaved: () => void }) {
  const { toast } = useFeedback();
  const blank = { name: "", description: "", calendar_id: calendars[0]?.id ?? null, pause_on_hold: true, escalate_to: [] as string[], is_default: false,
    response_low: 480, response_medium: 240, response_high: 60, response_critical: 30, resolve_low: 2700, resolve_medium: 1620, resolve_high: 540, resolve_critical: 240 } as Record<string, any>;
  const [form, setForm] = useState<Record<string, any>>(blank);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (open) { setError(null); setForm(policy ? { ...policy } : blank); } }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (k: string, v: unknown) => setForm({ ...form, [k]: v });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!String(form.name ?? "").trim()) return setError(new Error("Enter a name."));
    setBusy(true);
    const body: Record<string, unknown> = { name: form.name, description: form.description ?? "", calendar_id: form.calendar_id, pause_on_hold: form.pause_on_hold,
      escalate_to: form.escalate_to, is_default: form.is_default };
    for (const p of PRIOS) for (const k of ["response", "resolve"]) body[`${k}_${p}`] = form[`${k}_${p}`] ?? null;
    try {
      if (policy) await api.patch(`/sla/policies/${policy.id}`, body);
      else await api.post("/sla/policies", body);
      toast(policy ? "SLA policy saved. Open tickets using it were recalculated." : "SLA policy created");
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} size="lg" title={policy ? `Edit ${policy.name}` : "New SLA policy"}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" type="submit" form="policy-form" loading={busy}>{policy ? "Save" : "Create policy"}</Button></>}>
      <form id="policy-form" onSubmit={submit} className="space-y-4">
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Name" required><Input value={form.name ?? ""} onChange={(e) => set("name", e.target.value)} placeholder="Managed services" /></Field>
          <Field label="Counts time during" hint="Targets count only working minutes of this calendar.">
            <Select value={form.calendar_id ?? ""} onChange={(e) => set("calendar_id", e.target.value ? Number(e.target.value) : null)}>
              <option value="">Every hour (24x7)</option>
              {calendars.map((c) => <option key={c.id} value={c.id}>{c.name} ({c.timezone})</option>)}
            </Select>
          </Field>
          <Field label="Description" className="sm:col-span-2"><Textarea rows={2} value={form.description ?? ""} onChange={(e) => set("description", e.target.value)} /></Field>
        </div>
        <div className="overflow-x-auto rounded-lg border border-ink-200">
          <table className="w-full text-[13px]">
            <thead><tr className="border-b border-ink-100 bg-ink-50/60 text-left text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
              <th className="px-3 py-2">Priority</th><th className="px-3 py-2">First response within</th><th className="px-3 py-2">Resolved within</th>
            </tr></thead>
            <tbody>
              {PRIOS.map((p) => (
                <tr key={p} className="border-b border-ink-100 last:border-0">
                  <td className="px-3 py-2 font-medium capitalize text-ink-800">{p}</td>
                  <td className="px-3 py-1.5"><TargetInput label={`${p} first response`} value={form[`response_${p}`] ?? null} onChange={(v) => set(`response_${p}`, v)} /></td>
                  <td className="px-3 py-1.5"><TargetInput label={`${p} resolution`} value={form[`resolve_${p}`] ?? null} onChange={(v) => set(`resolve_${p}`, v)} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="text-[12px] text-ink-500">Working time: a 9-hour business day means "1 day" is 9h. Leave a target empty for no target at that priority.</p>
        <Checkbox checked={!!form.pause_on_hold} onChange={(v) => set("pause_on_hold", v)} label="Stop the resolution clock while a ticket is on hold (waiting on the client)" />
        <div>
          <span className="mb-1 block text-[13px] font-medium text-ink-700">When a target is missed, also email</span>
          <StringList value={form.escalate_to ?? []} onChange={(v) => set("escalate_to", v)} placeholder="manager@example.com" addLabel="Add address" emptyText="Only the assignee"
            validate={(v) => (/^\S+@\S+\.\S+$/.test(v) ? null : "Enter an email address")} />
        </div>
        <Switch checked={!!form.is_default} onChange={(v) => set("is_default", v)} label="Default policy for clients without one" />
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

type CalForm = { name: string; timezone: string; days: Record<string, { on: boolean; start: string; end: string }>; holidays: string[] };

function CalendarDialog({ open, onClose, cal, onSaved }: { open: boolean; onClose: () => void; cal: Calendar | null; onSaved: () => void }) {
  const { toast } = useFeedback();
  const zones = useMemo(() => {
    try { return (Intl as any).supportedValuesOf("timeZone") as string[]; } catch { return ["UTC"]; }
  }, []);
  const toForm = (c: Calendar | null): CalForm => ({
    name: c?.name ?? "", timezone: c?.timezone ?? Intl.DateTimeFormat().resolvedOptions().timeZone ?? "UTC", holidays: c?.holidays ?? [],
    days: Object.fromEntries(DAYS.map(([k]) => {
      const span = c?.hours?.[k]?.[0];
      return [k, span ? { on: true, start: span[0], end: span[1] } : { on: !c && !["sat", "sun"].includes(k), start: "08:00", end: "17:00" }];
    })),
  });
  const [form, setForm] = useState<CalForm>(toForm(null));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (open) { setError(null); setForm(toForm(cal)); } }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) return setError(new Error("Enter a name."));
    const hours: Record<string, [string, string][]> = {};
    for (const [k] of DAYS) {
      const d = form.days[k]!;
      if (d.on) {
        if (d.end <= d.start && d.end !== "24:00") return setError(new Error("Each day must end after it starts."));
        hours[k] = [[d.start, d.end]];
      }
    }
    setBusy(true);
    try {
      const body = { name: form.name, timezone: form.timezone, hours, holidays: form.holidays };
      if (cal) await api.patch(`/sla/calendars/${cal.id}`, body);
      else await api.post("/sla/calendars", body);
      toast("Business hours saved");
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title={cal ? `Edit ${cal.name}` : "New business hours"}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" type="submit" form="cal-form" loading={busy}>Save</Button></>}>
      <form id="cal-form" onSubmit={submit} className="space-y-4">
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Name" required><Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
          <Field label="Time zone">
            <Select value={form.timezone} onChange={(e) => setForm({ ...form, timezone: e.target.value })}>
              {zones.map((z) => <option key={z} value={z}>{z}</option>)}
            </Select>
          </Field>
        </div>
        <div className="space-y-1.5">
          {DAYS.map(([k, label]) => {
            const d = form.days[k]!;
            const setDay = (p: Partial<typeof d>) => setForm({ ...form, days: { ...form.days, [k]: { ...d, ...p } } });
            return (
              <div key={k} className="flex items-center gap-3">
                <div className="w-32"><Checkbox checked={d.on} onChange={(on) => setDay({ on })} label={label} /></div>
                {d.on ? (
                  <div className="flex items-center gap-2 text-[13px]">
                    <Input type="time" value={d.start} onChange={(e) => setDay({ start: e.target.value })} className="h-8! w-28!" aria-label={`${label} start`} />
                    <span className="text-ink-500">to</span>
                    <Input type="time" value={d.end === "24:00" ? "23:59" : d.end} onChange={(e) => setDay({ end: e.target.value === "23:59" ? "24:00" : e.target.value })} className="h-8! w-28!" aria-label={`${label} end`} />
                  </div>
                ) : <span className="text-[13px] text-ink-400">Closed</span>}
              </div>
            );
          })}
        </div>
        <div>
          <span className="mb-1 block text-[13px] font-medium text-ink-700">Holidays</span>
          <StringList value={form.holidays} onChange={(holidays) => setForm({ ...form, holidays })} placeholder="2026-12-25" addLabel="Add date" emptyText="None"
            validate={(v) => (/^\d{4}-\d{2}-\d{2}$/.test(v) ? null : "Enter a date like 2026-12-25")} />
        </div>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function SLAsPage() {
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const [tab, setTab] = useState("policies");
  const policies = useQuery({ queryKey: ["list", "/sla/policies"], queryFn: () => api.get<List<Policy>>("/sla/policies") });
  const calendars = useQuery({ queryKey: ["list", "/sla/calendars"], queryFn: () => api.get<List<Calendar>>("/sla/calendars") });
  const [editPolicy, setEditPolicy] = useState<Policy | null | undefined>(undefined);
  const [editCal, setEditCal] = useState<Calendar | null | undefined>(undefined);
  const refresh = () => invalidate("list");
  const remove = async (path: string, name: string) => {
    if (!(await confirm({ title: `Delete ${name}?`, message: "Tickets that used it keep their due times but are no longer recalculated.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await api.del(path);
      toast("Deleted");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const makeDefault = async (p: Policy) => {
    try {
      await api.patch(`/sla/policies/${p.id}`, { is_default: true });
      toast(`${p.name} is the default`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  if (policies.error || calendars.error) return <ErrorNote error={policies.error ?? calendars.error} />;
  if (policies.isLoading || calendars.isLoading) return <Loading />;
  const cals = calendars.data?.items ?? [];
  return (
    <>
      <PageHeader icon={Gauge} title="SLAs" subtitle="A ticket takes its client's policy, or the default, when it is created."
        actions={tab === "policies"
          ? <Button variant="primary" icon={Plus} onClick={() => setEditPolicy(null)}>New policy</Button>
          : <Button variant="primary" icon={Plus} onClick={() => setEditCal(null)}>New business hours</Button>} />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: "policies", label: "Policies" }, { id: "calendars", label: "Business hours" }]}>
        {tab === "policies" && ((policies.data?.items ?? []).length === 0 ? (
          <EmptyState icon={Gauge} title="No SLA policies" action={<Button variant="primary" icon={Plus} onClick={() => setEditPolicy(null)}>New policy</Button>} />
        ) : (
          <div className="grid items-start gap-3 lg:grid-cols-2">
            {(policies.data?.items ?? []).map((p) => {
              const menu: MenuItem[] = [
                { label: "Edit", icon: Pencil, onSelect: () => setEditPolicy(p) },
                { label: "Make default", icon: Star, disabled: p.is_default, onSelect: () => void makeDefault(p) },
                "separator",
                { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(`/sla/policies/${p.id}`, p.name) },
              ];
              return (
                <Card key={p.id} title={<span className="flex items-center gap-2 normal-case">{p.name}{p.is_default && <Badge tone="brand">Default</Badge>}</span>}
                  help={p.calendar_name ? `Targets count working time only, by the ${p.calendar_name} calendar.` : "Targets count every hour of the day, every day."} actions={<RowMenu label={`Actions for ${p.name}`} items={menu} />}>
                  {p.description && <p className="mb-2 text-[13px] text-ink-600">{p.description}</p>}
                  <table className="w-full text-[13px]">
                    <thead><tr className="text-left text-[11px] text-ink-500"><th className="py-1 font-medium">Priority</th><th className="py-1 font-medium">First response</th><th className="py-1 font-medium">Resolution</th></tr></thead>
                    <tbody>{PRIOS.map((pr) => (
                      <tr key={pr}><td className="py-0.5 capitalize">{pr}</td><td className="py-0.5 tabular-nums">{fmtTarget(p[`response_${pr}` as keyof Policy] as number | null)}</td><td className="py-0.5 tabular-nums">{fmtTarget(p[`resolve_${pr}` as keyof Policy] as number | null)}</td></tr>
                    ))}</tbody>
                  </table>
                  <p className="mt-2 text-[12.5px] text-ink-500">
                    Clock: {p.calendar_name ?? "24x7"}{p.pause_on_hold ? ", stopped while on hold" : ""} · {plural(p.clients, "client")} · {plural(p.open_tickets, "open ticket")}
                  </p>
                </Card>
              );
            })}
          </div>
        ))}
        {tab === "calendars" && (cals.length === 0 ? (
          <EmptyState icon={CalendarClock} title="No business hours" action={<Button variant="primary" icon={Plus} onClick={() => setEditCal(null)}>New business hours</Button>}>
            Policies without business hours count around the clock.
          </EmptyState>
        ) : (
          <div className="grid items-start gap-3 lg:grid-cols-2">
            {cals.map((c) => (
              <Card key={c.id} title={<span className="flex items-center gap-2 normal-case"><CalendarClock className="size-4 text-ink-400" />{c.name}</span>}
                actions={<RowMenu label={`Actions for ${c.name}`} items={[{ label: "Edit", icon: Pencil, onSelect: () => setEditCal(c) }, "separator", { label: "Delete", icon: Trash2, danger: true, disabled: c.policies > 0, onSelect: () => void remove(`/sla/calendars/${c.id}`, c.name) }]} />}>
                <p className="mb-2 text-[13px] font-medium text-ink-700">{c.timezone}</p>
                <div className="grid grid-cols-[6rem_1fr] gap-y-0.5 text-[13px]">
                  {DAYS.map(([k, label]) => (
                    <div key={k} className="contents"><span className="text-ink-600">{label}</span><span className={c.hours[k] ? "text-ink-800" : "text-ink-400"}>{c.hours[k]?.map((s) => `${s[0]}–${s[1]}`).join(", ") ?? "Closed"}</span></div>
                  ))}
                </div>
                {c.holidays.length > 0 && <p className="mt-2 text-[12.5px] text-ink-500">{plural(c.holidays.length, "holiday")}: {c.holidays.slice(0, 4).join(", ")}{c.holidays.length > 4 ? ", …" : ""}</p>}
              </Card>
            ))}
          </div>
        ))}
      </Tabs>
      <PolicyDialog open={editPolicy !== undefined} onClose={() => setEditPolicy(undefined)} policy={editPolicy ?? null} calendars={cals} onSaved={refresh} />
      <CalendarDialog open={editCal !== undefined} onClose={() => setEditCal(undefined)} cal={editCal ?? null} onSaved={refresh} />
    </>
  );
}

export default function SLAs() {
  return <AdminOnly><SLAsPage /></AdminOnly>;
}
