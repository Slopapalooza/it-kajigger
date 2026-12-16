// Time tracking: work types, logging time, the running timer, and the weekly timesheet.
// Single company mode tracks time without billing: no billable flags, rates, or invoice numbers.
import { useQuery } from "@tanstack/react-query";
import { ChevronLeft, ChevronRight, Clock, Pencil, Play, Plus, Settings, Square, Timer as TimerIcon, Trash2 } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import { Badge, Button, Card, Checkbox, cx, ErrorNote, Field, HelpTip, Input, Loading, Menu, Modal, PageHeader, Select, Textarea, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtMinutes } from "@/lib/format";
import { ScopeNote } from "@/layout/AppShell";
import { can, useCanWrite, useInvalidate, useMode, useScope, useUser } from "@/lib/scope";
import { AdminOnly, RowMenu } from "@/pages/automation/shared";
import { RecordForm, type FieldDef } from "@/components/form";
import { ClientSelect } from "../pickers";

export type WorkType = { id: number; name: string; description: string | null; rate: number | null; rate_multiplier: number; billable: boolean; is_default: boolean; archived_at: string | null };
export type TimeEntry = {
  id: number; user_id: number | null; user_name: string | null; ticket_id: number | null; ticket_number: number | null; ticket_subject: string | null;
  client_id: number | null; client_name: string | null; reply_id: number | null; work_type_id: number | null; work_type_name: string | null;
  started_at: string; minutes: number; notes: string | null; billable: boolean; entry_billable: boolean; invoice_id: number | null; invoice_number: string | null;
  agreement_id?: number | null; agreement_name?: string | null;
};
export type Timer = {
  user_id: number; ticket_id: number | null; ticket_number: number | null; ticket_subject: string | null; client_id: number | null; client_name: string | null;
  work_type_id: number | null; work_type_name: string | null; notes: string | null; started_at: string; seconds: number;
};

export function useWorkTypes() {
  return useQuery({ queryKey: ["list", "/work-types"], queryFn: () => api.get<List<WorkType>>("/work-types", { limit: 200 }), staleTime: 60_000 });
}

export function WorkTypeSelect({ value, onChange, className }: { value: number | null; onChange: (v: number | null) => void; className?: string }) {
  const { data } = useWorkTypes();
  const { single } = useMode(); // nothing is billed in single company mode
  const types = data?.items ?? [];
  const def = types.find((t) => t.is_default);
  return (
    <Select value={value ?? def?.id ?? ""} onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)} className={className} aria-label="Work type">
      {types.map((t) => <option key={t.id} value={t.id}>{t.name}{t.billable || single ? "" : " (not billed)"}</option>)}
    </Select>
  );
}

/** "1:05:09" for a running timer. */
function clock(seconds: number): string {
  const h = Math.floor(seconds / 3600), m = Math.floor((seconds % 3600) / 60), s = seconds % 60;
  return `${h}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

export function useTimer() {
  return useQuery({ queryKey: ["timer"], queryFn: () => api.get<{ timer: Timer | null }>("/time/timer"), refetchInterval: 60_000, staleTime: 10_000 });
}

/** Start a timer (stopping and logging a running one). */
export function useStartTimer() {
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  return async (body: { ticket_id?: number | null; client_id?: number | null; work_type_id?: number | null; notes?: string }) => {
    try {
      const res = await api.post<{ timer: Timer; logged_entry_id: number | null }>("/time/timer/start", body);
      toast(res.logged_entry_id ? "Timer started; the previous timer's time was logged" : "Timer started");
      invalidate("timer", "time", "ticket");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
}

/** The running timer in the top bar: elapsed time, and stopping it logs the time. */
export function TimerChip() {
  const { data } = useTimer();
  const timer = data?.timer;
  const [now, setNow] = useState(Date.now());
  const [stopping, setStopping] = useState(false);
  useEffect(() => {
    if (!timer) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [timer]);
  if (!timer) return null;
  const seconds = Math.max(0, Math.floor((now - new Date(timer.started_at).getTime()) / 1000));
  const what = timer.ticket_number ? `#${timer.ticket_number} ${timer.ticket_subject ?? ""}` : timer.client_name ?? "Internal time";
  return (
    <>
      <Tooltip content={`Timer: ${what}. Click to stop and log the time.`}>
        <button type="button" onClick={() => setStopping(true)}
          className="inline-flex h-8 items-center gap-1 rounded-md border border-emerald-200 bg-emerald-50 px-2 text-[13px] font-medium text-emerald-800 tabular-nums hover:bg-emerald-100 sm:gap-1.5 sm:px-2.5">
          <span className="size-2 animate-pulse rounded-full bg-emerald-500" />{clock(seconds)}
        </button>
      </Tooltip>
      <StopTimerDialog open={stopping} onClose={() => setStopping(false)} timer={timer} seconds={seconds} />
    </>
  );
}

function StopTimerDialog({ open, onClose, timer, seconds }: { open: boolean; onClose: () => void; timer: Timer; seconds: number }) {
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [notes, setNotes] = useState("");
  const [workType, setWorkType] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (open) { setNotes(timer.notes ?? ""); setWorkType(timer.work_type_id); } }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const stop = async (discard: boolean) => {
    setBusy(true);
    try {
      await api.post("/time/timer/stop", { notes, work_type_id: workType, discard });
      toast(discard ? "Timer discarded" : `Logged ${fmtMinutes(Math.max(1, Math.round(seconds / 60)))}`);
      invalidate("timer", "time", "ticket", "list", "unbilled");
      onClose();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title="Stop the timer"
      footer={<><Button onClick={() => void stop(true)} disabled={busy}>Discard</Button><Button variant="primary" icon={Square} loading={busy} onClick={() => void stop(false)}>Stop and log {fmtMinutes(Math.max(1, Math.round(seconds / 60)))}</Button></>}>
      <div className="space-y-3.5">
        <p className="text-[13px] text-ink-600">
          {timer.ticket_id ? <>On <Link to={`/tickets/${timer.ticket_id}`} className="font-medium text-brand-700 hover:underline" onClick={onClose}>#{timer.ticket_number} {timer.ticket_subject}</Link></> : timer.client_name ? <>For {timer.client_name}</> : "Internal time"} since {new Date(timer.started_at).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}.
        </p>
        <Field label="Work type"><WorkTypeSelect value={workType} onChange={setWorkType} /></Field>
        <Field label="Notes"><Textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} placeholder="What was done" /></Field>
      </div>
    </Modal>
  );
}

/** Log time on a ticket, for a client, or as internal time; or edit an entry. */
export function LogTimeDialog({ open, onClose, ticketId, clientId, entry, onSaved, billable = true }: {
  open: boolean; onClose: () => void; ticketId?: number | null; clientId?: number | null; entry?: TimeEntry | null; onSaved?: () => void;
  /** Default for a new entry: a non-billable ticket's time is never billed, so its entries start unticked. */
  billable?: boolean;
}) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const { single } = useMode();
  const today = () => { const d = new Date(); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); };
  const [form, setForm] = useState({ started: today(), hours: "", minutes: "", work_type_id: null as number | null, notes: "", billable: true, client_id: null as number | null });
  // Time logged from the timesheet (no ticket) is for a client or internal; say which, and let it be changed.
  const pickClient = !entry && !ticketId && !single;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!open) return;
    setError(null);
    if (entry) {
      const d = new Date(entry.started_at); d.setMinutes(d.getMinutes() - d.getTimezoneOffset());
      setForm({ started: d.toISOString().slice(0, 16), hours: String(Math.floor(entry.minutes / 60) || ""), minutes: String(entry.minutes % 60 || ""), work_type_id: entry.work_type_id, notes: entry.notes ?? "", billable: entry.entry_billable, client_id: entry.client_id });
    } else setForm({ started: today(), hours: "", minutes: "", work_type_id: null, notes: "", billable, client_id: clientId ?? null });
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const h = form.hours.trim() === "" ? 0 : Number(form.hours.trim());
    const m = form.minutes.trim() === "" ? 0 : Number(form.minutes.trim());
    if (!isFinite(h) || !isFinite(m) || h < 0 || m < 0) return setError(new Error("Hours and minutes must be numbers of 0 or more."));
    const minutes = Math.round(h * 60 + m);
    if (minutes < 1) return setError(new Error("Enter the time worked."));
    setBusy(true);
    const internal = pickClient && !form.client_id; // no client: nothing to bill
    const body = { started_at: new Date(form.started).toISOString(), minutes, work_type_id: form.work_type_id, notes: form.notes, billable: form.billable && !internal };
    try {
      if (entry) await api.patch(`/time/${entry.id}`, body);
      else await api.post("/time", { ...body, ticket_id: ticketId ?? null, client_id: ticketId ? null : pickClient ? form.client_id : clientId ?? null });
      toast(entry ? "Time saved" : `Logged ${fmtMinutes(minutes)}`);
      invalidate("time", "ticket", "list", "unbilled");
      onSaved?.();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title={entry ? "Edit time" : "Log time"}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" type="submit" form="log-time" loading={busy}>{entry ? "Save" : "Log time"}</Button></>}>
      <form id="log-time" onSubmit={submit} className="space-y-3.5">
        {pickClient && (
          <Field label="Client" help="Time for no client is internal time: it is never billed.">
            <ClientSelect value={form.client_id} onChange={(v) => setForm({ ...form, client_id: v })} placeholder="None (internal time)" />
          </Field>
        )}
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Started"><Input type="datetime-local" value={form.started} onChange={(e) => setForm({ ...form, started: e.target.value })} /></Field>
          <Field label="Time worked">
            <div className="flex items-center gap-1.5">
              <Input inputMode="numeric" value={form.hours} onChange={(e) => setForm({ ...form, hours: e.target.value.replace(/\D/g, "") })} className="w-16!" placeholder="0" autoFocus={!entry} aria-label="Hours" /><span className="text-[13px] text-ink-500">h</span>
              <Input inputMode="numeric" value={form.minutes} onChange={(e) => setForm({ ...form, minutes: e.target.value.replace(/\D/g, "") })} className="w-16!" placeholder="0" aria-label="Minutes" /><span className="text-[13px] text-ink-500">m</span>
            </div>
          </Field>
        </div>
        <Field label="Work type"><WorkTypeSelect value={form.work_type_id} onChange={(v) => setForm({ ...form, work_type_id: v })} /></Field>
        <Field label="Notes"><Textarea rows={3} value={form.notes} onChange={(e) => setForm({ ...form, notes: e.target.value })} placeholder="What was done" /></Field>
        {!single && !(pickClient && !form.client_id) && <Checkbox checked={form.billable} onChange={(v) => setForm({ ...form, billable: v })} label="Billable" help="The time is billed only when its ticket and its work type are billable too." />}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

/** The time entries of a ticket (for the ticket sidebar). */
export function TicketTimeList({ ticketId, canEdit, onChange }: { ticketId: number; canEdit: boolean; onChange: () => void }) {
  const user = useUser();
  const { single } = useMode();
  const { toast, confirm } = useFeedback();
  const { data } = useQuery({ queryKey: ["time", "ticket", ticketId], queryFn: () => api.get<List<TimeEntry> & { minutes: number }>("/time", { ticket_id: ticketId, limit: 200 }) });
  const [editing, setEditing] = useState<TimeEntry | null>(null);
  const items = data?.items ?? [];
  if (items.length === 0) return null;
  const remove = async (e: TimeEntry) => {
    if (!(await confirm({ title: "Delete this time?", message: `${fmtMinutes(e.minutes)} by ${e.user_name} is removed from the ticket.`, confirmLabel: "Delete", danger: true }))) return;
    try {
      await api.del(`/time/${e.id}`);
      toast("Time deleted");
      onChange();
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };
  return (
    <>
      <ul className="mt-2 space-y-1 border-t border-ink-100 pt-2 text-[12.5px]">
        {items.map((e) => {
          const mine = e.user_id === user.id || user.role === "admin";
          const menu: MenuItem[] = [{ label: "Edit", icon: Pencil, onSelect: () => setEditing(e) }, { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(e) }];
          return (
            <li key={e.id} className="flex items-center gap-2">
              <span className="w-14 shrink-0 font-medium tabular-nums text-ink-800">{fmtMinutes(e.minutes)}</span>
              <span className="min-w-0 flex-1 truncate text-ink-600" title={e.notes ?? undefined}>
                {e.user_name}{e.work_type_name ? ` · ${e.work_type_name}` : ""}{!single && (e.agreement_name ? ` · covered by ${e.agreement_name}` : !e.billable ? " · not billed" : "")}{!single && e.invoice_number ? ` · ${e.invoice_number}` : ""}
              </span>
              {canEdit && mine && !e.invoice_id && !e.reply_id && <span className="-my-1"><RowMenu label="time entry" items={menu} /></span>}
            </li>
          );
        })}
      </ul>
      <LogTimeDialog open={!!editing} onClose={() => setEditing(null)} entry={editing} onSaved={onChange} />
    </>
  );
}

// ---------------------------------------------------------------- timesheet page

function mondayOf(d: Date): Date {
  const x = new Date(d.getFullYear(), d.getMonth(), d.getDate());
  x.setDate(x.getDate() - ((x.getDay() + 6) % 7));
  return x;
}
const isoDay = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;

export function TimesheetPage() {
  const user = useUser();
  const canWrite = useCanWrite(); // read-only accounts cannot log time
  const scope = useScope();
  const navigate = useNavigate();
  const [week, setWeek] = useState(() => mondayOf(new Date()));
  const [who, setWho] = useState<number>(user.id);
  const [logging, setLogging] = useState(false);
  const [editing, setEditing] = useState<TimeEntry | null>(null);
  const startTimer = useStartTimer();
  const invalidate = useInvalidate();
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const users = useQuery({ queryKey: ["list", "/users"], queryFn: () => api.get<List<{ id: number; name: string; disabled: boolean }>>("/users"), enabled: user.role === "admin" });
  const { data, error, isLoading } = useQuery({
    queryKey: ["time", "timesheet", who, isoDay(week), tz, scope.clientId ?? 0],
    queryFn: () => api.get<{ items: (TimeEntry & { day: string })[] }>("/time/timesheet", { user_id: who, week: isoDay(week), tz, client_id: scope.clientId }),
  });
  const days = Array.from({ length: 7 }, (_, i) => { const d = new Date(week); d.setDate(d.getDate() + i); return d; });
  const items = data?.items ?? [];
  const total = items.reduce((n, e) => n + e.minutes, 0);
  const billable = items.filter((e) => e.billable).reduce((n, e) => n + e.minutes, 0);
  const { single } = useMode();
  const locked = (e: TimeEntry) => !canWrite || !!e.invoice_id || !!e.reply_id;
  const shift = (n: number) => { const d = new Date(week); d.setDate(d.getDate() + 7 * n); setWeek(d); };
  return (
    <>
      <PageHeader icon={Clock} title="Time" subtitle={<><ScopeNote /><span>{fmtMinutes(total)} logged{!single && <> · {fmtMinutes(billable)} billable</>}</span></>}
        actions={<>
          {user.role === "admin" && <Menu trigger={<Button icon={Settings} aria-label="Time settings" />} items={[{ label: single ? "Work types" : "Work types and rates", onSelect: () => navigate("/admin/work-types") }]} />}
          {canWrite && <Button icon={Play} onClick={() => void startTimer({ client_id: scope.clientId ?? null })}>Start a timer</Button>}
          {canWrite && who === user.id && <Button variant="primary" icon={Plus} onClick={() => setLogging(true)}>Log time</Button>}
        </>} />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Button size="sm" variant="ghost" icon={ChevronLeft} aria-label="Previous week" onClick={() => shift(-1)} />
        <span className="text-[14px] font-medium text-ink-800">Week of {week.toLocaleDateString([], { month: "short", day: "numeric", year: "numeric" })}</span>
        <Button size="sm" variant="ghost" icon={ChevronRight} aria-label="Next week" onClick={() => shift(1)} />
        {isoDay(week) !== isoDay(mondayOf(new Date())) && <Button size="sm" onClick={() => setWeek(mondayOf(new Date()))}>This week</Button>}
        {user.role === "admin" && (
          <Select value={who} onChange={(e) => setWho(Number(e.target.value))} className="ml-auto w-56" aria-label="Technician">
            {(users.data?.items ?? []).filter((u) => !u.disabled || u.id === who).map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}
          </Select>
        )}
      </div>
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-7">
          {days.map((d) => {
            const list = items.filter((e) => e.day === isoDay(d));
            const sum = list.reduce((n, e) => n + e.minutes, 0);
            const isToday = isoDay(d) === isoDay(new Date());
            return (
              <div key={isoDay(d)} className={cx("rounded-xl border bg-white p-2.5 shadow-card sm:min-h-28", isToday ? "border-brand-300" : "border-ink-200")}>
                <div className="mb-1.5 flex items-baseline justify-between">
                  <span className="text-[12px] font-semibold text-ink-600 uppercase">{d.toLocaleDateString([], { weekday: "short", day: "numeric" })}</span>
                  <span className="text-[12px] font-medium text-ink-800 tabular-nums">{sum ? fmtMinutes(sum) : ""}</span>
                </div>
                <ul className="space-y-1.5">
                  {list.map((e) => (
                    <li key={e.id}>
                      {/* Locked entries stay focusable so their tooltip says why they cannot be edited here. */}
                      <button type="button" aria-disabled={locked(e) || undefined} onClick={() => !locked(e) && setEditing(e)}
                        title={e.invoice_id ? "Invoiced: it can no longer be changed" : e.reply_id ? "Added with a reply: change it on the ticket" : undefined}
                        className={cx("w-full rounded-md border px-2 py-1 text-left text-[12px]", e.billable || single ? "border-ink-200 bg-ink-50" : "border-dashed border-ink-200 bg-white", locked(e) ? "cursor-default" : "hover:border-brand-300")}>
                        <span className="flex justify-between gap-1"><span className="font-medium tabular-nums text-ink-900">{fmtMinutes(e.minutes)}</span>{e.invoice_number && <Badge tone="green">{e.invoice_number}</Badge>}</span>
                        <span className="line-clamp-2 break-words text-ink-600">{e.ticket_number ? `#${e.ticket_number} ${e.ticket_subject}` : e.client_name ?? "Internal time"}</span>
                        {e.work_type_name && <span className="block truncate text-ink-400">{e.work_type_name}</span>}
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            );
          })}
        </div>
      )}
      {items.length > 0 && <p className="mt-3 text-[12px] text-ink-500">{!single && "Dashed entries are not billed. "}Time added with a reply is changed on the ticket.</p>}
      <LogTimeDialog open={logging} onClose={() => setLogging(false)} clientId={scope.clientId} onSaved={() => invalidate("time")} />
      <LogTimeDialog open={!!editing} onClose={() => setEditing(null)} entry={editing} onSaved={() => invalidate("time")} />
    </>
  );
}

// ---------------------------------------------------------------- work types (administration)

const workTypeFields: FieldDef[] = [
  { name: "name", label: "Name", required: true },
  { name: "billable", label: "Billable", type: "checkbox", hint: "Time of a work type that is not billable never reaches an invoice." },
  { name: "rate", label: "Fixed hourly rate", type: "number", hint: "Empty: the client's hourly rate times the multiplier below." },
  { name: "rate_multiplier", label: "Multiplier on the client's rate", type: "number", hint: "1.5 for time and a half. Ignored with a fixed rate." },
  { name: "is_default", label: "Default for new time", type: "checkbox" },
  { name: "description", label: "Description", type: "textarea", wide: true },
];

export function WorkTypesPage() {
  const invalidate = useInvalidate();
  const { single } = useMode(); // no billing: work types only sort time
  const fields = single ? workTypeFields.filter((f) => !["billable", "rate", "rate_multiplier"].includes(f.name)) : workTypeFields;
  const { confirm, toast } = useFeedback();
  const { data, error, isLoading } = useWorkTypes();
  const [editing, setEditing] = useState<WorkType | null | undefined>(undefined);
  const archive = async (w: WorkType) => {
    if (!(await confirm({ title: `Archive ${w.name}?`, message: "Logged time keeps it; it is no longer offered for new time.", confirmLabel: "Archive" }))) return;
    try {
      await api.del(`/work-types/${w.id}`);
      toast("Work type archived");
      invalidate("list");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <AdminOnly>
      <PageHeader icon={TimerIcon} title="Work types"
        actions={<Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New work type</Button>} />
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
        <Card pad={false}>
          <table className="w-full text-left text-[13.5px]">
            <thead><tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
              <th className="px-4 py-2">Work type</th>{!single && <><th className="px-3 py-2"><span className="inline-flex items-center gap-1">Rate<HelpTip>A fixed hourly rate, or the client's hourly rate (set on the client) times the work type's multiplier.</HelpTip></span></th><th className="px-3 py-2">Billable</th></>}<th className="w-12" />
            </tr></thead>
            <tbody>
              {(data?.items ?? []).map((w) => (
                <tr key={w.id} className="border-b border-ink-100 last:border-0">
                  <td className="px-4 py-2.5"><span className="font-medium text-ink-900">{w.name}</span>{w.is_default && <Badge tone="brand" className="ml-2">Default</Badge>}{w.description && <span className="block text-[12.5px] text-ink-500">{w.description}</span>}</td>
                  {!single && <td className="px-3 py-2.5 tabular-nums">{w.rate != null ? `${Number(w.rate).toFixed(2)} / h` : Number(w.rate_multiplier) === 1 ? "Client's rate" : `Client's rate × ${Number(w.rate_multiplier)}`}</td>}
                  {!single && <td className="px-3 py-2.5">{w.billable ? <Badge tone="green">Billable</Badge> : <Badge>Not billed</Badge>}</td>}
                  <td className="px-3 py-2.5 text-right"><RowMenu label={w.name} items={[{ label: "Edit", icon: Pencil, onSelect: () => setEditing(w) }, "separator", { label: "Archive", icon: Trash2, danger: true, disabled: w.is_default, onSelect: () => void archive(w) }]} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
      <RecordForm open={editing !== undefined} onClose={() => setEditing(undefined)} noun="work type" fields={fields} path="/work-types"
        record={editing ?? null} defaults={{ billable: true, rate_multiplier: 1 }} onSaved={() => invalidate("list")} />
    </AdminOnly>
  );
}

export const canLogTime = can;
