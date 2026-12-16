// Scheduled tasks: run a library script on a schedule across all devices, chosen clients, or chosen devices.
import { useQuery } from "@tanstack/react-query";
import { CalendarClock, Pencil, Plus, Trash2, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { ScopeNote } from "@/layout/AppShell";
import { ScriptVariables } from "@/components/jobs";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Checkbox, EmptyState, ErrorNote, Field, Input, Modal, PageHeader, Select, Switch, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDateTime, plural, timeAgo } from "@/lib/format";
import { useCan, useCanWrite, useInvalidate, useMode, useScope, type Client } from "@/lib/scope";
import { deviceLabel, DevicePickerDialog, type PickedDevice } from "./DevicePicker";
import { describeSchedule, ScheduleEditor, validateSchedule, type Schedule } from "./ScheduleEditor";
import { ScriptSelect, useScriptLibrary } from "./ScriptPicker";
import { RowMenu, Segmented } from "./shared";

type Targets = { all?: boolean; client_ids?: number[]; device_ids?: number[] };
type Task = {
  id: number; name: string; script_id: number; script_name: string | null; targets: Targets | null; schedule: Schedule | null; run_as: string;
  variables: Record<string, string> | null; enabled: boolean; last_run_at: string | null;
};
type Draft = { id?: number; name: string; script_id: number; all: boolean; client_ids: number[]; device_ids: number[]; schedule: Schedule; run_as: string; variables: Record<string, string>; enabled: boolean };

function useClients(enabled: boolean) {
  return useQuery({ queryKey: ["list", "/clients/", "all"], queryFn: () => api.get<List<Client>>("/clients/", { limit: 500, sort: "name" }), enabled, staleTime: 30_000 });
}
function useDevices(enabled: boolean) {
  return useQuery({
    queryKey: ["list", "/rmm/devices", "all-names"],
    queryFn: () => api.get<List<PickedDevice>>("/rmm/devices", { limit: 500, approval: "all", sort: "hostname" }),
    enabled, staleTime: 30_000,
  });
}

function TaskDialog({ open, onClose, task, onSaved }: { open: boolean; onClose: () => void; task: Task | null; onSaved: () => void }) {
  const scope = useScope();
  const { single } = useMode(); // one company: devices are chosen one by one, with no client list
  const { toast } = useFeedback();
  const scripts = useScriptLibrary(open);
  const clients = useClients(open);
  const devices = useDevices(open);
  const [d, setD] = useState<Draft | null>(null);
  const [nameTouched, setNameTouched] = useState(false);
  const [picking, setPicking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setNameTouched(!!task);
    setD(task ? {
      id: task.id, name: task.name, script_id: task.script_id, all: !!task.targets?.all, client_ids: task.targets?.client_ids ?? [], device_ids: task.targets?.device_ids ?? [],
      schedule: task.schedule?.type ? task.schedule : { type: "daily", time: "09:00" }, run_as: task.run_as || "system", variables: task.variables ?? {}, enabled: task.enabled,
    } : {
      name: "", script_id: 0, all: !scope.clientId, client_ids: scope.clientId ? [scope.clientId] : [], device_ids: [],
      schedule: { type: "weekly", days: [1], time: "09:00" }, run_as: "system", variables: {}, enabled: true,
    });
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!d) return null;
  const script = scripts.data?.items.find((s) => s.id === d.script_id);
  const variables = script?.variables ?? [];
  const deviceById = new Map((devices.data?.items ?? []).map((x) => [x.id, x]));
  const pickedDevices = d.device_ids.map((id) => deviceById.get(id) ?? ({ id, hostname: `Device #${id}`, display_name: null, client_id: 0, client_name: "", online: false, role: "", os_name: null } as PickedDevice));

  const submit = async () => {
    if (!d.script_id) return setError("Choose a script to run.");
    if (!d.name.trim()) return setError("Give the task a name.");
    const problem = validateSchedule(d.schedule);
    if (problem) return setError(problem);
    if (!d.all && d.client_ids.length === 0 && d.device_ids.length === 0) return setError("Choose at least one client or device, or target all devices.");
    const names = new Set(variables.map((v) => v.name));
    const values = Object.fromEntries(Object.entries(d.variables).filter(([k, v]) => names.has(k) && v !== ""));
    const missing = variables.find((v) => v.required && v.type !== "checkbox" && !(values[v.name] ?? v.default));
    if (missing) return setError(`Enter a value for ${missing.label || missing.name}.`);
    const payload = {
      name: d.name.trim(), script_id: d.script_id, run_as: d.run_as, schedule: d.schedule, variables: values, enabled: d.enabled,
      targets: d.all ? { all: true, client_ids: [], device_ids: [] } : { all: false, client_ids: d.client_ids, device_ids: d.device_ids },
    };
    setBusy(true);
    setError(null);
    try {
      if (d.id) await api.patch(`/rmm/tasks/${d.id}`, payload);
      else await api.post("/rmm/tasks/", payload);
      toast(d.id ? "Task saved" : "Task created");
      onSaved();
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Modal
        open={open && !picking}
        onClose={onClose}
        size="lg"
        title={d.id ? "Edit scheduled task" : "New scheduled task"}
        footer={
          <>
            <div className="mr-auto"><Switch checked={d.enabled} onChange={(enabled) => setD({ ...d, enabled })} label={d.enabled ? "Enabled" : "Paused"} /></div>
            <Button onClick={onClose}>Cancel</Button>
            <Button variant="primary" loading={busy} onClick={submit}>{d.id ? "Save changes" : "Create task"}</Button>
          </>
        }
      >
        <div className="space-y-5">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Script" required>
              <ScriptSelect
                value={d.script_id || null}
                onChange={(id, row) => setD({ ...d, script_id: id ?? 0, variables: {}, run_as: row?.default_run_as ?? d.run_as, name: nameTouched ? d.name : row?.name ?? "" })}
              />
            </Field>
            <Field label="Task name" required help="Shown on the jobs this creates.">
              <Input value={d.name} maxLength={120} onChange={(e) => { setD({ ...d, name: e.target.value }); setNameTouched(true); }} />
            </Field>
          </div>
          {script?.description && <p className="-mt-3 text-[12.5px] text-ink-500">{script.description}</p>}
          {variables.length > 0 && (
            <div>
              <div className="mb-1.5 text-[13px] font-medium text-ink-700">Variables</div>
              <ScriptVariables variables={variables} values={d.variables} onChange={(v) => setD({ ...d, variables: v })} />
            </div>
          )}
          <Field label="Run as" className="max-w-xs" hint={d.run_as === "user" ? "Fails on a device where nobody is signed in." : undefined}>
            <Select value={d.run_as} onChange={(e) => setD({ ...d, run_as: e.target.value })}>
              <option value="system">System</option>
              <option value="user">Signed-in user</option>
            </Select>
          </Field>
          <div>
            <div className="mb-1 text-[13px] font-medium text-ink-700">Schedule</div>
            <ScheduleEditor
              value={d.schedule}
              onChange={(schedule) => setD({ ...d, schedule })}
              typeLabels={{ onboarding: "Once on each targeted device", manual: "Not scheduled (kept for later)" }}
            />
          </div>
          <div>
            <div className="mb-1 text-[13px] font-medium text-ink-700">Targets</div>
            <Segmented<"all" | "chosen">
              label="Targets"
              value={d.all ? "all" : "chosen"}
              onChange={(v) => setD({ ...d, all: v === "all" })}
              options={[{ value: "all", label: "All devices" }, { value: "chosen", label: single ? "Chosen devices" : "Chosen clients and devices" }]}
            />
            {d.all ? (
              <p className="mt-1.5 text-xs text-ink-500">{single ? "Every approved device" : "Every approved device of every client"}, including devices enrolled later.</p>
            ) : (
              <div className={single ? "mt-3" : "mt-3 grid gap-4 sm:grid-cols-2"}>
                {!single && <div>
                  <div className="mb-1 text-[12.5px] font-medium text-ink-600">Clients <span className="font-normal text-ink-400">(all of a client's devices)</span></div>
                  <div className="max-h-44 overflow-y-auto rounded-lg border border-ink-200 p-2">
                    {clients.isLoading ? <p className="p-1 text-[13px] text-ink-500">Loading clients…</p> : (clients.data?.items.length ?? 0) === 0 ? <p className="p-1 text-[13px] text-ink-500">No clients yet.</p> : (
                      <ul className="space-y-1.5">
                        {clients.data!.items.map((c) => (
                          <li key={c.id}>
                            <Checkbox
                              checked={d.client_ids.includes(c.id)}
                              onChange={(on) => setD({ ...d, client_ids: on ? [...d.client_ids, c.id] : d.client_ids.filter((x) => x !== c.id) })}
                              label={c.name}
                            />
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>}
                <div>
                  <div className="mb-1 flex items-center justify-between text-[12.5px] font-medium text-ink-600">
                    <span>Individual devices</span>
                    <button type="button" className="font-medium text-brand-700 hover:underline" onClick={() => setPicking(true)}>{d.device_ids.length ? "Change" : "Choose devices"}</button>
                  </div>
                  <div className="max-h-44 min-h-11 overflow-y-auto rounded-lg border border-ink-200 p-2">
                    {pickedDevices.length === 0 ? <p className="p-1 text-[13px] text-ink-400">None chosen.</p> : (
                      <ul className="flex flex-wrap gap-1.5">
                        {pickedDevices.map((x) => (
                          <li key={x.id} className="inline-flex items-center gap-1 rounded bg-ink-100 px-1.5 py-0.5 text-[12.5px] text-ink-800">
                            {deviceLabel(x)}
                            <button type="button" aria-label={`Remove ${deviceLabel(x)}`} className="text-ink-400 hover:text-ink-800" onClick={() => setD({ ...d, device_ids: d.device_ids.filter((i) => i !== x.id) })}>
                              <X className="size-3" />
                            </button>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              </div>
            )}
          </div>
          {error && <ErrorNote error={new Error(error)} />}
        </div>
      </Modal>
      <DevicePickerDialog
        open={open && picking}
        multiple
        allClients
        title="Choose devices for this task"
        confirmLabel="Use these devices"
        initial={pickedDevices}
        onClose={() => setPicking(false)}
        onPick={(picked) => { setD({ ...d, device_ids: picked.map((x) => x.id) }); setPicking(false); }}
      />
    </>
  );
}

export default function Tasks() {
  const scope = useScope();
  const writable = useCanWrite();
  const canWrite = useCan("automation.edit") && writable;
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const list = useList<Task>("/rmm/tasks/", {}, { pageSize: 200, sort: "name" });
  const [editing, setEditing] = useState<Task | null | undefined>(undefined); // undefined = closed, null = new
  const needNames = list.rows.some((t) => (t.targets?.client_ids?.length ?? 0) > 0 || (t.targets?.device_ids?.length ?? 0) > 0);
  const clients = useClients(needNames);
  const devices = useDevices(list.rows.some((t) => (t.targets?.device_ids?.length ?? 0) > 0));
  const clientName = useMemo(() => new Map((clients.data?.items ?? []).map((c) => [c.id, c.name])), [clients.data]);
  const deviceById = useMemo(() => new Map((devices.data?.items ?? []).map((d) => [d.id, d])), [devices.data]);

  // In a client's scope, show the tasks that can reach that client's devices.
  const rows = useMemo(() => {
    if (!scope.clientId) return list.rows;
    return list.rows.filter((t) => {
      const tg = t.targets ?? {};
      if (tg.all || (tg.client_ids ?? []).includes(scope.clientId!)) return true;
      return (tg.device_ids ?? []).some((id) => !deviceById.has(id) || deviceById.get(id)!.client_id === scope.clientId);
    });
  }, [list.rows, scope.clientId, deviceById]);

  const refresh = () => invalidate("list");
  const toggle = async (t: Task, enabled: boolean) => {
    try {
      await api.patch(`/rmm/tasks/${t.id}`, { enabled });
      toast(enabled ? "Task enabled" : "Task paused");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const remove = async (t: Task) => {
    if (!(await confirm({ title: `Delete ${t.name}?`, message: "The task stops running. Jobs it already created stay in the job history.", confirmLabel: "Delete task", danger: true }))) return;
    try {
      await api.del(`/rmm/tasks/${t.id}`);
      toast("Task deleted");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const targetSummary = (t: Task) => {
    const tg = t.targets ?? {};
    if (tg.all) return <span>All devices</span>;
    const cids = tg.client_ids ?? [];
    const dids = tg.device_ids ?? [];
    if (!cids.length && !dids.length) return <Badge tone="yellow">No targets</Badge>;
    const parts: string[] = [];
    if (cids.length) parts.push(cids.length <= 2 ? cids.map((id) => clientName.get(id) ?? `Client #${id}`).join(", ") : plural(cids.length, "client"));
    if (dids.length) parts.push(dids.length === 1 && deviceById.has(dids[0]!) ? deviceLabel(deviceById.get(dids[0]!)!) : plural(dids.length, "device"));
    const detail = [
      ...cids.map((id) => `${clientName.get(id) ?? `Client #${id}`} (all devices)`),
      ...dids.map((id) => (deviceById.has(id) ? deviceLabel(deviceById.get(id)!) : `Device #${id}`)),
    ];
    return <Tooltip content={<span className="block max-w-64 whitespace-normal">{detail.join(", ")}</span>}><span>{parts.join(" + ")}</span></Tooltip>;
  };

  const columns: Column<Task>[] = [
    {
      key: "name", header: "Task", sort: true,
      cell: (t) => (
        <>
          <span className={t.enabled ? "font-medium text-ink-900" : "font-medium text-ink-500"}>{t.name}</span>
          {t.script_name && t.script_name !== t.name && <span className="block text-[12px] text-ink-500 md:hidden">{t.script_name}</span>}
        </>
      ),
    },
    {
      key: "script", header: "Script", className: "max-md:hidden",
      cell: (t) => (t.script_name ? <Link to={scope.to(`/scripts/${t.script_id}`)} className="text-brand-700 hover:underline">{t.script_name}</Link> : <Badge tone="red">Script missing</Badge>),
    },
    { key: "targets", header: "Targets", className: "max-md:hidden", cell: targetSummary },
    { key: "schedule", header: "Schedule", help: "Times are each device's own clock and time zone. A device that is offline then runs the task when it reconnects.", cell: (t) => <span className="text-ink-700">{describeSchedule(t.schedule)}</span> },
    {
      key: "last_run_at", header: "Last run", wide: true,
      cell: (t) => (t.last_run_at ? <Tooltip content={fmtDateTime(t.last_run_at)}><span className="text-ink-600">{timeAgo(t.last_run_at)}</span></Tooltip> : <span className="text-ink-300">Never</span>),
    },
    {
      key: "enabled", header: "Enabled", className: "w-24",
      cell: (t) => (canWrite ? <Switch checked={t.enabled} onChange={(v) => void toggle(t, v)} /> : <Badge tone={t.enabled ? "green" : "gray"}>{t.enabled ? "Enabled" : "Paused"}</Badge>),
    },
    {
      key: "actions", header: "", className: "w-10 text-right",
      cell: (t) => canWrite && (
        <RowMenu
          label={`Actions for ${t.name}`}
          items={[
            { label: "Edit", icon: Pencil, onSelect: () => setEditing(t) },
            "separator",
            { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(t) },
          ]}
        />
      ),
    },
  ];

  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New task</Button>;
  return (
    <>
      <PageHeader
        icon={CalendarClock}
        title="Scheduled tasks"
        subtitle={<ScopeNote />}
        actions={newButton}
      />
      <DataTable
        columns={columns}
        list={{ ...list, rows, total: scope.clientId ? rows.length : list.total }}
        onRowClick={canWrite ? (t) => setEditing(t) : undefined}
        searchPlaceholder="Search tasks…"
        empty={
          <EmptyState icon={CalendarClock} title={list.q ? "No tasks match" : "No scheduled tasks"} action={!list.q ? newButton || undefined : undefined}>
            {list.q ? "Try a different search." : "Create a task to run a script every night, every week, or once at a set time."}
          </EmptyState>
        }
      />
      <TaskDialog open={editing !== undefined} onClose={() => setEditing(undefined)} task={editing ?? null} onSaved={refresh} />
    </>
  );
}
