// Create or edit a backup monitor: what makes the backup, how results arrive, when one is due, and how it alerts.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Monitor, Plus, RefreshCcw, X } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react";
import { LookupSelect } from "@/components/form";
import { Badge, Button, Checkbox, cx, ErrorNote, Field, HelpTip, Input, Modal, Select, Spinner, Switch, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useCan, useInvalidate, useMode, useScope } from "@/lib/scope";
import { DevicePickerDialog, deviceLabel, type PickedDevice } from "@/pages/automation/DevicePicker";
import { Ago } from "@/pages/rmm/parts";
import { BUILT_IN_DEFAULTS, useBackupSettings, type BackupSettings } from "./Settings";
import {
  browserZone, CHANNEL, monitorInput, OnePer, SEVERITIES, TimeZoneSelect, useSources, type BackupMonitor, type BackupSource, type Channel, type DeviceBackupJobs,
  type Schedule, WEEKDAYS,
} from "./shared";

type Form = ReturnType<typeof monitorInput> & { client_id: number | null; snmp_community?: string };
type DeviceRef = { id: number; name: string };

const PLATFORMS = ["Windows", "Linux", "Appliance", "Cloud", "Any"];

/** A new monitor, with the alert defaults from Administration > Backup monitoring. */
function blank(clientId: number | null, settings?: BackupSettings): Form {
  const d = settings?.defaults ?? BUILT_IN_DEFAULTS;
  return {
    client_id: clientId, name: "", source: "", job_match: "", notes: "", enabled: true, email_enabled: false, email_from: "",
    webhook_enabled: false, snmp_enabled: false, snmp_source: "", snmp_relay_device_id: null, snmp_relay_port: 162, agent_enabled: false,
    agent_device_id: null, agent_every_minutes: 240,
    rules: null, schedule: { type: "interval", hours: 26 }, timezone: d.timezone || settings?.company_timezone || browserZone, alert_failure: true,
    alert_warning: d.alert_warning, alert_missed: true, failures_to_alert: d.failures_to_alert, severity: d.severity, notify: d.notify,
    create_ticket: d.create_ticket, device_ids: [],
  };
}

export type MonitorPrefill = Partial<Form> & { devices?: DeviceRef[]; agentDevice?: DeviceRef | null; relayDevice?: DeviceRef | null };

function Section({ title, hint, help, children }: { title: string; hint?: ReactNode; help?: ReactNode; children: ReactNode }) {
  return (
    <section className="space-y-3 border-t border-ink-100 pt-4 first:border-0 first:pt-0">
      <div>
        <h3 className="flex items-center gap-1.5 text-[13px] font-semibold tracking-wide text-ink-700 uppercase">{title}{help && <HelpTip>{help}</HelpTip>}</h3>
        {hint && <p className="mt-0.5 text-[12.5px] text-ink-500">{hint}</p>}
      </div>
      {children}
    </section>
  );
}

export function MonitorForm({ open, onClose, monitor, prefill, unmatchedId, onSaved }: {
  open: boolean; onClose: () => void; monitor?: BackupMonitor | null; prefill?: MonitorPrefill; unmatchedId?: number;
  onSaved?: (m: BackupMonitor) => void;
}) {
  const scope = useScope();
  const { single } = useMode();
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const { data: sources } = useSources();
  const { data: settings } = useBackupSettings(open && !monitor);
  const [form, setForm] = useState<Form>(blank(null));
  const [devices, setDevices] = useState<DeviceRef[]>([]);
  const [agentDevice, setAgentDevice] = useState<DeviceRef | null>(null);
  const [relayDevice, setRelayDevice] = useState<DeviceRef | null>(null);
  // Traps go to an agent on the client's network (the default) or straight to this server.
  const [viaRelay, setViaRelay] = useState(true);
  const [picking, setPicking] = useState<"devices" | "agent" | "relay" | null>(null);
  const [changeCommunity, setChangeCommunity] = useState(false);
  const [choosing, setChoosing] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setChangeCommunity(false);
    setChoosing(false);
    if (monitor) {
      setForm({ ...monitorInput(monitor), client_id: monitor.client_id });
      setDevices(monitor.devices.map((d) => ({ id: d.id, name: d.name })));
      setAgentDevice(monitor.agent_device_id ? { id: monitor.agent_device_id, name: monitor.agent_device_name ?? `Device ${monitor.agent_device_id}` } : null);
      setRelayDevice(monitor.snmp_relay_device_id ? { id: monitor.snmp_relay_device_id, name: monitor.snmp_relay_device_name ?? `Device ${monitor.snmp_relay_device_id}` } : null);
      // A monitor that already takes traps at the server keeps doing so.
      setViaRelay(!!monitor.snmp_relay_device_id || !monitor.snmp_enabled);
    } else {
      const { devices: pd, agentDevice: pa, relayDevice: pr, ...rest } = prefill ?? {};
      setForm({ ...blank(scope.clientId ?? null, settings), ...rest });
      setDevices(pd ?? []);
      setAgentDevice(pa ?? null);
      setRelayDevice(pr ?? null);
      setViaRelay(!(rest.snmp_enabled && !pr));
    }
  }, [open, monitor, prefill, scope.clientId]); // eslint-disable-line react-hooks/exhaustive-deps

  // The defaults usually load before the form opens (cached); when they arrive later, apply them to an untouched form.
  useEffect(() => {
    if (!open || monitor || !settings) return;
    setForm((f) => {
      const base = blank(f.client_id, undefined);
      const untouched = f.severity === base.severity && f.notify === base.notify && f.create_ticket === base.create_ticket
        && f.alert_warning === base.alert_warning && f.failures_to_alert === base.failures_to_alert && f.timezone === base.timezone;
      if (!untouched) return f;
      const d = blank(f.client_id, settings);
      return { ...f, severity: d.severity, notify: d.notify, create_ticket: d.create_ticket, alert_warning: d.alert_warning, failures_to_alert: d.failures_to_alert, timezone: d.timezone };
    });
  }, [settings]); // eslint-disable-line react-hooks/exhaustive-deps

  const src: BackupSource | undefined = useMemo(() => sources?.items.find((s) => s.key === form.source), [sources, form.source]);
  const set = (p: Partial<Form>) => setForm((f) => ({ ...f, ...p }));
  const setSchedule = (p: Partial<Schedule>) => setForm((f) => ({ ...f, schedule: { ...f.schedule, ...p } }));
  const supports = (c: Channel) => !!src?.channels.includes(c);

  const pickSource = (s: BackupSource) => {
    setForm((f) => ({
      ...f, source: s.key, schedule: f.source ? f.schedule : s.schedule, rules: null,
      email_enabled: s.channels.includes("email") && f.email_enabled, webhook_enabled: s.channels.includes("webhook") && f.webhook_enabled,
      snmp_enabled: s.channels.includes("snmp") && f.snmp_enabled, agent_enabled: s.channels.includes("agent") && f.agent_enabled,
      ...(!f.email_enabled && !f.webhook_enabled && !f.snmp_enabled && !f.agent_enabled ? { [`${s.channels[0]}_enabled`]: true } : {}),
      name: f.name || s.name,
    }));
    setChoosing(false);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (form.snmp_enabled && supports("snmp") && viaRelay && !relayDevice) {
      setError(new Error("Choose the device whose agent receives the traps, or send them straight to this server."));
      return;
    }
    if (form.snmp_enabled && supports("snmp") && !form.snmp_source.trim()) {
      setError(new Error(viaRelay
        ? "Name the backup server's address as the trap source: a relay accepts traps only from senders it names."
        : "Name the address traps come from: the server's receiver is reachable from the internet."));
      return;
    }
    const keepsCommunity = !!monitor?.has_snmp_community && !changeCommunity;
    if (form.snmp_enabled && supports("snmp") && !viaRelay && !keepsCommunity && !form.snmp_community?.trim()) {
      setError(new Error("Set a community string: traps that reach this server directly are accepted only with it."));
      return;
    }
    setBusy(true);
    try {
      const body: Record<string, unknown> = {
        ...form, device_ids: devices.map((d) => d.id), agent_device_id: agentDevice?.id ?? null,
        // A prefill (from an unmatched result) can turn on a channel the chosen source does not have.
        email_enabled: form.email_enabled && supports("email"), webhook_enabled: form.webhook_enabled && supports("webhook"),
        snmp_enabled: form.snmp_enabled && supports("snmp"), agent_enabled: form.agent_enabled && supports("agent"),
        snmp_relay_device_id: viaRelay ? relayDevice?.id ?? null : null,
      };
      if (!changeCommunity && monitor) delete body.snmp_community;
      const saved = monitor
        ? await api.put<BackupMonitor>(`/rmm/backups/${monitor.id}`, body)
        : unmatchedId
          ? await api.post<BackupMonitor>(`/rmm/backup-unmatched/${unmatchedId}/monitor`, body)
          : await api.post<BackupMonitor>("/rmm/backups", body);
      toast(monitor ? "Backup monitor saved" : "Backup monitor created");
      invalidate("backups");
      onSaved?.(saved);
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const grouped = PLATFORMS.map((p) => ({ platform: p, items: (sources?.items ?? []).filter((s) => s.platform === p) })).filter((g) => g.items.length);
  const schedule = form.schedule;

  return (
    <Modal open={open} onClose={onClose} size="xl" title={monitor ? `Edit ${monitor.name}` : "New backup monitor"}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="backup-monitor-form" loading={busy} disabled={!form.source || !form.client_id}>
            {monitor ? "Save" : "Create monitor"}
          </Button>
        </>
      }>
      <form id="backup-monitor-form" onSubmit={submit} className="space-y-5">
        {error ? <ErrorNote error={error} /> : null}
        <Section title="What makes the backup">
          {!monitor && !scope.clientId && (
            <Field label="Client" required>
              <LookupSelect lookup={{ path: "/clients/", query: { sort: "name" } }} value={form.client_id} required placeholder="Choose a client"
                onChange={(v) => { set({ client_id: v }); setDevices([]); setAgentDevice(null); setRelayDevice(null); }} />
            </Field>
          )}
          {src && !choosing ? (
            <div className="flex items-start justify-between gap-3 rounded-lg border border-brand-200 bg-brand-50/40 px-3 py-2.5">
              <div className="min-w-0">
                <div className="text-[13.5px] font-medium text-ink-900">{src.name} <span className="font-normal text-ink-500">· {src.platform}</span></div>
                <p className="mt-0.5 text-[12.5px] text-ink-600">{src.summary}</p>
              </div>
              <Button size="sm" variant="secondary" onClick={() => setChoosing(true)}>Change</Button>
            </div>
          ) : (
          <div className="space-y-3">
            {grouped.map((g) => (
              <div key={g.platform}>
                <div className="mb-1.5 text-[11.5px] font-semibold tracking-wider text-ink-500 uppercase">{g.platform}</div>
                <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                  {g.items.map((s) => (
                    <button key={s.key} type="button" onClick={() => pickSource(s)} aria-pressed={form.source === s.key}
                      className={cx("rounded-lg border px-3 py-2 text-left transition-colors",
                        form.source === s.key ? "border-brand-600 bg-brand-50 ring-1 ring-brand-600" : "border-ink-200 bg-white hover:border-ink-300 hover:bg-ink-50")}>
                      <div className="text-[13.5px] font-medium text-ink-900">{s.name}</div>
                      <div className="mt-0.5 flex flex-wrap gap-1">
                        {s.channels.map((c) => <span key={c} className="rounded bg-ink-100 px-1.5 text-[11px] text-ink-600">{CHANNEL[c].label}</span>)}
                      </div>
                    </button>
                  ))}
                </div>
              </div>
            ))}
          </div>
          )}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Monitor name" required>
              <Input value={form.name} maxLength={200} required onChange={(e) => set({ name: e.target.value })} placeholder="File server nightly" />
            </Field>
            <Field label={src?.job_label ?? "Job"} hint={src?.job_hint ?? "The job as the product names it."}
              help="Empty watches every job. * stands for any text, as in Nightly*. Case does not matter. With several jobs, the monitor is as healthy as its worst one.">
              <Input value={form.job_match} maxLength={200} onChange={(e) => set({ job_match: e.target.value })} placeholder="Every job" />
            </Field>
          </div>
          {/* Only the preset's rules have a known gap; a monitor's own rules say their part on the Rules tab. */}
          {(["email", "webhook", "snmp"] as const).map((c) => (
            <OnePer key={c} text={form[`${c}_enabled`] && supports(c) && !form.rules?.[c] ? src?.one_per?.[c] : undefined} />
          ))}
        </Section>

        {src && (
          <Section title="How results arrive" hint="The monitor's Setup tab shows the address, URL, and sample scripts.">
            <div className="space-y-3">
              {supports("email") && (
                <ChannelBox channel="email" on={form.email_enabled} onChange={(v) => set({ email_enabled: v })}
                  text={monitor?.email_address ? <>Email sent to <span className="font-mono">{monitor.email_address}</span> belongs to this monitor.</>
                    : monitor ? "This monitor gets its own address once ticket email is set up." : "Email to this monitor's own address (shown once it is created) belongs to it."}>
                  <Field label="Also take email from" hint="Optional: a sender address or @domain." help={src.key === "generic"
                    ? "Email from this sender to the shared backup address also counts for this monitor, when the rules recognize it and its job matches."
                    : "Email from this sender to any ticket mailbox address also counts for this monitor, when the rules recognize it and its job matches."}>
                    <Input value={form.email_from} onChange={(e) => set({ email_from: e.target.value })} placeholder="veeam@client.com" />
                  </Field>
                </ChannelBox>
              )}
              {supports("webhook") && (
                <ChannelBox channel="webhook" on={form.webhook_enabled} onChange={(v) => set({ webhook_enabled: v })}
                  text="A unique URL for this monitor." />
              )}
              {supports("snmp") && (
                <ChannelBox channel="snmp" on={form.snmp_enabled} onChange={(v) => set({ snmp_enabled: v })} text="SNMP v1 or v2c traps from the backup server.">
                  <div className="mb-3 space-y-2">
                    <div className="text-[12.5px] font-medium text-ink-700">Traps go to</div>
                    <RadioCard checked={viaRelay} onChange={() => setViaRelay(true)} title="An agent on the backup server's network (recommended)"
                      text="A device with the ITKJ agent (0.1.19 or later) listens for traps and forwards them over its own encrypted connection. Nothing is opened to the internet." />
                    <RadioCard checked={!viaRelay} onChange={() => setViaRelay(false)} title="Straight to this server"
                      text="Traps cross the internet unencrypted and need the server's trap receiver turned on. Use it over a VPN or site-to-site link." />
                    {viaRelay && (
                      <div className="grid gap-3 pl-6 sm:grid-cols-2">
                        <Field label="Device that receives the traps" required hint="Any device on the backup server's network, or the backup server itself.">
                          <div className="flex items-center gap-2">
                            {relayDevice ? <Badge tone="gray"><Monitor className="size-3.5" />{relayDevice.name}</Badge> : <span className="text-[13px] text-ink-400">None chosen</span>}
                            <Button size="sm" variant="secondary" disabled={!form.client_id} onClick={() => setPicking("relay")}>{relayDevice ? "Change" : "Choose"}</Button>
                          </div>
                        </Field>
                        <Field label="UDP port" help="Where the relay listens. 162 is the standard; choose another when that device already uses 162, and set the same port in the backup product.">
                          <Input type="number" min={1} max={65535} className="w-28" value={form.snmp_relay_port}
                            onChange={(e) => set({ snmp_relay_port: Number(e.target.value) })} />
                        </Field>
                      </div>
                    )}
                  </div>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label="Trap source" required hint="An IP or a small range; commas between several." help={viaRelay
                      ? "The backup server's address on its own network. The relay accepts traps from these senders only."
                      : "The address traps come from as this server sees it, after any NAT. Traps from other addresses are ignored."}>
                      <Input value={form.snmp_source} onChange={(e) => set({ snmp_source: e.target.value })} placeholder={viaRelay ? "10.0.0.5" : "203.0.113.10"} />
                    </Field>
                    <Field label="Community string" required={!viaRelay} hint={monitor && !changeCommunity
                      ? (monitor.has_snmp_community ? "Set. Change it to replace it." : viaRelay ? "None: any community." : "None yet: set one.")
                      : viaRelay ? "Optional: only traps with this community." : "Only traps with this community are accepted."}>
                      {monitor && !changeCommunity
                        ? <Button size="sm" variant="secondary" onClick={() => { setChangeCommunity(true); set({ snmp_community: "" }); }}>Change</Button>
                        : <Input value={form.snmp_community ?? ""} onChange={(e) => set({ snmp_community: e.target.value })} autoComplete="off" />}
                    </Field>
                  </div>
                </ChannelBox>
              )}
              {supports("agent") && (
                <ChannelBox channel="agent" on={form.agent_enabled} onChange={(v) => set({ agent_enabled: v })}
                  text={<>The agent on a device runs <span className="font-medium">{src.agent_script}</span> on a schedule.</>}>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label="Device that collects" required hint="Usually the backup server.">
                      <div className="flex items-center gap-2">
                        {agentDevice ? <Badge tone="gray"><Monitor className="size-3.5" />{agentDevice.name}</Badge> : <span className="text-[13px] text-ink-400">None chosen</span>}
                        <Button size="sm" variant="secondary" disabled={!form.client_id} onClick={() => setPicking("agent")}>{agentDevice ? "Change" : "Choose"}</Button>
                      </div>
                    </Field>
                    <Field label="Collect every" hint="5 to 1440 minutes.">
                      <div className="flex items-center gap-2">
                        <Input type="number" min={5} max={1440} className="w-28" value={form.agent_every_minutes}
                          onChange={(e) => set({ agent_every_minutes: Number(e.target.value) })} />
                        <span className="text-[13px] text-ink-600">minutes</span>
                      </div>
                    </Field>
                  </div>
                  {src.key === "sql_server" && (
                    <p className="mt-2 text-[12.5px] text-amber-800">
                      SQL Server does not let the agent (SYSTEM) read job and backup history until you run the script on this monitor's Setup tab, once on each instance.
                    </p>
                  )}
                  {src.lists_jobs && agentDevice && (
                    <DeviceJobPicker deviceId={agentDevice.id} deviceName={agentDevice.name} source={src.key} value={form.job_match}
                      onPick={(job) => setForm((f) => ({
                        ...f, job_match: job,
                        // A name still at its default follows the job.
                        name: !f.name.trim() || f.name === src.name || f.name === f.job_match ? job || src.name : f.name,
                      }))} />
                  )}
                </ChannelBox>
              )}
            </div>
          </Section>
        )}

        <Section title="When a result is due" help="A due result that does not arrive counts as missed. With several jobs, a result of any of them will do; a job can have a due time of its own on the monitor's Overview.">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <Field label="Expect results">
              <Select value={schedule.type} onChange={(e) => {
                const type = e.target.value as Schedule["type"];
                setForm((f) => ({ ...f, schedule: type === "days" ? { type, days: [1, 2, 3, 4, 5], due: "08:00" } : type === "interval" ? { type, hours: 26 }
                  : type === "failures" ? { type, hours: 24 } : { type } }));
              }}>
                <option value="interval">At least every so many hours</option>
                <option value="days">By a time on chosen days</option>
                <option value="failures">Only problems are reported</option>
                <option value="none">Never count a result as missed</option>
              </Select>
            </Field>
            {(schedule.type === "interval" || schedule.type === "failures") && (
              <Field label={schedule.type === "interval" ? "A result at least every" : "A problem clears after"}
                hint={schedule.type === "interval" ? "26 hours suits a daily job with some slack." : "For products that send only problems (Datto, Cove)."}>
                <div className="flex items-center gap-2">
                  <Input type="number" min={1} max={2160} className="w-28" value={schedule.hours ?? ""} onChange={(e) => setSchedule({ hours: Number(e.target.value) })} />
                  <span className="text-[13px] text-ink-600">hours</span>
                </div>
              </Field>
            )}
            {schedule.type === "days" && (
              <Field label="Due by" hint="In the monitor's time zone.">
                <Input type="time" className="w-32" value={schedule.due ?? "08:00"} onChange={(e) => setSchedule({ due: e.target.value })} />
              </Field>
            )}
            <Field label="Time zone" help="For due times and the day-by-day history.">
              <TimeZoneSelect value={form.timezone} onChange={(timezone) => set({ timezone })} />
            </Field>
          </div>
          {schedule.type === "days" && (
            <div className="flex flex-wrap gap-3">
              {WEEKDAYS.map((d, i) => (
                <Checkbox key={d} label={d} checked={!!schedule.days?.includes(i)}
                  onChange={(v) => setSchedule({ days: v ? [...(schedule.days ?? []), i].sort() : (schedule.days ?? []).filter((x) => x !== i) })} />
              ))}
            </div>
          )}
        </Section>

        <Section title="Alerts" help="An alert resolves itself when the backup is healthy again.">
          <div className="grid gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Checkbox label="Alert when a backup fails" checked={form.alert_failure} onChange={(v) => set({ alert_failure: v })} />
              {form.alert_failure && (
                <span className="flex items-center gap-1.5 text-[13px] text-ink-600">
                  after
                  <Input type="number" min={1} max={20} className="h-7 w-16" aria-label="Failures in a row" value={form.failures_to_alert} onChange={(e) => set({ failures_to_alert: Number(e.target.value) })} />
                  {form.failures_to_alert === 1 ? "failure" : "failures in a row"}
                </span>
              )}
            </div>
            <Checkbox label="Alert when a due result is missed or cannot arrive" checked={form.alert_missed} onChange={(v) => set({ alert_missed: v })}
              help="Cannot arrive: the agent that relays the monitor's SNMP traps is offline or cannot listen." />
            <Checkbox label="Alert on warnings" checked={form.alert_warning} onChange={(v) => set({ alert_warning: v })} />
          </div>
          <div className="flex flex-wrap items-end gap-x-6 gap-y-3">
            <Field label="Alert severity" className="w-48">
              <Select value={form.severity} onChange={(e) => set({ severity: e.target.value })}>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s[0]!.toUpperCase() + s.slice(1)}</option>)}
              </Select>
            </Field>
            <div className="flex h-9 items-center"><Switch checked={form.notify} onChange={(v) => set({ notify: v })} label="Send notifications" help="Alerts go to the alert notification channels whose minimum severity they meet." /></div>
            <div className="flex h-9 items-center"><Switch checked={form.create_ticket} onChange={(v) => set({ create_ticket: v })} label="Open a ticket" help={`Each new alert opens a ticket for the ${single ? "company" : "client"}.`} /></div>
          </div>
        </Section>

        <Section title="Protected devices" help="Optional. The devices this backup covers; their device pages show it.">
          <div className="flex flex-wrap items-center gap-1.5">
            {devices.map((d) => (
              <span key={d.id} className="inline-flex items-center gap-1 rounded-md bg-ink-100 px-2 py-0.5 text-[12.5px] text-ink-800">
                {d.name}
                <button type="button" aria-label={`Remove ${d.name}`} className="text-ink-400 hover:text-ink-800" onClick={() => setDevices(devices.filter((x) => x.id !== d.id))}>
                  <X className="size-3.5" />
                </button>
              </span>
            ))}
            <Button size="sm" variant="secondary" icon={Plus} disabled={!form.client_id} onClick={() => setPicking("devices")}>Add devices</Button>
          </div>
        </Section>

        <Section title="Notes">
          <Textarea rows={2} value={form.notes} onChange={(e) => set({ notes: e.target.value })} placeholder="Where the backup goes, who to call, retention…" />
        </Section>
      </form>
      <ClientDevicePicker open={picking !== null} clientId={form.client_id} multiple={picking === "devices"} onClose={() => setPicking(null)}
        title={picking === "devices" ? "Devices this backup protects" : picking === "relay" ? "Device that receives the traps" : "Device that collects"}
        onPick={(list) => {
          if (picking === "agent") setAgentDevice(list[0] ? { id: list[0].id, name: deviceLabel(list[0]) } : null);
          else if (picking === "relay") setRelayDevice(list[0] ? { id: list[0].id, name: deviceLabel(list[0]) } : null);
          else setDevices((cur) => [...cur, ...list.filter((d) => !cur.some((c) => c.id === d.id)).map((d) => ({ id: d.id, name: deviceLabel(d) }))]);
          setPicking(null);
        }} />
    </Modal>
  );
}

function ChannelBox({ channel, on, onChange, text, children }: { channel: Channel; on: boolean; onChange: (v: boolean) => void; text: ReactNode; children?: ReactNode }) {
  const Icon = CHANNEL[channel].icon;
  return (
    <div className={cx("rounded-lg border px-3 py-2.5", on ? "border-brand-200 bg-brand-50/40" : "border-ink-200")}>
      <div className="flex items-start gap-3">
        <Icon className="mt-0.5 size-4 shrink-0 text-ink-500" />
        <div className="min-w-0 flex-1">
          <Switch checked={on} onChange={onChange} label={<span className="font-medium">{CHANNEL[channel].label}</span>} />
          <p className="mt-0.5 text-[12.5px] text-ink-600">{text}</p>
          {on && children && <div className="mt-2.5">{children}</div>}
        </div>
      </div>
    </div>
  );
}

/** The jobs the collecting device's backup product has, to choose the one this monitor watches. The server keeps the
 * list from the device's last collection; a device it has none for is asked (a run of the report script). */
function DeviceJobPicker({ deviceId, deviceName, source, value, onPick }: {
  deviceId: number; deviceName: string; source: string; value: string; onPick: (job: string) => void;
}) {
  const canWrite = useCan("devices.manage");
  const { toast } = useFeedback();
  const qc = useQueryClient();
  const key = ["backup-device-jobs", deviceId, source];
  const { data, error } = useQuery({
    queryKey: key,
    queryFn: () => api.get<DeviceBackupJobs>(`/rmm/devices/${deviceId}/backup-jobs`, { source }),
    refetchInterval: (q) => (q.state.data?.pending ? 3000 : false),
  });
  const [asking, setAsking] = useState(false);
  const [filter, setFilter] = useState("");
  const ask = async () => {
    setAsking(true);
    try {
      qc.setQueryData(key, await api.post<DeviceBackupJobs>(`/rmm/devices/${deviceId}/backup-jobs`, { source }));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setAsking(false);
    }
  };
  const jobs = data?.jobs ?? [];
  const f = filter.trim().toLowerCase();
  const shown = f ? jobs.filter((j) => j.name.toLowerCase().includes(f) || (j.type ?? "").toLowerCase().includes(f)) : jobs;
  const current = value.trim().toLowerCase();
  const chip = (on: boolean) => cx("rounded-md border px-2 py-1 text-left text-[12.5px] transition-colors",
    on ? "border-brand-600 bg-brand-50 text-ink-900 ring-1 ring-brand-600" : "border-ink-200 bg-white text-ink-800 hover:border-ink-300 hover:bg-ink-50");
  return (
    <div className="mt-3 rounded-md border border-ink-200 bg-white px-3 py-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1 text-[12.5px] font-medium text-ink-700">
          Jobs on {deviceName}
          {data?.collected_at && <span className="font-normal text-ink-500"> · listed <Ago ts={data.collected_at} /></span>}
          <HelpTip>
            As the device's report script last listed them. Choosing one fills in the job above.
            {source === "sql_server" && " A \"Database\" entry watches that database's full and differential backups instead of a SQL Server Agent job."}
          </HelpTip>
        </div>
        {canWrite && data && (
          <Button size="sm" variant="ghost" icon={RefreshCcw} disabled={data.pending || asking} onClick={() => void ask()}>
            {data.collected_at ? "List again" : "List jobs"}
          </Button>
        )}
      </div>
      {error ? <p className="mt-1 text-[12.5px] text-red-700">{errorMessage(error)}</p> : !data ? (
        <p className="mt-1 flex items-center gap-2 text-[12.5px] text-ink-500"><Spinner className="size-4" /> Loading…</p>
      ) : (
        <>
          {data.pending && (
            <p className="mt-1 flex items-center gap-2 text-[12.5px] text-ink-600">
              <Spinner className="size-4" />
              {data.online ? `Asking ${deviceName} for its jobs…` : `${deviceName} is offline. It answers when it is back, within 15 minutes.`}
            </p>
          )}
          {!data.pending && data.problem && <p className="mt-1 text-[12.5px] text-amber-800">{data.problem}</p>}
          {!data.pending && !data.collected_at && !data.problem && (
            <p className="mt-1 text-[12.5px] text-ink-500">No job list from {deviceName} yet.</p>
          )}
          {data.collected_at && jobs.length === 0 && !data.pending && <p className="mt-1 text-[12.5px] text-ink-500">{deviceName} listed no jobs.</p>}
          {jobs.length > 0 && (
            <div className="mt-2 space-y-2">
              {jobs.length > 12 && <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={`Find among ${jobs.length}`} className="max-w-xs" />}
              <div className="flex flex-wrap gap-1.5">
                <button type="button" aria-pressed={!current} className={chip(!current)} onClick={() => onPick("")}>Every job</button>
              </div>
              {/* One row per job type (SQL Server: agent jobs, then databases), so the type is not repeated on every chip. */}
              {groupByType(shown).map(([type, list]) => (
                <div key={type} className="space-y-1">
                  {type && <div className="text-[11.5px] font-medium text-ink-500">{type}</div>}
                  <div className="flex flex-wrap gap-1.5">
                    {list.map((j) => (
                      <button key={j.name} type="button" aria-pressed={current === j.name.toLowerCase()} className={chip(current === j.name.toLowerCase())}
                        onClick={() => onPick(j.name)}>
                        {j.name}
                        {j.scheduled === false && <span className="ml-1 text-ink-500">· not scheduled</span>}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </div>
  );
}

type DeviceJob = DeviceBackupJobs["jobs"][number];

/** Jobs by type, headed by the plural type ("SQL Server Agent jobs"), in the order each type first appears; SQL
 * Server's databases (type "Database") come after its jobs. Jobs without a type come under "". */
function groupByType(jobs: DeviceJob[]): [string, DeviceJob[]][] {
  const groups = new Map<string, DeviceJob[]>();
  for (const j of jobs) groups.set(j.type ?? "", [...(groups.get(j.type ?? "") ?? []), j]);
  const plural = (t: string) => (!t || /s$/i.test(t) ? t : /[^aeiou]y$/i.test(t) ? `${t.slice(0, -1)}ies` : `${t}s`);
  return [...groups.entries()].sort(([a], [b]) => Number(a === "Database") - Number(b === "Database")).map(([t, list]) => [plural(t), list]);
}

/** The device picker, limited to the monitor's client. */
function ClientDevicePicker({ open, clientId, multiple, title, onClose, onPick }: {
  open: boolean; clientId: number | null; multiple: boolean; title: string; onClose: () => void; onPick: (list: PickedDevice[]) => void;
}) {
  if (!clientId) return null;
  return (
    <DevicePickerDialog open={open} onClose={onClose} multiple={multiple} clientId={clientId}
      title={title} confirmLabel={multiple ? "Add" : "Choose"} onPick={onPick} />
  );
}

function RadioCard({ checked, onChange, title, text }: { checked: boolean; onChange: () => void; title: string; text: string }) {
  return (
    <label className={cx("flex cursor-pointer items-start gap-2.5 rounded-md border px-3 py-2", checked ? "border-brand-300 bg-white" : "border-ink-200 bg-white/60 hover:border-ink-300")}>
      <input type="radio" className="mt-1 accent-brand-600" checked={checked} onChange={onChange} />
      <span className="min-w-0">
        <span className="block text-[13px] font-medium text-ink-900">{title}</span>
        <span className="block text-[12.5px] text-ink-600">{text}</span>
      </span>
    </label>
  );
}
