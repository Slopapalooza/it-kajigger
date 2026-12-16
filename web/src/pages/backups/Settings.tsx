// Page: backup monitoring settings at /admin/backups (administrators). The shared backup address, the alert settings
// new monitors start with, and the SNMP trap receiver.
import { useQuery } from "@tanstack/react-query";
import { DatabaseBackup, ShieldAlert } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, EmptyState, ErrorNote, Field, Input, Loading, PageHeader, Select, Switch, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useInvalidate, useIsAdmin, useMode } from "@/lib/scope";
import { SEVERITIES, TimeZoneSelect } from "./shared";

export type MonitorDefaults = {
  severity: string; failures_to_alert: number; alert_warning: boolean; notify: boolean; create_ticket: boolean; timezone: string;
};

export type BackupSettings = {
  email_address: string; shared_address: string; base_address: string;
  /** Missing on a server from before 2026-12-07. */
  defaults?: MonitorDefaults; company_timezone?: string;
  snmp: { listening: boolean; configured: string; host: string; port: string };
};

/** What a new monitor starts with when the server has no saved defaults. */
export const BUILT_IN_DEFAULTS: MonitorDefaults = { severity: "major", failures_to_alert: 1, alert_warning: false, notify: true, create_ticket: false, timezone: "" };

export function useBackupSettings(enabled = true) {
  return useQuery({ queryKey: ["backups", "settings"], enabled, queryFn: () => api.get<BackupSettings>("/rmm/backup-settings"), staleTime: 60_000 });
}

function useSave() {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const save = async (body: Partial<Pick<BackupSettings, "email_address" | "defaults">>) => {
    setSaving(true);
    setError(null);
    try {
      await api.put("/rmm/backup-settings", body);
      toast("Backup settings saved");
      invalidate("backups");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setSaving(false);
    }
  };
  return { save, saving, error };
}

function EmailCard({ data }: { data: BackupSettings }) {
  const { save, saving, error } = useSave();
  const [value, setValue] = useState(data.email_address);
  useEffect(() => setValue(data.email_address), [data.email_address]);
  // With no address saved, the server uses the first ticket mailbox with +backups.
  const fallback = data.email_address ? "" : data.shared_address;
  const dirty = value.trim().toLowerCase() !== data.email_address;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void save({ email_address: value.trim() });
  };

  return (
    <Card title="Backup email">
      <form onSubmit={submit} className="space-y-3.5">
        {!data.base_address && (
          <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            Monitor addresses are built on the ticket mailbox. <Link to="/admin/ticket-email" className="font-semibold underline-offset-2 hover:underline">Set up ticket email</Link> first.
          </p>
        )}
        <Field
          label="Shared backup address"
          help={<>Backup notifications sent here are matched to a monitor by sender and job. Each monitor also gets its own address: this one with +bk-<i>code</i> added.</>}
          hint={<>Must reach a ticket mailbox that accepts plus addresses (Microsoft 365 and Google Workspace do). Empty: {fallback || "the first ticket mailbox with +backups"}.</>}
        >
          <Input type="email" value={value} onChange={(e) => setValue(e.target.value)} placeholder={fallback || "backups@yourcompany.com"} autoComplete="off" />
        </Field>
        <ErrorNote error={error} />
        <div className="flex items-center gap-2">
          <Button variant="primary" type="submit" loading={saving} disabled={!dirty}>Save</Button>
          {dirty && <span className="text-[12.5px] text-ink-500">Unsaved changes</span>}
        </div>
      </form>
    </Card>
  );
}

function DefaultsCard({ data }: { data: BackupSettings }) {
  const { save, saving, error } = useSave();
  const { single } = useMode();
  const saved = data.defaults ?? BUILT_IN_DEFAULTS;
  const [d, setD] = useState<MonitorDefaults>(saved);
  useEffect(() => setD(data.defaults ?? BUILT_IN_DEFAULTS), [data.defaults]);
  const set = (p: Partial<MonitorDefaults>) => setD((cur) => ({ ...cur, ...p }));
  const dirty = JSON.stringify(d) !== JSON.stringify(saved);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void save({ defaults: d });
  };

  return (
    <Card title="New monitor defaults" help="What the form fills in for a new backup monitor. Changing these does not change existing monitors.">
      <form onSubmit={submit} className="space-y-3.5">
        {!data.defaults && <p className="text-[13px] text-amber-800">This server does not store defaults yet. Update the server to save them.</p>}
        <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
          <Field label="Alert severity">
            <Select value={d.severity} onChange={(e) => set({ severity: e.target.value })}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s[0]!.toUpperCase() + s.slice(1)}</option>)}
            </Select>
          </Field>
          <Field label="Alert after">
            <div className="flex items-center gap-2">
              <Input type="number" min={1} max={20} className="w-20" value={d.failures_to_alert} onChange={(e) => set({ failures_to_alert: Number(e.target.value) })} />
              <span className="text-[13px] text-ink-600">{d.failures_to_alert === 1 ? "failure" : "failures in a row"}</span>
            </div>
          </Field>
          <Field label="Time zone" help="For due times and the day-by-day history." className="sm:col-span-2">
            <TimeZoneSelect value={d.timezone} onChange={(timezone) => set({ timezone })}
              emptyLabel={data.company_timezone ? `Company time zone (${data.company_timezone})` : "The technician's browser time zone"} />
          </Field>
        </div>
        <div className="flex flex-col gap-2.5">
          <Switch checked={d.alert_warning} onChange={(v) => set({ alert_warning: v })} label="Alert on warnings" />
          <Switch checked={d.notify} onChange={(v) => set({ notify: v })} label="Send notifications"
            help={<>Alerts go to the <Link to="/admin/notifications" className="underline">alert notification</Link> channels whose minimum severity they meet.</>} />
          <Switch checked={d.create_ticket} onChange={(v) => set({ create_ticket: v })} label="Open a ticket" help={`Each new backup alert opens a ticket for the ${single ? "company" : "monitor's client"}.`} />
        </div>
        <ErrorNote error={error} />
        <div className="flex items-center gap-2">
          <Button variant="primary" type="submit" loading={saving} disabled={!dirty || !data.defaults}>Save</Button>
          {dirty && <span className="text-[12.5px] text-ink-500">Unsaved changes</span>}
        </div>
      </form>
    </Card>
  );
}

function SnmpCard({ data }: { data: BackupSettings }) {
  const failed = !data.snmp.listening && !!data.snmp.configured;
  return (
    <Card
      title="SNMP trap receiver"
      help="Lets backup servers send SNMP traps straight to this server. Without it, monitors take traps through an agent on the backup server's network, which keeps traps off the internet."
      actions={<Badge tone={data.snmp.listening ? "green" : failed ? "red" : "gray"} dot>{data.snmp.listening ? "Listening" : failed ? "Not listening" : "Off"}</Badge>}
    >
      <div className="space-y-2 text-[13px] text-ink-700">
        {data.snmp.listening ? (
          <p>Backup servers send traps to <span className="font-mono">{data.snmp.host}</span>, UDP port <span className="font-mono">{data.snmp.port}</span>.</p>
        ) : failed ? (
          <p className="text-red-700">
            <span className="font-mono">KAJIGGER_SNMP_LISTEN</span> is <span className="font-mono">{data.snmp.configured}</span>, but the receiver could not open that
            port. The server log says why (often another program on the port, or no permission for ports below 1024).
          </p>
        ) : (
          <p>
            To turn it on, set <span className="font-mono">KAJIGGER_SNMP_LISTEN</span> (for example <span className="font-mono">:162</span>) in the server's environment,
            publish UDP {data.snmp.port} in Docker, and restart.
          </p>
        )}
        {data.snmp.listening && <p className="text-ink-500">Set by <span className="font-mono">KAJIGGER_SNMP_LISTEN</span> in the server's environment.</p>}
      </div>
    </Card>
  );
}

export default function BackupSettingsPage() {
  const isAdmin = useIsAdmin();
  const { data, error, isLoading } = useBackupSettings(isAdmin);
  if (!isAdmin) return <EmptyState icon={ShieldAlert} title="Administrators only">Backup monitoring settings are managed by administrators.</EmptyState>;
  return (
    <>
      <PageHeader icon={DatabaseBackup} title="Backup monitoring" actions={<Link to="/backups"><Button icon={DatabaseBackup}>Backups</Button></Link>} />
      {error ? <ErrorNote error={error} /> : isLoading || !data ? <Loading /> : (
        <div className="grid max-w-3xl gap-4">
          <EmailCard data={data} />
          <DefaultsCard data={data} />
          <SnmpCard data={data} />
          <p className="text-[13px] text-ink-600">
            How long backup results and unmatched reports are kept is set under{" "}
            <Link to="/admin/settings?tab=retention" className="font-semibold text-brand-700 underline-offset-2 hover:underline">Data retention</Link>.
          </p>
        </div>
      )}
    </>
  );
}
