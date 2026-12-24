// Administration settings: company details, when technicians are signed out, outgoing email, tickets and time, device folders, the IT folder, documentation, data retention, and the mode (MSP or single company). Administrators only.
// API keys and the Chocolatey package list have their own pages; old links to those tabs are redirected.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Settings as SettingsIcon } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Navigate, useSearchParams } from "react-router";
import { Button, Card, ErrorNote, Field, Input, Loading, PageHeader, Select, Switch, Tabs, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage } from "@/lib/api";
import { useInvalidate, useScope } from "@/lib/scope";
import { MailSettingsTab } from "@/pages/billing/MailSettings";
import { TicketCategoriesCard } from "@/pages/psa/ticket/categories";
import { AdminOnly, isJsonEqual, NumberInput, useUnsavedGuard } from "../shared";
import { RetentionTab } from "./RetentionSettings";
import { FolderTemplateTab } from "./FolderTemplate";
import { ItFolderTab } from "./ItFolder";
import { LogoCard } from "./Branding";
import { ModeTab } from "./ModeSettings";
import { VirusTotalTab } from "@/pages/jit/VirusTotalTab";

type Company = { name?: string; phone?: string; email?: string; website?: string; address?: string; timezone?: string };

/** IANA time zone names the browser knows, with the browser's own zone. */
function timeZones(): { all: string[]; mine: string } {
  const mine = Intl.DateTimeFormat().resolvedOptions().timeZone || "";
  const list = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.("timeZone") ?? [];
  return { all: list.includes(mine) || !mine ? list : [...list, mine].sort(), mine };
}

/** Loads one settings object and saves it back whole, keeping keys this form does not know about. */
function useSetting<T extends Record<string, unknown>>(key: string) {
  const qc = useQueryClient();
  const query = useQuery({ queryKey: ["settings", key], queryFn: () => api.get<T>(`/settings/${key}`) });
  const save = async (patch: Partial<T>) => {
    const next = await api.put<T>(`/settings/${key}`, { ...(query.data ?? {}), ...patch });
    qc.setQueryData(["settings", key], next);
    return next;
  };
  return { ...query, save };
}

function CompanyTab() {
  const { data, error, isLoading, save } = useSetting<Company>("company");
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [form, setForm] = useState<Required<Company>>({ name: "", phone: "", email: "", website: "", address: "", timezone: "" });
  const zones = timeZones();
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  const fromData = (d: Company | undefined): Required<Company> => ({ name: d?.name ?? "", phone: d?.phone ?? "", email: d?.email ?? "", website: d?.website ?? "", address: d?.address ?? "", timezone: d?.timezone ?? "" });
  useEffect(() => {
    if (data) setForm(fromData(data));
  }, [data]);
  const dirty = !!data && !isJsonEqual(form, fromData(data));
  useUnsavedGuard(dirty, { guardQuery: true });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) return setSaveError(new Error("Enter your company's name."));
    if (form.email.trim() && !/^\S+@\S+\.\S+$/.test(form.email.trim())) return setSaveError(new Error("Enter a valid email address, or leave it empty."));
    setBusy(true);
    setSaveError(null);
    try {
      await save({ name: form.name.trim(), phone: form.phone.trim(), email: form.email.trim(), website: form.website.trim(), address: form.address.trim(), timezone: form.timezone });
      toast("Company details saved");
      invalidate("auth-status");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading) return <Loading />;
  const set = (k: keyof Company, v: string) => setForm((f) => ({ ...f, [k]: v }));
  return (
    <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
      <div className="min-w-0 space-y-4">
      <Card title="Your company">
        <form onSubmit={submit} className="space-y-3.5">
          <div className="grid gap-3.5 sm:grid-cols-2">
            <Field label="Company name" required className="sm:col-span-2"><Input value={form.name} maxLength={120} onChange={(e) => set("name", e.target.value)} /></Field>
            <Field label="Support phone"><Input type="tel" value={form.phone} placeholder="+1 555 010 0199" onChange={(e) => set("phone", e.target.value)} /></Field>
            <Field label="Support email"><Input type="email" value={form.email} placeholder="support@example.com" onChange={(e) => set("email", e.target.value)} /></Field>
            <Field label="Website" className="sm:col-span-2"><Input value={form.website} placeholder="example.com" onChange={(e) => set("website", e.target.value)} /></Field>
            <Field label="Address" className="sm:col-span-2"><Textarea rows={3} value={form.address} onChange={(e) => set("address", e.target.value)} /></Field>
            <Field
              label="Time zone" className="sm:col-span-2"
              hint={<>
                Sets what "today" is: the date on new invoices, quotes, and purchases, when invoices become overdue, and when recurring billing runs.
                {!form.timezone && zones.mine && zones.mine !== "UTC" && <> <button type="button" className="font-medium text-brand-700 hover:underline" onClick={() => set("timezone", zones.mine)}>Use {zones.mine.replace(/_/g, " ")}</button></>}
              </>}
            >
              <Select value={form.timezone} onChange={(e) => set("timezone", e.target.value)} aria-label="Time zone">
                <option value="">UTC (not set)</option>
                {form.timezone && !zones.all.includes(form.timezone) && <option value={form.timezone}>{form.timezone}</option>}
                {zones.all.filter((z) => z !== "UTC").map((z) => <option key={z} value={z}>{z.replace(/_/g, " ")}</option>)}
              </Select>
            </Field>
          </div>
          <ErrorNote error={saveError} />
          <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
            {dirty && <Button onClick={() => { setForm(fromData(data)); setSaveError(null); }}>Discard</Button>}
            <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save company details</Button>
          </div>
        </form>
      </Card>
      </div>
      <div className="min-w-0 space-y-4">
      <Card title="Where this appears">
        <div className="space-y-3 text-[13px] leading-relaxed text-ink-600">
          <p>Clients see these details in the tray icon on their devices. Every email template can use them (Administration › Email templates), and the name titles the client portal.</p>
          <div className="rounded-lg border border-ink-200 bg-ink-50 p-3">
            <div className="text-[11px] font-semibold tracking-wider text-ink-400 uppercase">Tray preview</div>
            <div className="mt-1.5 font-semibold text-ink-900">{form.name.trim() || "Your company"}</div>
            <div className="text-ink-700">{form.phone.trim() || <span className="text-ink-400">No phone number</span>}</div>
            <div className="text-ink-700">{form.email.trim() || <span className="text-ink-400">No email address</span>}</div>
          </div>
          <p>A policy can override them under Agent and tray.</p>
        </div>
      </Card>
      <LogoCard />
      </div>
    </div>
  );
}

/** How long a technician may leave the page unused, in minutes. 12 hours until it is set (DefaultIdleMinutes on the server). */
const IDLE_DEFAULT = 720;
const IDLE_CHOICES: [number, string][] = [
  [15, "15 minutes"], [30, "30 minutes"], [60, "1 hour"], [120, "2 hours"], [240, "4 hours"], [480, "8 hours"], [720, "12 hours"],
  [1440, "1 day"], [4320, "3 days"], [10080, "7 days"],
];

/** When technicians are signed out ("sign_in" setting). */
function SignInTab() {
  const { data, error, isLoading, save } = useSetting<{ idle_minutes?: number }>("sign_in");
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading) return <Loading />;
  const idle = data?.idle_minutes ?? IDLE_DEFAULT;
  const choices = IDLE_CHOICES.some(([m]) => m === idle) ? IDLE_CHOICES : [...IDLE_CHOICES, [idle, `${idle} minutes`] as [number, string]].sort((a, b) => a[0] - b[0]);
  const change = async (minutes: number) => {
    setBusy(true);
    setSaveError(null);
    try {
      await save({ idle_minutes: minutes });
      toast(`Technicians are signed out after ${choices.find(([m]) => m === minutes)?.[1]} without activity`);
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Signing out" className="max-w-3xl">
      <div className="space-y-3">
        <Field label="Sign technicians out after this long without activity" hint="Applies to everyone at once, also to people who are signed in now. Whoever is working stays signed in, for up to 30 days.">
          <Select className="w-40" value={idle} disabled={busy} onChange={(e) => void change(Number(e.target.value))}>
            {choices.map(([m, label]) => <option key={m} value={m}>{label}</option>)}
          </Select>
        </Field>
        <ErrorNote error={saveError} />
      </div>
    </Card>
  );
}

/** The auto-close period the server uses: it closes after 72 hours when the setting was never saved. */
const closeOf = (d?: { autoclose_hours?: number }) => (d?.autoclose_hours == null ? 72 : Math.max(0, Number(d.autoclose_hours) || 0));

/** Ticket automation and the working day, both stored in the "tickets" setting, saved together. */
function TicketsTab() {
  const { data, error, isLoading, save } = useSetting<{ autoclose_hours?: number; work_day_hours?: number }>("tickets");
  const { toast } = useFeedback();
  const [on, setOn] = useState(false);
  const [hours, setHours] = useState<number | undefined>(72);
  const [workDay, setWorkDay] = useState<number | undefined>(8);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  const load = (d: { autoclose_hours?: number; work_day_hours?: number } | undefined) => {
    const h = closeOf(d);
    setOn(h > 0);
    setHours(h > 0 ? h : 72);
    setWorkDay(Number(d?.work_day_hours) || 8);
  };
  useEffect(() => {
    if (data) load(data);
  }, [data]);
  const savedClose = closeOf(data);
  const savedWorkDay = Number(data?.work_day_hours) || 8;
  const close = on ? hours ?? 0 : 0;
  const dirty = !!data && (close !== savedClose || workDay !== savedWorkDay);
  useUnsavedGuard(dirty, { guardQuery: true });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (on && (!hours || !Number.isInteger(hours) || hours < 1 || hours > 8760)) return setSaveError(new Error("Enter a whole number of hours between 1 and 8,760 (one year) to close resolved tickets after."));
    if (!workDay || workDay < 1 || workDay > 24 || !Number.isInteger(workDay * 4)) return setSaveError(new Error("Enter a working day between 1 and 24 hours, in steps of a quarter hour."));
    setBusy(true);
    setSaveError(null);
    try {
      // Auto-close is sent only when it changed, so saving the working day never stores a value for it.
      await save({ ...(close !== savedClose ? { autoclose_hours: close } : {}), work_day_hours: workDay });
      toast("Ticket and time settings saved");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading) return <Loading />;
  const days = hours && hours >= 24 ? ` (${hours % 24 === 0 ? hours / 24 : (hours / 24).toFixed(1)} day${hours === 24 ? "" : "s"})` : "";
  return (
    <Card title="Tickets and time" className="max-w-3xl">
      <form onSubmit={submit} className="space-y-4">
        <div className="space-y-3">
          <Switch checked={on} onChange={setOn} label="Close resolved tickets automatically" />
          {on && (
            <Field label="Close after" hint={`Tickets close ${hours ?? "…"} hour${hours === 1 ? "" : "s"}${days} after they are resolved.`}>
              <div><NumberInput value={hours} min={1} max={8760} suffix="hours" onChange={setHours} /></div>
            </Field>
          )}
        </div>
        <Field label="Working day" hint="Utilization in the Time and utilization report compares logged hours with this many hours on each weekday.">
          <div><NumberInput value={workDay} min={1} max={24} step={0.25} suffix="hours" onChange={setWorkDay} /></div>
        </Field>
        <ErrorNote error={saveError} />
        <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
          {dirty && <Button onClick={() => { load(data); setSaveError(null); }}>Discard</Button>}
          <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save</Button>
        </div>
      </form>
    </Card>
  );
}

/** Documentation: whether certificate checks may connect to internal network addresses ("certificates" setting). */
function DocumentationTab() {
  const { data, error, isLoading, save } = useSetting<{ internal_hosts?: boolean }>("certificates");
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading) return <Loading />;
  const on = !!data?.internal_hosts;
  const change = async (next: boolean) => {
    setBusy(true);
    setSaveError(null);
    try {
      await save({ internal_hosts: next });
      toast(next ? "Certificates on internal hosts can be read" : "Certificates are read from public addresses only");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Certificates" className="max-w-3xl">
      <div className="space-y-3">
        <Switch checked={on} onChange={(v) => void change(v)} disabled={busy} label="Read certificates from internal network addresses" />
        <p className="text-[13px] leading-relaxed text-ink-600">
          Reading a certificate makes this server connect to the host and port a technician enters, and the hourly check
          connects to them again. Off, it connects only to public addresses, so the check cannot be used to probe the
          server's own network. Turn it on to document certificates of servers on a private network this server can reach
          (10.x, 172.16–31.x, 192.168.x, and names that resolve to them). This server itself, link-local addresses, and
          cloud metadata services are never checked.
        </p>
        <ErrorNote error={saveError} />
      </div>
    </Card>
  );
}

// Who you are and how the server is used first, then mail, the service desk, devices, housekeeping, and the one
// outside lookup service.
const TABS = [
  { id: "company", label: "Company" }, { id: "mode", label: "Operating mode" }, { id: "sign-in", label: "Sign-in" }, { id: "email", label: "Outgoing email" },
  { id: "tickets", label: "Tickets and time" }, { id: "device-folders", label: "Device folders" }, { id: "it-folder", label: "IT folder" },
  { id: "documentation", label: "Documentation" }, { id: "retention", label: "Data retention" }, { id: "virustotal", label: "VirusTotal" },
];
/** Tabs that moved to their own pages. */
const MOVED: Record<string, string> = { "api-keys": "/admin/api-keys", packages: "/admin/packages" };

function SettingsPage() {
  const scope = useScope();
  const [params, setParams] = useSearchParams();
  const asked = params.get("tab") ?? "";
  if (MOVED[asked]) return <Navigate to={scope.to(MOVED[asked])} replace />;
  const tab = TABS.some((t) => t.id === asked) ? asked : "company";
  return (
    <>
      <PageHeader icon={SettingsIcon} title="Settings" />
      <Tabs value={tab} onChange={(v) => setParams(v === "company" ? {} : { tab: v }, { replace: true })} tabs={TABS} />
      {tab === "company" && <CompanyTab />}
      {tab === "sign-in" && <SignInTab />}
      {tab === "email" && <MailSettingsTab />}
      {tab === "tickets" && <div className="space-y-4"><TicketsTab /><TicketCategoriesCard /></div>}
      {tab === "documentation" && <DocumentationTab />}
      {tab === "retention" && <RetentionTab />}
      {tab === "device-folders" && <FolderTemplateTab />}
      {tab === "it-folder" && <ItFolderTab />}
      {tab === "mode" && <ModeTab />}
      {tab === "virustotal" && <VirusTotalTab />}
    </>
  );
}

export default function Settings() {
  return <AdminOnly><SettingsPage /></AdminOnly>;
}
