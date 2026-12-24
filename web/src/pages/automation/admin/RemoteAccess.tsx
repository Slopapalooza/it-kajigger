// Remote access settings (administrators): whether ITKJ Remote is enabled, where its rendezvous and relay servers are,
// the keys that tie them to this server, and the packages devices (ITKJ Remote) and technicians (ITKJ Remote Viewer) install.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Download, PackageOpen, ScreenShare, Upload } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { Button, Card, Checkbox, cx, ErrorNote, Field, Input, Loading, Modal, PageHeader, Select, Switch, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage } from "@/lib/api";
import { fmtBytes, fmtDateTime, timeAgo } from "@/lib/format";
import { useInvalidate, useScope } from "@/lib/scope";
import { minutesLabel } from "@/pages/rmm/guest";
import type { RemotePackage, RemoteSettings, RemoteViewer } from "@/pages/rmm/remote";
import { AdminOnly, CopyButton, isJsonEqual, NumberInput, useUnsavedGuard } from "../shared";
import { useBuildBundle } from "./buildBundle";

type Form = { enabled: boolean; rendezvous_address: string; relay_address: string; server_key: string; session_ttl_seconds: number | undefined; device_token_check: boolean };
type Component = "remote" | "viewer" | "support";

const KEY = ["rmm-remote-settings"];
const TTL_MIN = 30;
const TTL_MAX = 600;

const formOf = (s: RemoteSettings): Form => ({
  enabled: !!s.enabled, rendezvous_address: s.rendezvous_address ?? "", relay_address: s.relay_address ?? "", server_key: s.server_key ?? "",
  session_ttl_seconds: s.session_ttl_seconds || 120, device_token_check: !!s.device_token_check,
});

/** `host` or `host:port`, where the host is a name or an address (IPv6 in brackets when a port follows). */
function addressProblem(v: string): string | null {
  if (!v) return null;
  if (/\s/.test(v) || /^[a-z][a-z0-9+.-]*:\/\//i.test(v) || v.includes("/")) return "Enter a host name or address, optionally followed by a port, for example remote.example.com:21116.";
  const m = /^(\[[0-9a-f:.]+\]|[^:[\]]+)(?::(\d{1,5}))?$/i.exec(v);
  if (!m) return "Enter a host name or address, optionally followed by a port. Put an IPv6 address in square brackets.";
  if (m[2] !== undefined && (Number(m[2]) < 1 || Number(m[2]) > 65535)) return "The port must be between 1 and 65535.";
  return null;
}

/** What an empty address field falls back to: the host of the server's public URL with the standard port. */
function defaultAddress(s: RemoteSettings, saved: string | null, effective: string | null, port: number): string {
  if (!saved && effective) return effective;
  let host = window.location.hostname;
  try {
    if (s.api_url) host = new URL(s.api_url).hostname;
  } catch {
    // Keep the address this page was opened on.
  }
  return `${host}:${port}`;
}

function StatusBanner({ settings }: { settings: RemoteSettings }) {
  const ready = settings.ready;
  return (
    <div className={cx("mb-4 flex items-start gap-3 rounded-xl border px-4 py-3", ready ? "border-emerald-200 bg-emerald-50" : "border-amber-200 bg-amber-50")}>
      {ready ? <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-emerald-600" /> : <AlertTriangle className="mt-0.5 size-5 shrink-0 text-amber-600" />}
      <div className={cx("text-[13px] leading-relaxed", ready ? "text-emerald-900" : "text-amber-900")}>
        <p className="font-semibold">{ready ? "Remote access is ready" : settings.enabled ? "Remote access is not ready yet" : "Remote access is turned off"}</p>
        <p className="mt-0.5">
          {ready
            ? "Each policy decides whether its devices allow remote control."
            : !settings.enabled ? "Switch it on below to let technicians take remote control of devices."
            : settings.not_ready_reason || "Something is still missing below."}
        </p>
      </div>
    </div>
  );
}

function ConnectionCard({ settings }: { settings: RemoteSettings }) {
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [form, setForm] = useState<Form>(formOf(settings));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const saved = formOf(settings);
  const dirty = !isJsonEqual(form, saved);
  useUnsavedGuard(dirty);
  // Follow the server's values (another administrator, or a key file that appeared) while nothing is being edited.
  const savedJson = JSON.stringify(saved);
  const lastSaved = useRef(saved);
  useEffect(() => {
    const before = lastSaved.current;
    lastSaved.current = saved;
    setForm((f) => (isJsonEqual(f, before) ? saved : f));
  }, [savedJson]); // eslint-disable-line react-hooks/exhaustive-deps

  const set = <K extends keyof Form>(k: K, v: Form[K]) => setForm((f) => ({ ...f, [k]: v }));
  const rendezvous = form.rendezvous_address.trim();
  const relay = form.relay_address.trim();
  const key = form.server_key.trim();
  const rendezvousProblem = addressProblem(rendezvous);
  const relayProblem = addressProblem(relay);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const ttl = form.session_ttl_seconds;
    if (rendezvousProblem || relayProblem) return setError(new Error("Check the server addresses."));
    if (key && !/^[A-Za-z0-9+/_-]{20,}={0,2}$/.test(key)) return setError(new Error("The server key should be the base64 text of the rendezvous server's public key, without spaces."));
    if (ttl === undefined || !Number.isInteger(ttl) || ttl < TTL_MIN || ttl > TTL_MAX) return setError(new Error(`The time to connect must be a whole number of seconds between ${TTL_MIN} and ${TTL_MAX}.`));
    const next: Form = { enabled: form.enabled, rendezvous_address: rendezvous, relay_address: relay, server_key: key, session_ttl_seconds: ttl, device_token_check: form.device_token_check };
    const changed = Object.fromEntries(Object.entries(next).filter(([k, v]) => v !== saved[k as keyof Form]));
    setBusy(true);
    setError(null);
    try {
      const res = await api.put<RemoteSettings | null>("/rmm/remote/settings", changed);
      if (res && typeof res === "object" && "ready" in res) qc.setQueryData(KEY, res);
      await qc.invalidateQueries({ queryKey: KEY });
      invalidate("rmm-device", "list");
      setForm(next);
      toast("Remote access settings saved");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const keySource = settings.key_source === "setting" ? "typed here" : settings.key_source === "file" ? "read from the key file on the server" : "";
  return (
    <Card title="Connection">
      <form onSubmit={submit} className="space-y-4">
        <div className="flex items-start justify-between gap-6">
          <div>
            <div className="text-sm font-medium text-ink-900">Enable remote access</div>
            <p className="mt-0.5 text-[13px] text-ink-500">While it is off, devices remove ITKJ Remote.</p>
          </div>
          <Switch checked={form.enabled} onChange={(v) => set("enabled", v)} />
        </div>

        <div className="border-t border-ink-100 pt-4">
          <div className="grid gap-3.5 sm:grid-cols-2">
            <Field label="Rendezvous server" help="The ITKJ Remote server that devices and viewers register with to find each other and set up a session." error={rendezvousProblem} hint={rendezvous ? "Port 21116 is used when none is given." : `Empty: ${defaultAddress(settings, settings.rendezvous_address, settings.effective_rendezvous, 21116)} is used.`}>
              <Input className="font-mono text-[13px]" value={form.rendezvous_address} spellCheck={false} placeholder={defaultAddress(settings, settings.rendezvous_address, settings.effective_rendezvous, 21116)} onChange={(e) => set("rendezvous_address", e.target.value)} />
            </Field>
            <Field label="Relay server" help="Carries the session when the device and the viewer cannot connect to each other directly." error={relayProblem} hint={relay ? "Port 21117 is used when none is given." : `Empty: ${defaultAddress(settings, settings.relay_address, settings.effective_relay, 21117)} is used.`}>
              <Input className="font-mono text-[13px]" value={form.relay_address} spellCheck={false} placeholder={defaultAddress(settings, settings.relay_address, settings.effective_relay, 21117)} onChange={(e) => set("relay_address", e.target.value)} />
            </Field>
          </div>
        </div>

        <div className="border-t border-ink-100 pt-4">
          <Field
            label="Server key"
            hint="The rendezvous server's public key. Leave empty to read it from the key file of a rendezvous server on this host."
          >
            <Input className="font-mono text-[13px]" value={form.server_key} spellCheck={false} autoComplete="off" placeholder="Read from the key file on the server" onChange={(e) => set("server_key", e.target.value)} />
          </Field>
          <div className="mt-2.5 rounded-lg border border-ink-200 bg-ink-50 px-3 py-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Key in use</span>
              {settings.effective_key && <CopyButton text={settings.effective_key} variant="ghost" />}
            </div>
            {settings.effective_key ? (
              <>
                <code className="mt-1 block font-mono text-[12.5px] break-all text-ink-900">{settings.effective_key}</code>
                {keySource && <p className="mt-1 text-xs text-ink-500">This key was {keySource}.</p>}
              </>
            ) : (
              <p className="mt-1 text-[13px] text-amber-800">No key is known yet. Type the rendezvous server's public key above, or make its key file readable by the IT-Kajigger server.</p>
            )}
          </div>
        </div>

        <div className="flex items-start justify-between gap-6 border-t border-ink-100 pt-4">
          <div>
            <div className="text-sm font-medium text-ink-900">Devices check session tokens</div>
            <p className="mt-0.5 text-[13px] text-ink-500">
              Devices refuse any connection request without a valid session token, even one that bypasses the rendezvous server.
              Turn it on only when your rendezvous server forwards session tokens to devices. Before rolling the rendezvous server or
              the agent (before 0.1.20) back to a version without them, turn it off and wait until every online device has confirmed it.
              Changing it configures ITKJ Remote on every device again: a session waiting for the viewer at that moment has to be started again.
            </p>
            <PendingDevices settings={settings} />
          </div>
          <Switch checked={form.device_token_check} onChange={(v) => set("device_token_check", v)} />
        </div>

        <div className="border-t border-ink-100 pt-4">
          <Field label="Time to connect" help="How long a device keeps a new session open for the viewer to connect. Once connected, a session is never cut off." hint={`${TTL_MIN} to ${TTL_MAX} seconds.`}>
            <div><NumberInput value={form.session_ttl_seconds} min={TTL_MIN} max={TTL_MAX} suffix="seconds" onChange={(v) => set("session_ttl_seconds", v)} /></div>
          </Field>
        </div>

        <ErrorNote error={error} />
        <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
          {dirty && <Button onClick={() => { setForm(saved); setError(null); }}>Discard</Button>}
          <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save settings</Button>
        </div>
      </form>
    </Card>
  );
}

/** How many devices have not confirmed the current remote access settings yet: what to wait for before a rollback. */
type GuestForm = { guest_enabled: boolean; guest_url: string; guest_max_link_days: number | undefined; guest_notify_channels: boolean };

const guestFormOf = (s: RemoteSettings): GuestForm => ({
  guest_enabled: !!s.guest?.enabled, guest_url: s.guest?.url ?? "", guest_max_link_days: s.guest?.max_link_days ?? 7,
  guest_notify_channels: s.guest?.notify_channels ?? true,
});

/**
 * Guest access: technicians with the permission make links that let someone outside the company see or control one
 * device until the link expires (docs/remote-access.md "Guest access"). Off until an administrator turns it on.
 */
function GuestAccessCard({ settings }: { settings: RemoteSettings }) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const guest = settings.guest;
  const saved = guestFormOf(settings);
  const [form, setForm] = useState<GuestForm>(saved);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const dirty = !isJsonEqual(form, saved);
  useUnsavedGuard(dirty);
  const savedJson = JSON.stringify(saved);
  const lastSaved = useRef(saved);
  useEffect(() => {
    const before = lastSaved.current;
    lastSaved.current = saved;
    setForm((f) => (isJsonEqual(f, before) ? saved : f));
  }, [savedJson]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!guest) return null;
  const set = <K extends keyof GuestForm>(k: K, v: GuestForm[K]) => setForm((f) => ({ ...f, [k]: v }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const days = form.guest_max_link_days;
    if (days === undefined || !Number.isInteger(days) || days < 1 || days > 30) return setError(new Error("The longest a link may last must be between 1 and 30 days."));
    const next: GuestForm = { ...form, guest_url: form.guest_url.trim() };
    const changed = Object.fromEntries(Object.entries(next).filter(([k, v]) => v !== saved[k as keyof GuestForm]));
    setBusy(true);
    setError(null);
    try {
      await api.put("/rmm/remote/settings", changed);
      await qc.invalidateQueries({ queryKey: KEY });
      void qc.invalidateQueries({ queryKey: ["rmm-guest-links"] });
      setForm(next);
      toast(next.guest_enabled === saved.guest_enabled ? "Guest access settings saved" : next.guest_enabled ? "Guest access turned on" : "Guest access turned off; guest sessions were ended");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Guest access" help="Links that let someone outside the company, such as a software vendor's support, see or control one device until the link expires. Technicians need the permission Invite guests to remote control, and the device's policy has to allow guest links.">
      <form onSubmit={submit} className="space-y-4">
        <Switch
          checked={form.guest_enabled}
          onChange={(v) => set("guest_enabled", v)}
          disabled={!settings.device_token_check && !form.guest_enabled}
          label={form.guest_enabled ? "Guest links are allowed" : "Guest links are off"}
        />
        {!settings.device_token_check && <p className="text-[13px] text-ink-500">Guest access needs "Devices check session tokens" (Connection) to be on: a guest's token is what limits them to one device, for one session.</p>}
        <p className="text-[13px] text-ink-600">
          Turning it off withdraws nothing, but every guest session ends at once and no link works until it is on again.
        </p>
        <Field label="Guest page address" hint={`Links point here. Empty: the server's address (${guest.effective_url}). Use an https address guests can reach from the internet; it may publish only /guest/.`}>
          <Input value={form.guest_url} onChange={(e) => set("guest_url", e.target.value)} placeholder={guest.effective_url} />
        </Field>
        <Field label="Longest a link may last" hint="Technicians pick less when they make a link. A link can be withdrawn at any time.">
          <NumberInput value={form.guest_max_link_days} onChange={(v) => set("guest_max_link_days", v)} min={1} max={30} suffix="days" className="w-32" />
        </Field>
        <Switch
          checked={form.guest_notify_channels}
          onChange={(v) => set("guest_notify_channels", v)}
          label="Tell the alert channels when a guest connects"
          help="The technician who made the link always gets an email when the guest connects."
        />
        {guest.warnings.length > 0 && (
          <ul className="space-y-1.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            {guest.warnings.map((w) => <li key={w} className="flex gap-2"><AlertTriangle className="mt-0.5 size-3.5 shrink-0" />{w}</li>)}
          </ul>
        )}
        {error != null && <ErrorNote error={error} />}
        <div className="flex justify-end">
          <Button variant="primary" type="submit" disabled={!dirty || busy}>Save</Button>
        </div>
      </form>
    </Card>
  );
}

type SupportForm = {
  support_enabled: boolean; support_url: string; support_code_minutes: number; support_max_code_days: number | undefined;
  support_wait_minutes: number | undefined; support_session_minutes: number; support_clipboard: boolean; support_file_transfer: boolean;
  support_audio: boolean; support_notify_channels: boolean;
};

const supportFormOf = (s: RemoteSettings): SupportForm => ({
  support_enabled: !!s.support?.enabled, support_url: s.support?.url ?? "", support_code_minutes: s.support?.code_minutes ?? 1440,
  support_max_code_days: s.support?.max_code_days ?? 3, support_wait_minutes: s.support?.wait_minutes ?? 30,
  support_session_minutes: s.support?.session_minutes ?? 240, support_clipboard: s.support?.clipboard ?? true,
  support_file_transfer: s.support?.file_transfer ?? true, support_audio: !!s.support?.audio, support_notify_channels: !!s.support?.notify_channels,
});

const SUPPORT_CODE_CHOICES = [60, 240, 1440, 3 * 1440, 7 * 1440];
const SUPPORT_SESSION_CHOICES = [60, 120, 240, 480, 720];

/**
 * Remote support with a code: technicians with the permission make codes that let someone run ITKJ Remote Support on a
 * computer IT-Kajigger does not manage (docs/remote-access.md "Remote support"). Off until an administrator turns it on.
 */
function SupportCard({ settings }: { settings: RemoteSettings }) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const support = settings.support;
  const saved = supportFormOf(settings);
  const [form, setForm] = useState<SupportForm>(saved);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const dirty = !isJsonEqual(form, saved);
  useUnsavedGuard(dirty);
  const savedJson = JSON.stringify(saved);
  const lastSaved = useRef(saved);
  useEffect(() => {
    const before = lastSaved.current;
    lastSaved.current = saved;
    setForm((f) => (isJsonEqual(f, before) ? saved : f));
  }, [savedJson]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!support) return null;
  const set = <K extends keyof SupportForm>(k: K, v: SupportForm[K]) => setForm((f) => ({ ...f, [k]: v }));
  const maxDays = form.support_max_code_days ?? 3;
  const codeChoices = [...new Set([...SUPPORT_CODE_CHOICES.filter((m) => m <= maxDays * 1440), form.support_code_minutes])].sort((a, b) => a - b);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const days = form.support_max_code_days;
    if (days === undefined || !Number.isInteger(days) || days < 1 || days > 7) return setError(new Error("The longest a code may last must be between 1 and 7 days."));
    const wait = form.support_wait_minutes;
    if (wait === undefined || !Number.isInteger(wait) || wait < 10 || wait > 120) return setError(new Error("How long a request waits must be between 10 and 120 minutes."));
    const next: SupportForm = { ...form, support_url: form.support_url.trim(), support_code_minutes: Math.min(form.support_code_minutes, days * 1440) };
    const changed = Object.fromEntries(Object.entries(next).filter(([k, v]) => v !== saved[k as keyof SupportForm]));
    setBusy(true);
    setError(null);
    try {
      await api.put("/rmm/remote/settings", changed);
      await qc.invalidateQueries({ queryKey: KEY });
      void qc.invalidateQueries({ queryKey: ["rmm-support"] });
      setForm(next);
      toast(next.support_enabled === saved.support_enabled ? "Remote support settings saved" : next.support_enabled ? "Remote support turned on" : "Remote support turned off; its codes and sessions were ended");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const pkg = settings.packages?.support;
  return (
    <Card title="Remote support" help="Codes that let someone run ITKJ Remote Support on a computer IT-Kajigger does not manage, such as a home computer, and get help from a technician. Technicians need the permission Give remote support with a code.">
      <form onSubmit={submit} className="space-y-4">
        <Switch
          checked={form.support_enabled}
          onChange={(v) => set("support_enabled", v)}
          disabled={!settings.device_token_check && !form.support_enabled}
          label={form.support_enabled ? "Remote support codes are allowed" : "Remote support codes are off"}
        />
        {!settings.device_token_check && <p className="text-[13px] text-ink-500">Remote support needs "Devices check session tokens" (Connection) to be on: the session's token is what limits a technician to the computer that entered the code.</p>}
        <p className="text-[13px] text-ink-600">
          Turning it off ends every code and every support session at once.
        </p>
        <Field label="Support page address" hint={`People download ITKJ Remote Support from ${support.page_url}, and the app talks to this address. Empty: the guest page address, else the server's. Use an https address reachable from the internet; it may publish only /support/.`}>
          <Input value={form.support_url} onChange={(e) => set("support_url", e.target.value)} placeholder={support.effective_url} />
        </Field>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="A new code works for" hint="Technicians can pick another lifetime. Codes up to an hour have 6 digits, longer ones 9.">
            <Select value={form.support_code_minutes} onChange={(e) => set("support_code_minutes", Number(e.target.value))}>
              {codeChoices.map((m) => <option key={m} value={m}>{minutesLabel(m)}</option>)}
            </Select>
          </Field>
          <Field label="Longest a code may last">
            <NumberInput value={form.support_max_code_days} onChange={(v) => set("support_max_code_days", v)} min={1} max={7} suffix="days" className="w-32" />
          </Field>
          <Field label="A request waits for a technician" hint="Then it ends, and the code works again until it expires.">
            <NumberInput value={form.support_wait_minutes} onChange={(v) => set("support_wait_minutes", v)} min={10} max={120} suffix="minutes" className="w-36" />
          </Field>
          <Field label="Longest support session">
            <Select value={form.support_session_minutes} onChange={(e) => set("support_session_minutes", Number(e.target.value))}>
              {SUPPORT_SESSION_CHOICES.map((m) => <option key={m} value={m}>{minutesLabel(m)}</option>)}
            </Select>
          </Field>
        </div>
        <div className="flex flex-wrap gap-x-5 gap-y-2">
          <Checkbox checked={form.support_clipboard} onChange={(v) => set("support_clipboard", v)} label="Clipboard" />
          <Checkbox checked={form.support_file_transfer} onChange={(v) => set("support_file_transfer", v)} label="File transfer" />
          <Checkbox checked={form.support_audio} onChange={(v) => set("support_audio", v)} label="Audio" />
        </div>
        <Switch
          checked={form.support_notify_channels}
          onChange={(v) => set("support_notify_channels", v)}
          label="Tell the alert channels when someone is waiting"
          help="The technician who made the code always gets an email when someone enters it."
        />
        <p className="text-[13px] text-ink-600">
          ITKJ Remote Support:{" "}
          {pkg ? <span className="font-mono">{pkg.version}</span> : "not published on this server yet."}
        </p>
        {support.six_digit_paused_until && (
          <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            Many wrong codes were entered, so six-digit codes do not work until {fmtDateTime(support.six_digit_paused_until)}. New codes have nine digits meanwhile.
          </p>
        )}
        {support.warnings.length > 0 && (
          <ul className="space-y-1.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            {support.warnings.map((w) => <li key={w} className="flex gap-2"><AlertTriangle className="mt-0.5 size-3.5 shrink-0" />{w}</li>)}
          </ul>
        )}
        {error != null && <ErrorNote error={error} />}
        <div className="flex justify-end">
          <Button variant="primary" type="submit" disabled={!dirty || busy}>Save</Button>
        </div>
      </form>
    </Card>
  );
}

function PendingDevices({ settings }: { settings: RemoteSettings }) {
  const pending = settings.devices_pending ?? 0;
  const offline = settings.devices_pending_offline ?? 0;
  if (pending === 0) {
    return settings.config_changed_at
      ? <p className="mt-1.5 text-[12.5px] text-emerald-700">Every device with ITKJ Remote has confirmed the current settings.</p>
      : null;
  }
  const online = pending - offline;
  return (
    <p className="mt-1.5 text-[12.5px] text-amber-800">
      {pending === 1 ? "1 device has" : `${pending} devices have`} not confirmed the current settings yet
      {online > 0 ? ` (${online} online: within seconds, or within the hour for agents before 0.1.23)` : ""}
      {offline > 0 ? `${online > 0 ? ";" : ":"} ${offline} offline, which take them when they connect` : ""}. A device whose
      ITKJ Remote could not be configured stays in this count until that is fixed; its page shows the error.
    </p>
  );
}

function TokenKeyCard({ settings }: { settings: RemoteSettings }) {
  return (
    <Card title="Session tokens">
      <div className="space-y-3 text-[13px] leading-relaxed text-ink-600">
        <p>The rendezvous server checks each session's token with this key, and so do devices while they check session tokens.</p>
        <div>
          <div className="mb-1 flex items-center justify-between gap-2">
            <span className="font-medium text-ink-700">Token public key</span>
            {settings.token_public_key && <CopyButton text={settings.token_public_key} />}
          </div>
          {settings.token_public_key
            ? <code className="block rounded-md border border-ink-200 bg-ink-50 px-3 py-2 font-mono text-[12.5px] break-all text-ink-900 select-all">{settings.token_public_key}</code>
            : <p className="rounded-md bg-ink-50 px-3 py-2 text-ink-500">Created the first time it is needed.</p>}
        </div>
        <p>Copy it only for a rendezvous server on another host; one on this host fetches it by itself.</p>
        {settings.api_url && <p>Devices report connections and file transfers to <code className="font-mono text-[12.5px] break-all text-ink-800">{settings.api_url}</code>.</p>}
      </div>
    </Card>
  );
}

function PortsCard() {
  const row = (ports: string, what: string) => (
    <li className="flex gap-3"><code className="w-36 shrink-0 font-mono text-[12.5px] text-ink-900">{ports}</code><span>{what}</span></li>
  );
  return (
    <Card title="Ports to open">
      <div className="space-y-2.5 text-[13px] leading-relaxed text-ink-600">
        <p>Devices and technicians' computers must reach the rendezvous and relay host on these ports.</p>
        <ul className="space-y-1">
          {row("21115-21117 TCP", "Connection tests, rendezvous, and relay")}
          {row("21116 UDP", "Rendezvous and direct connections")}
        </ul>
      </div>
    </Card>
  );
}

const COMPONENTS: Record<Component, { title: string; kind: string; about: string; missing: string }> = {
  remote: {
    title: "ITKJ Remote", kind: "Device module",
    about: "Installed and upgraded by the agent on devices whose policy enables remote control.",
    missing: "Not published. Remote access cannot be ready until ITKJ Remote is uploaded.",
  },
  viewer: {
    title: "ITKJ Remote Viewer", kind: "For technicians",
    about: "Installed once on each technician's computer, from the Remote control dialog.",
    missing: "Not published. Technicians have nothing to open sessions with until ITKJ Remote Viewer is uploaded.",
  },
  support: {
    title: "ITKJ Remote Support", kind: "For remote support with a code",
    about: "Downloaded from the support page by people who need help. The server writes its support address into it and signs it.",
    missing: "Not published. The support page has nothing to download until ITKJ Remote Support is uploaded.",
  },
};

function UploadDialog({ component, onClose, onUploaded }: { component: Component | null; onClose: () => void; onUploaded: () => void }) {
  const { toast } = useFeedback();
  const [file, setFile] = useState<File | null>(null);
  const [version, setVersion] = useState("");
  const [platform, setPlatform] = useState("windows/x86_64");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (component) {
      setFile(null);
      setVersion("");
      setPlatform("windows/x86_64");
      setError(null);
    }
  }, [component]);
  const info = component ? COMPONENTS[component] : null;

  const upload = async (e: FormEvent) => {
    e.preventDefault();
    if (!component) return;
    if (!file) return setError(new Error("Choose the file to upload."));
    if (!/^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(version.trim())) return setError(new Error("Enter the version as three numbers, optionally with a suffix, for example 1.5.3-itkj.1."));
    if (file.size > 200 * 1024 * 1024) return setError(new Error("Builds are limited to 200 MB."));
    const [os, arch] = platform.split("/");
    const form = new FormData();
    form.set("file", file);
    form.set("version", version.trim());
    form.set("component", component);
    form.set("os", os!);
    form.set("arch", arch!);
    setBusy(true);
    setError(null);
    try {
      await api.upload("/rmm/agent-releases", form);
      toast(`${COMPONENTS[component].title} ${version.trim()} published`);
      onUploaded();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={!!component}
      onClose={onClose}
      title={`Upload ${info?.title ?? "a package"}`}
      description="Uploading the same version and platform again replaces the earlier file."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="upload-remote" icon={Upload} loading={busy}>Upload</Button>
        </>
      }
    >
      <form id="upload-remote" onSubmit={upload} className="space-y-3.5">
        <Field label="Package file" required hint={file ? `${file.name} · ${fmtBytes(file.size)}` : component === "remote" ? "The installer the agent runs on devices, up to 200 MB." : component === "support" ? "The ITKJ Remote Support setup file, unsigned (this server signs it), for Windows x64, up to 200 MB." : "The installer technicians download, up to 200 MB."}>
          <input
            type="file"
            className="block w-full rounded-md border border-ink-200 bg-white text-sm text-ink-700 shadow-sm file:mr-3 file:border-0 file:border-r file:border-ink-200 file:bg-ink-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-ink-800"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          />
        </Field>
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Version" required>
            <Input className="font-mono" value={version} placeholder="1.5.3-itkj.1" onChange={(e) => setVersion(e.target.value)} />
          </Field>
          <Field label="Platform">
            <Select value={platform} onChange={(e) => setPlatform(e.target.value)}>
              <option value="windows/x86_64">Windows x64</option>
              <option value="windows/aarch64">Windows ARM64</option>
              <option value="linux/x86_64">Linux x64</option>
              <option value="linux/aarch64">Linux ARM64</option>
              <option value="macos/x86_64">macOS x64</option>
              <option value="macos/aarch64">macOS ARM64</option>
            </Select>
          </Field>
        </div>
        {component === "remote" && <p className="text-xs text-ink-500">Devices whose policy enables remote control install or upgrade to this build the next time they receive their policy.</p>}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function PackagesCard({ settings }: { settings: RemoteSettings }) {
  const scope = useScope();
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const [uploading, setUploading] = useState<Component | null>(null);
  const bundle = useBuildBundle();
  const canUpload = !!bundle.data?.uploads_allowed;
  const viewer = useQuery({ queryKey: ["rmm-remote-viewer"], queryFn: () => api.get<RemoteViewer>("/rmm/remote/viewer"), enabled: !!settings.packages?.viewer, staleTime: 30_000 });
  const viewerHref = viewer.data?.download_url && /^(\/(?!\/)|https?:\/\/)/i.test(viewer.data.download_url) ? viewer.data.download_url : null;

  const block = (component: Component, pkg: RemotePackage | null | undefined) => {
    const info = COMPONENTS[component];
    return (
      <div key={component} className="flex flex-col p-4">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <h4 className="text-sm font-semibold text-ink-900">{info.title} <span className="font-normal text-ink-500">· {info.kind}</span></h4>
            <p className="mt-0.5 text-[12.5px] leading-snug text-ink-500">{info.about}</p>
          </div>
          {canUpload && <Button size="sm" icon={Upload} onClick={() => setUploading(component)}>Upload</Button>}
        </div>
        {pkg ? (
          <dl className="mt-3 grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-[13px]">
            <dt className="text-ink-500">Version</dt>
            <dd className="font-mono text-ink-900">{pkg.version}</dd>
            <dt className="text-ink-500">Size</dt>
            <dd className="text-ink-900 tabular-nums">{fmtBytes(pkg.size)}</dd>
            <dt className="text-ink-500">Published</dt>
            <dd className="text-ink-900"><Tooltip content={timeAgo(pkg.created_at)}><span>{fmtDateTime(pkg.created_at)}</span></Tooltip></dd>
            <dt className="text-ink-500">SHA-256</dt>
            <dd className="flex min-w-0 items-center gap-1.5">
              <Tooltip content={pkg.sha256}><code className="truncate font-mono text-[12px] text-ink-600">{pkg.sha256.slice(0, 16)}…</code></Tooltip>
              <CopyButton text={pkg.sha256} variant="ghost" />
            </dd>
          </dl>
        ) : (
          <p className="mt-3 flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            <PackageOpen className="mt-0.5 size-4 shrink-0" />
            {canUpload ? info.missing : "Not published yet. The server publishes the build that comes with it when it starts; if it does not appear, the activity feed says why."}
          </p>
        )}
        {component === "viewer" && pkg && viewerHref && (
          <a href={viewerHref} download className="mt-3 inline-flex items-center gap-1.5 self-start text-[13px] font-medium text-brand-700 hover:underline"><Download className="size-3.5" />Download ITKJ Remote Viewer</a>
        )}
      </div>
    );
  };

  return (
    <Card title="Packages" pad={false} className="mb-4">
      <div className="grid divide-y divide-ink-100 md:grid-cols-2 md:divide-x md:divide-y-0 xl:grid-cols-3">
        {block("remote", settings.packages?.remote)}
        {block("viewer", settings.packages?.viewer)}
        {block("support", settings.packages?.support)}
      </div>
      <p className="border-t border-ink-100 bg-ink-50/50 px-4 py-2 text-[12px] text-ink-500">
        {canUpload ? "The newest upload of each is published." : "They come with this server and move to a new version when the server is updated."} Earlier builds are under Published files on the{" "}
        <Link to={scope.to("/admin/code-signing")} className="font-medium text-brand-700 hover:underline">Code signing</Link> page.
      </p>
      <UploadDialog
        component={uploading}
        onClose={() => setUploading(null)}
        onUploaded={() => {
          void qc.invalidateQueries({ queryKey: KEY });
          invalidate("list", "rmm-remote-viewer");
        }}
      />
    </Card>
  );
}

function RemoteAccessPage() {
  const { data, error, isLoading } = useQuery({ queryKey: KEY, queryFn: () => api.get<RemoteSettings>("/rmm/remote/settings"),
    // Faster while online devices still have to confirm a change, so the count can be watched before a rollback.
    refetchInterval: (q) => ((q.state.data?.devices_pending ?? 0) > (q.state.data?.devices_pending_offline ?? 0) ? 5_000 : 30_000) });
  return (
    <>
      <PageHeader icon={ScreenShare} title="Remote access" />
      {noPage(error, data) ? <ErrorNote error={error} /> : isLoading || !data ? <Loading /> : (
        <>
          <StatusBanner settings={data} />
          <div className="mb-4 grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_360px]">
            <div className="space-y-4">
              <ConnectionCard settings={data} />
              <GuestAccessCard settings={data} />
              <SupportCard settings={data} />
            </div>
            <div className="space-y-4">
              <TokenKeyCard settings={data} />
              <PortsCard />
            </div>
          </div>
          <PackagesCard settings={data} />
        </>
      )}
    </>
  );
}

export default function RemoteAccess() {
  return <AdminOnly><RemoteAccessPage /></AdminOnly>;
}
