// Notification channels: where alerts are delivered (email, webhook, Slack, Teams). Administrators only.
import { useQuery } from "@tanstack/react-query";
import { BellRing, CheckCircle2, Mail, MessageSquare, Pencil, Plus, Send, Trash2, Webhook, XCircle, type LucideIcon } from "lucide-react";
import { Fragment, useEffect, useState, type FormEvent } from "react";
import { severityTone, StatusBadge } from "@/components/bits";
import { Badge, Button, EmptyState, ErrorNote, Field, Input, Loading, Modal, PageHeader, Select, Switch, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { Link } from "react-router";
import { useInvalidate } from "@/lib/scope";
import { AdminOnly, RowMenu } from "../shared";

type ChannelType = "email" | "webhook" | "teams" | "slack";
type Channel = { id: number; name: string; type: ChannelType; config: Record<string, any> | null; min_severity: string; enabled: boolean; has_secret: boolean };
type TestResult = { ok: boolean; error?: string; at: number };

const TYPES: Record<ChannelType, { label: string; icon: LucideIcon; secretLabel: string; placeholder: string; help: string }> = {
  email: { label: "Email", icon: Mail, secretLabel: "SMTP password", placeholder: "", help: "Sends each alert by email, through the outgoing email settings or an SMTP server of its own." },
  webhook: { label: "Webhook", icon: Webhook, secretLabel: "Webhook URL", placeholder: "https://example.com/hooks/kajigger", help: "Posts each alert as JSON to a URL you choose." },
  slack: { label: "Slack", icon: MessageSquare, secretLabel: "Slack incoming webhook URL", placeholder: "https://hooks.slack.com/services/…", help: "Posts each alert to a Slack channel through an incoming webhook." },
  teams: { label: "Microsoft Teams", icon: MessageSquare, secretLabel: "Teams incoming webhook URL", placeholder: "https://…webhook.office.com/…", help: "Posts each alert to a Teams channel through an incoming webhook." },
};

const SEVERITY_OPTIONS = [
  { value: "minor", label: "Minor and above" }, { value: "moderate", label: "Moderate and above" },
  { value: "major", label: "Major and above" }, { value: "critical", label: "Critical only" },
];

type SendVia = "outgoing" | "smtp";
type Form = {
  name: string; type: ChannelType; min_severity: string; enabled: boolean; secret: string; send_via: SendVia;
  host: string; port: string; username: string; from: string; to: string; tls: string;
};
const emptyForm: Form = { name: "", type: "webhook", min_severity: "moderate", enabled: true, secret: "", send_via: "outgoing", host: "", port: "587", username: "", from: "", to: "", tls: "starttls" };

/** How an email channel sends. One saved before the choice existed has an SMTP host and keeps using it. */
function sendViaOf(c: Record<string, any>): SendVia {
  if (c.send_via === "outgoing" || c.send_via === "smtp") return c.send_via;
  return c.host ? "smtp" : "outgoing";
}

function ChannelDialog({ open, onClose, channel, onSaved }: { open: boolean; onClose: () => void; channel: Channel | null; onSaved: () => void }) {
  const { toast } = useFeedback();
  const [form, setForm] = useState<Form>(emptyForm);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!open) return;
    setError(null);
    const c = channel?.config ?? {};
    setForm(channel ? {
      name: channel.name, type: channel.type, min_severity: channel.min_severity, enabled: channel.enabled, secret: "", send_via: sendViaOf(c),
      host: c.host ?? "", port: String(c.port ?? "587"), username: c.username ?? "", from: c.from ?? "", to: c.to ?? "", tls: c.tls ?? "starttls",
    } : emptyForm);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const info = TYPES[form.type];
  const isEmail = form.type === "email";
  const ownSMTP = isEmail && form.send_via === "smtp";
  // A stored secret is never sent back. It can be kept only while the channel type stays the same.
  const savedSecret = !!channel?.has_secret && channel.type === form.type;
  const set = <K extends keyof Form>(k: K, v: Form[K]) => setForm((f) => ({ ...f, [k]: v }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) return setError(new Error("Give the channel a name."));
    const secret = form.secret.trim();
    let config: Record<string, unknown> = {};
    if (isEmail) {
      const recipients = form.to.split(",").map((x) => x.trim()).filter(Boolean);
      if (!recipients.length) return setError(new Error("Enter at least one recipient."));
      const bad = recipients.find((r) => !/^\S+@\S+\.\S+$/.test(r));
      if (bad) return setError(new Error(`${bad} is not a valid email address.`));
      if (ownSMTP) {
        const port = Number(form.port);
        if (!form.host.trim()) return setError(new Error("Enter the SMTP server's host name."));
        if (!Number.isInteger(port) || port < 1 || port > 65535) return setError(new Error("Enter a port between 1 and 65535."));
        if (!form.from.trim()) return setError(new Error("Enter the address the emails are sent from."));
        if (form.username.trim() && !secret && !savedSecret) return setError(new Error("Enter the SMTP password for that user name."));
        config = { send_via: "smtp", host: form.host.trim(), port, username: form.username.trim(), from: form.from.trim(), to: recipients.join(", "), tls: form.tls };
      } else {
        config = { send_via: "outgoing", to: recipients.join(", ") };
      }
    } else {
      if (!secret && !savedSecret) return setError(new Error(`Enter the ${info.secretLabel.charAt(0).toLowerCase()}${info.secretLabel.slice(1)}.`));
      if (secret && !/^https?:\/\/[^\s/]+/i.test(secret)) return setError(new Error("The URL must start with https:// or http://."));
    }
    setBusy(true);
    setError(null);
    try {
      const body = { name: form.name.trim(), type: form.type, config, min_severity: form.min_severity, enabled: form.enabled, ...(secret ? { secret } : {}) };
      if (channel) await api.patch(`/rmm/notification-channels/${channel.id}`, body);
      else await api.post("/rmm/notification-channels", body);
      toast(channel ? "Channel saved" : "Channel created. Send a test to check that it works.");
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const secretField = (
    <Field
      label={info.secretLabel}
      required={!savedSecret && !isEmail}
      hint={savedSecret
        ? `Saved. It is stored encrypted and cannot be shown. Leave this empty to keep it, or enter a new ${isEmail ? "password" : "URL"} to replace it.`
        : isEmail ? "Stored encrypted. Leave empty if the server needs no sign-in." : "Stored encrypted and never shown again, because the URL itself grants access."}
    >
      <Input
        type={isEmail ? "password" : "text"}
        autoComplete={isEmail ? "new-password" : "off"}
        className={isEmail ? undefined : "font-mono text-[13px]"}
        value={form.secret}
        placeholder={savedSecret ? "Saved (hidden)" : info.placeholder}
        onChange={(e) => set("secret", e.target.value)}
      />
    </Field>
  );

  return (
    <Modal
      open={open}
      onClose={onClose}
      size={ownSMTP ? "lg" : "md"}
      title={channel ? `Edit ${channel.name}` : "New notification channel"}
      footer={
        <>
          <div className="mr-auto"><Switch checked={form.enabled} onChange={(v) => set("enabled", v)} label={form.enabled ? "Enabled" : "Disabled"} /></div>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="channel-form" loading={busy}>{channel ? "Save changes" : "Create channel"}</Button>
        </>
      }
    >
      <form id="channel-form" onSubmit={submit} className="space-y-3.5">
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Type" hint={info.help}>
            <Select value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value as ChannelType, secret: "" })}>
              {(Object.keys(TYPES) as ChannelType[]).map((t) => <option key={t} value={t}>{TYPES[t].label}</option>)}
            </Select>
          </Field>
          <Field label="Name" required>
            <Input value={form.name} maxLength={120} placeholder={isEmail ? "On-call mailbox" : "Alerts channel"} onChange={(e) => set("name", e.target.value)} />
          </Field>
        </div>
        <Field label="Send alerts that are" className="sm:max-w-xs">
          <Select value={form.min_severity} onChange={(e) => set("min_severity", e.target.value)}>
            {form.min_severity === "none" && <option value="none">Any severity</option>}
            {SEVERITY_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
          </Select>
        </Field>
        {isEmail && (
          <>
            <Field label="Recipients" required hint="Separate several addresses with commas."><Input value={form.to} placeholder="oncall@example.com" onChange={(e) => set("to", e.target.value)} /></Field>
            <Field label="Send through" hint={ownSMTP ? "This channel's own server, set below." : <>The method under <Link to="/admin/settings?tab=email" className="font-medium text-brand-700 hover:underline">Settings › Outgoing email</Link>: SMTP, Microsoft 365, or Google Workspace.</>}>
              <Select value={form.send_via} onChange={(e) => set("send_via", e.target.value as SendVia)}>
                <option value="outgoing">Outgoing email settings</option>
                <option value="smtp">Its own SMTP server</option>
              </Select>
            </Field>
          </>
        )}
        {ownSMTP ? (
          <>
            <div className="border-b border-ink-100 pt-1 pb-1 text-[11px] font-semibold tracking-wider text-ink-400 uppercase">SMTP server</div>
            <div className="grid gap-3.5 sm:grid-cols-6">
              <Field label="Host" required className="sm:col-span-3"><Input value={form.host} placeholder="smtp.example.com" onChange={(e) => set("host", e.target.value)} /></Field>
              <Field label="Port" required className="sm:col-span-1"><Input type="number" min={1} max={65535} value={form.port} onChange={(e) => set("port", e.target.value)} /></Field>
              <Field label="Encryption" className="sm:col-span-2">
                <Select value={form.tls} onChange={(e) => set("tls", e.target.value)}>
                  <option value="starttls">STARTTLS (port 587)</option>
                  <option value="tls">TLS (port 465)</option>
                  <option value="none">None</option>
                </Select>
              </Field>
              <Field label="User name" className="sm:col-span-3" hint="Leave empty if the server needs no sign-in."><Input autoComplete="off" value={form.username} onChange={(e) => set("username", e.target.value)} /></Field>
              <div className="sm:col-span-3">{secretField}</div>
              <Field label="From address" required className="sm:col-span-6"><Input type="email" value={form.from} placeholder="alerts@example.com" onChange={(e) => set("from", e.target.value)} /></Field>
            </div>
            {form.tls === "none" && <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">Without encryption the SMTP password and alert contents cross the network in clear text.</p>}
          </>
        ) : !isEmail && secretField}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function NotificationsPage() {
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const { data, error, isLoading } = useQuery({ queryKey: ["list", "/rmm/notification-channels"], queryFn: () => api.get<List<Channel>>("/rmm/notification-channels") });
  const [editing, setEditing] = useState<Channel | null | undefined>(undefined);
  const [testing, setTesting] = useState<number | null>(null);
  const [results, setResults] = useState<Record<number, TestResult>>({});
  const channels = data?.items ?? [];
  const refresh = () => invalidate("list");

  const test = async (c: Channel) => {
    setTesting(c.id);
    try {
      const res = await api.post<{ ok: boolean; error?: string }>(`/rmm/notification-channels/${c.id}/test`);
      setResults((r) => ({ ...r, [c.id]: { ok: res.ok, error: res.error, at: Date.now() } }));
    } catch (e) {
      setResults((r) => ({ ...r, [c.id]: { ok: false, error: errorMessage(e), at: Date.now() } }));
    } finally {
      setTesting(null);
    }
  };
  const toggle = async (c: Channel, enabled: boolean) => {
    try {
      await api.patch(`/rmm/notification-channels/${c.id}`, { enabled });
      toast(enabled ? "Channel enabled" : "Channel disabled");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const remove = async (c: Channel) => {
    if (!(await confirm({ title: `Delete ${c.name}?`, message: "Alerts are no longer sent to this channel. Its saved address or password is erased.", confirmLabel: "Delete channel", danger: true }))) return;
    try {
      await api.del(`/rmm/notification-channels/${c.id}`);
      toast("Channel deleted");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const destination = (c: Channel) => {
    if (c.type === "email") return c.config?.to ? <span>{String(c.config.to)}</span> : <Badge tone="yellow">No recipients</Badge>;
    return c.has_secret ? <span className="text-ink-500">Webhook URL saved</span> : <Badge tone="yellow">No URL saved</Badge>;
  };

  const newButton = <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New channel</Button>;
  return (
    <>
      <PageHeader
        icon={BellRing}
        title="Alert notifications"
        actions={newButton}
      />
      <div className="overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card">
        {error ? <div className="p-4"><ErrorNote error={error} /></div> : isLoading ? <Loading /> : channels.length === 0 ? (
          <EmptyState icon={BellRing} title="No notification channels" action={newButton}>
            Alerts still appear in IT-Kajigger. Add a channel to also send them to email, Slack, Teams, or your own system.
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
                  <th className="px-4 py-2">Channel</th><th className="px-3 py-2 max-md:hidden">Type</th><th className="px-3 py-2 max-sm:hidden">Sends to</th><th className="px-3 py-2 max-sm:hidden">Minimum severity</th>
                  <th className="w-24 px-3 py-2">Enabled</th><th className="w-44 px-3 py-2" />
                </tr>
              </thead>
              <tbody>
                {channels.map((c) => {
                  const t = TYPES[c.type] ?? TYPES.webhook;
                  const result = results[c.id];
                  return (
                    <Fragment key={c.id}>
                      <tr className={result ? "" : "border-b border-ink-100 last:border-0"}>
                        <td className="px-4 py-2.5 font-medium text-ink-900">{c.name}</td>
                        <td className="px-3 py-2.5 max-md:hidden"><span className="inline-flex items-center gap-1.5 whitespace-nowrap"><t.icon className="size-4 text-ink-400" />{t.label}</span></td>
                        <td className="max-w-40 truncate px-3 py-2.5 max-sm:hidden xl:max-w-xs">{destination(c)}</td>
                        <td className="px-3 py-2.5 max-sm:hidden"><StatusBadge value={c.min_severity} tones={severityTone} /></td>
                        <td className="px-3 py-2.5"><Switch checked={c.enabled} ariaLabel={`Channel ${c.name}`} onChange={(v) => void toggle(c, v)} /></td>
                        <td className="px-3 py-2.5">
                          <div className="flex items-center justify-end gap-1">
                            <Button size="sm" icon={Send} loading={testing === c.id} onClick={() => void test(c)}>Test</Button>
                            <RowMenu
                              label={`Actions for ${c.name}`}
                              items={[
                                { label: "Edit", icon: Pencil, onSelect: () => setEditing(c) },
                                "separator",
                                { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(c) },
                              ]}
                            />
                          </div>
                        </td>
                      </tr>
                      {result && (
                        <tr className="border-b border-ink-100 last:border-0">
                          <td colSpan={6} className="px-4 pb-3">
                            <div role="status" className={`flex items-start gap-2 rounded-md border px-3 py-2 text-[13px] ${result.ok ? "border-emerald-200 bg-emerald-50 text-emerald-900" : "border-red-200 bg-red-50 text-red-800"}`}>
                              {result.ok ? <CheckCircle2 className="mt-0.5 size-4 shrink-0" /> : <XCircle className="mt-0.5 size-4 shrink-0" />}
                              <span className="min-w-0 flex-1 break-words">
                                {result.ok
                                  ? "Test notification delivered. Check that it arrived."
                                  : <><span className="font-semibold">The test failed.</span> {result.error || "The channel did not accept the notification."}</>}
                              </span>
                              <button type="button" className="shrink-0 text-[12.5px] font-medium underline-offset-2 hover:underline" onClick={() => setResults(({ [c.id]: _gone, ...rest }) => rest)}>Dismiss</button>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <ChannelDialog open={editing !== undefined} onClose={() => setEditing(undefined)} channel={editing ?? null} onSaved={refresh} />
    </>
  );
}

export default function Notifications() {
  return <AdminOnly><NotificationsPage /></AdminOnly>;
}
