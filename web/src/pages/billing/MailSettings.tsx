// "Outgoing email" tab for Administration › Settings: the SMTP server used for outgoing mail such as invoices.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Send, XCircle } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Badge, Button, Card, ErrorNote, Field, Input, Loading, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useInvalidate, useUser } from "@/lib/scope";
import { isJsonEqual, NumberInput, Segmented, useUnsavedGuard } from "@/pages/automation/shared";
import { Note } from "./common";

type Security = "starttls" | "tls" | "none";
type MailConfig = { host: string; port: number; username: string; from: string; from_name: string; tls: Security | "" };
type MailSettings = { config: MailConfig; has_password: boolean; configured: boolean };
type Form = { host: string; port: number | undefined; username: string; password: string; from: string; from_name: string; tls: Security };

const DEFAULT_PORT: Record<Security, number> = { starttls: 587, tls: 465, none: 25 };

function fromData(d: MailSettings): Form {
  const c = d.config ?? ({} as MailConfig);
  return {
    host: c.host ?? "", port: c.port ? c.port : undefined, username: c.username ?? "", password: "", from: c.from ?? "", from_name: c.from_name ?? "",
    tls: c.tls === "tls" || c.tls === "none" ? c.tls : "starttls",
  };
}

export function MailSettingsTab() {
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const user = useUser();
  const { toast } = useFeedback();
  const key = ["settings-mail"];
  const { data, error, isLoading } = useQuery({ queryKey: key, queryFn: () => api.get<MailSettings>("/settings-mail") });
  const [form, setForm] = useState<Form | null>(null);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<{ ok: boolean; to?: string; error?: string } | null>(null);

  useEffect(() => {
    if (data && !form) setForm(fromData(data));
  }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const dirty = !!data && !!form && !isJsonEqual(form, fromData(data));
  useUnsavedGuard(dirty, { guardQuery: true });

  if (error) return <ErrorNote error={error} />;
  if (isLoading || !data || !form) return <Loading />;
  const set = (patch: Partial<Form>) => { setForm((f) => (f ? { ...f, ...patch } : f)); setSaveError(null); };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const host = form.host.trim();
    const from = form.from.trim();
    if (host && /[\s/]/.test(host)) return setSaveError(new Error("Enter the server's host name only, such as smtp.example.com."));
    if (host && !/^\S+@\S+\.\S+$/.test(from)) return setSaveError(new Error("Enter the address email is sent from, such as support@example.com."));
    if (!host && from && !/^\S+@\S+\.\S+$/.test(from)) return setSaveError(new Error("Enter a valid from address, or leave it empty."));
    if (form.port !== undefined && (!Number.isInteger(form.port) || form.port < 1 || form.port > 65535)) return setSaveError(new Error("The port must be a whole number between 1 and 65535."));
    setBusy(true);
    setSaveError(null);
    try {
      const body: Record<string, unknown> = { host, port: form.port ?? 0, username: form.username.trim(), from, from_name: form.from_name.trim(), tls: form.tls };
      if (form.password) body.password = form.password;
      const next = await api.put<MailSettings>("/settings-mail", body);
      qc.setQueryData(key, next);
      setForm(fromData(next));
      setTest(null);
      invalidate("billing-settings");
      toast("Email settings saved");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const sendTest = async () => {
    setTesting(true);
    setTest(null);
    try {
      setTest(await api.post<{ ok: boolean; to?: string; error?: string }>("/settings-mail/test"));
    } catch (e) {
      setTest({ ok: false, error: errorMessage(e) });
    } finally {
      setTesting(false);
    }
  };

  return (
    <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
      <Card title="Outgoing email (SMTP)" actions={data.configured ? <Badge tone="green" dot>Set up</Badge> : <Badge tone="gray" dot>Not set up</Badge>}>
        <form onSubmit={submit} className="space-y-3.5">
          <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
            <Field label="SMTP server">
              <Input value={form.host} maxLength={253} autoComplete="off" spellCheck={false} placeholder="smtp.example.com" onChange={(e) => set({ host: e.target.value })} />
            </Field>
            <Field label="Port" hint={form.tls === "starttls" ? "Empty uses 587, the usual port for STARTTLS." : `Empty uses 587; ${form.tls === "tls" ? "TLS" : "a server without encryption"} usually needs ${DEFAULT_PORT[form.tls]}.`}>
              <div><NumberInput value={form.port} min={1} max={65535} step={1} placeholder="587" ariaLabel="Port" onChange={(v) => set({ port: v })} /></div>
            </Field>
            <div className="sm:col-span-2">
              <span className="mb-1 block text-[13px] font-medium text-ink-700">Security</span>
              <Segmented<Security>
                label="Connection security"
                value={form.tls}
                onChange={(v) => set({ tls: v })}
                options={[{ value: "starttls", label: "STARTTLS" }, { value: "tls", label: "TLS" }, { value: "none", label: "None" }]}
              />
              <p className="mt-1 text-xs text-ink-500">
                {form.tls === "starttls" ? "Connects, then switches to an encrypted connection. The usual choice, on port 587."
                  : form.tls === "tls" ? "Encrypted from the first byte (sometimes called SMTPS or implicit TLS), usually on port 465."
                  : "No encryption. The password and every message travel in the clear; use this only for a relay on a network you trust."}
              </p>
            </div>
            <Field label="Username" hint="Leave empty if the server does not need a sign-in.">
              <Input value={form.username} maxLength={254} autoComplete="off" spellCheck={false} onChange={(e) => set({ username: e.target.value })} />
            </Field>
            <Field label="Password" hint={data.has_password ? "A password is saved. Enter a new one only to replace it." : "Stored encrypted and never shown again."}>
              <Input type="password" value={form.password} autoComplete="new-password" placeholder={data.has_password ? "Saved" : ""} onChange={(e) => set({ password: e.target.value })} />
            </Field>
            <Field label="From address" required={!!form.host.trim()} hint="Your mail server must allow sending from it.">
              <Input type="email" value={form.from} maxLength={254} autoComplete="off" placeholder="support@example.com" onChange={(e) => set({ from: e.target.value })} />
            </Field>
            <Field label="From name">
              <Input value={form.from_name} maxLength={120} autoComplete="off" placeholder="Example IT" onChange={(e) => set({ from_name: e.target.value })} />
            </Field>
          </div>
          <ErrorNote error={saveError} />
          <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
            {dirty && <Button onClick={() => { setForm(fromData(data)); setSaveError(null); }}>Discard</Button>}
            <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save email settings</Button>
          </div>
        </form>
      </Card>
      <div className="space-y-4">
        <Card title="Test">
          <div className="space-y-3 text-[13px] leading-relaxed text-ink-600">
            <p>Sends a short test message to your own address, <span className="font-medium break-all text-ink-800">{user.email}</span>, using the saved settings.</p>
            <Button icon={Send} loading={testing} disabled={dirty} onClick={() => void sendTest()}>Send test email</Button>
            {dirty && <p className="text-ink-500">Save your changes first; the test uses the saved settings.</p>}
            {test && !dirty && (test.ok ? (
              <Note tone="green"><span className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 size-4 shrink-0" /><span>Sent to {test.to ?? user.email}. Check the inbox (and the spam folder) to confirm it arrived.</span></span></Note>
            ) : (
              <Note tone="red"><span className="flex items-start gap-2"><XCircle className="mt-0.5 size-4 shrink-0" /><span className="min-w-0 break-words">The test email was not sent: {test.error || "unknown error"}.</span></span></Note>
            ))}
          </div>
        </Card>
      </div>
    </div>
  );
}
