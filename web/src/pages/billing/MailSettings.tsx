// "Outgoing email" tab for Administration › Settings: how IT-Kajigger sends every email (ticket email, invoices, codes,
// alerts): SMTP, Microsoft 365 (Microsoft Graph), or Google Workspace (the Gmail API). A method is proved with a test
// email before it is switched on; passwords, secrets, and keys are write-only.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, FileKey2, Send, XCircle } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Badge, Button, Card, ErrorNote, Field, Input, Loading, Select, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage } from "@/lib/api";
import { useInvalidate, useUser } from "@/lib/scope";
import { CopyButton, isJsonEqual, NumberInput, Segmented, useUnsavedGuard } from "@/pages/automation/shared";
import { Note } from "./common";
import { CertificatePanel, GoogleSteps, MicrosoftSteps, type CertView } from "./MailCertificate";

type Method = "smtp" | "microsoft365" | "google";
type Security = "starttls" | "tls" | "none";
type MailConfig = {
  method: Method; host: string; port: number; username: string; from: string; from_name: string; tls: Security | "";
  graph_mailbox_id?: number; graph_tenant_id?: string; graph_client_id?: string; graph_auth?: "certificate" | "secret"; graph_sender?: string;
  google_client_email?: string; google_client_id?: string; google_project_id?: string; google_sender?: string; google_from?: string;
};
type GraphMailbox = { id: number; name: string; address: string; graph_auth: string; send_via_graph: boolean; enabled: boolean };
export type MailSettings = {
  config: MailConfig; method: Method; configured: boolean; problems: Record<Method, string>; from: string;
  has_password: boolean; has_graph_secret: boolean; has_google_key: boolean;
  graph_certificate: CertView | null; graph_next_certificate: CertView | null; graph_mailboxes: GraphMailbox[];
};
type Form = {
  method: Method; from_name: string;
  host: string; port: number | undefined; username: string; password: string; from: string; tls: Security;
  graph_source: "mailbox" | "app"; graph_mailbox_id: string; graph_tenant_id: string; graph_client_id: string; graph_auth: "certificate" | "secret";
  graph_secret: string; graph_sender: string;
  google_key: string; google_key_name: string; google_sender: string; google_from: string;
};
type TestResult = { ok: boolean; to?: string; method?: Method; error?: string; certificate_switched?: boolean };

const LABEL: Record<Method, string> = { smtp: "SMTP", microsoft365: "Microsoft 365", google: "Google Workspace" };
const DEFAULT_PORT: Record<Security, number> = { starttls: 587, tls: 465, none: 25 };
const EMAIL = /^\S+@\S+\.\S+$/;

function fromData(d: MailSettings, shown?: Method): Form {
  const c = d.config ?? ({} as MailConfig);
  return {
    method: shown ?? d.method, from_name: c.from_name ?? "",
    host: c.host ?? "", port: c.port ? c.port : undefined, username: c.username ?? "", password: "", from: c.from ?? "",
    tls: c.tls === "tls" || c.tls === "none" ? c.tls : "starttls",
    graph_source: c.graph_mailbox_id ? "mailbox" : d.graph_mailboxes.length > 0 && !c.graph_tenant_id ? "mailbox" : "app",
    graph_mailbox_id: c.graph_mailbox_id ? String(c.graph_mailbox_id) : d.graph_mailboxes[0] ? String(d.graph_mailboxes[0].id) : "",
    graph_tenant_id: c.graph_tenant_id ?? "", graph_client_id: c.graph_client_id ?? "", graph_auth: c.graph_auth === "secret" ? "secret" : "certificate",
    graph_secret: "", graph_sender: c.graph_sender ?? "",
    google_key: "", google_key_name: "", google_sender: c.google_sender ?? "", google_from: c.google_from ?? "",
  };
}

/** The part of the form that is saved (the method shown is a view choice, not a setting). */
function saved(f: Form) {
  const { method: _m, ...rest } = f;
  return rest;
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
  const [certBusy, setCertBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<TestResult | null>(null);
  const keyInput = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (data && !form) setForm(fromData(data));
  }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const dirty = !!data && !!form && !isJsonEqual(saved(form), saved(fromData(data)));
  useUnsavedGuard(dirty, { guardQuery: true });

  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading || !data || !form) return <Loading />;
  const set = (patch: Partial<Form>) => { setForm((f) => (f ? { ...f, ...patch } : f)); setSaveError(null); };
  const shown = form.method;
  const active = data.method;
  const apply = (next: MailSettings, keepShown = true) => {
    qc.setQueryData(key, next);
    setForm(fromData(next, keepShown ? shown : undefined));
    invalidate("billing-settings");
    invalidate("ticket-email-settings");
  };

  const validate = (): string | null => {
    const from = form.from.trim();
    const host = form.host.trim();
    if (host && /[\s/]/.test(host)) return "Enter the SMTP server's host name only, such as smtp.example.com.";
    if (host && !EMAIL.test(from)) return "Enter the address SMTP email is sent from, such as support@example.com.";
    if (!host && from && !EMAIL.test(from)) return "Enter a valid SMTP from address, or leave it empty.";
    if (form.port !== undefined && (!Number.isInteger(form.port) || form.port < 1 || form.port > 65535)) return "The port must be a whole number between 1 and 65535.";
    if (form.graph_sender.trim() && !EMAIL.test(form.graph_sender.trim())) return "Enter the Microsoft 365 mailbox to send from as an email address.";
    if (form.google_sender.trim() && !EMAIL.test(form.google_sender.trim())) return "Enter the Google Workspace user as an email address.";
    if (form.google_from.trim() && !EMAIL.test(form.google_from.trim())) return "Enter the send-as address as an email address, or leave it empty.";
    return null;
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const bad = validate();
    if (bad) return setSaveError(new Error(bad));
    setBusy(true);
    setSaveError(null);
    try {
      const body: Record<string, unknown> = {
        from_name: form.from_name.trim(),
        host: form.host.trim(), port: form.port ?? 0, username: form.username.trim(), from: form.from.trim(), tls: form.tls,
        graph_mailbox_id: form.graph_source === "mailbox" && form.graph_mailbox_id ? Number(form.graph_mailbox_id) : 0,
        graph_tenant_id: form.graph_tenant_id.trim(), graph_client_id: form.graph_client_id.trim(), graph_auth: form.graph_auth,
        graph_sender: form.graph_sender.trim(), google_sender: form.google_sender.trim(), google_from: form.google_from.trim(),
      };
      if (form.password) body.password = form.password;
      if (form.graph_secret.trim()) body.graph_secret = form.graph_secret.trim();
      if (form.google_key) body.google_key = form.google_key;
      let next = await api.put<MailSettings>("/settings-mail", body);
      // Nothing can send yet, and the method shown now can: it becomes the one in use right away.
      if (!next.configured && shown !== next.method && !next.problems[shown]) {
        next = await api.put<MailSettings>("/settings-mail", { method: shown });
      }
      apply(next);
      setTest(null);
      toast(next.method === shown && shown !== active ? `Email now goes out through ${LABEL[shown]}` : "Email settings saved");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const switchTo = async (method: Method, extra: Record<string, unknown> = {}) => {
    setBusy(true);
    try {
      apply(await api.put<MailSettings>("/settings-mail", { method, ...extra }), false);
      setTest(null);
      toast(`Email now goes out through ${LABEL[method]}`);
    } catch (err) {
      toast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };

  const sendTest = async () => {
    setTesting(true);
    setTest(null);
    try {
      const res = await api.post<TestResult>("/settings-mail/test", { method: shown });
      setTest(res);
      if (res.certificate_switched) {
        toast("The new certificate is now in use");
        apply(await api.get<MailSettings>("/settings-mail"));
      }
    } catch (e) {
      setTest({ ok: false, error: errorMessage(e) });
    } finally {
      setTesting(false);
    }
  };

  const certificate = async (action: "create" | "discard") => {
    setCertBusy(true);
    try {
      const next = action === "create"
        ? await api.post<MailSettings>("/settings-mail/certificate")
        : await api.del<MailSettings>("/settings-mail/certificate/next");
      // Keep what is being typed; only the certificate changed.
      qc.setQueryData(key, next);
      toast(action === "create" ? "Certificate created. Download it and upload it to the app registration." : "New certificate discarded");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setCertBusy(false);
    }
  };

  const readKeyFile = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > 32 * 1024) return setSaveError(new Error("That file is too large to be a service account key."));
    const text = await file.text();
    try {
      const j = JSON.parse(text) as { type?: string; client_email?: string };
      if (j.type !== "service_account" || !j.client_email) throw new Error();
    } catch {
      return setSaveError(new Error("That is not a service account key file from Google Cloud (a JSON file with \"type\": \"service_account\")."));
    }
    set({ google_key: text, google_key_name: file.name });
    if (keyInput.current) keyInput.current.value = "";
  };

  const sendingMailbox = data.graph_mailboxes.find((m) => m.send_via_graph && m.enabled);
  const offerMailbox = active === "smtp" && !data.configured && !!sendingMailbox;
  const problem = data.problems[shown];
  const fromLine = shown === active ? data.from : "";

  return (
    <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_340px]">
      <div className="min-w-0 space-y-4">
        {offerMailbox && sendingMailbox && (
          <Note tone="blue">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span>Ticket email already goes out through the Microsoft 365 mailbox <b>{sendingMailbox.address}</b>. Send everything else from it too?</span>
              <Button size="sm" variant="primary" loading={busy} onClick={() => void switchTo("microsoft365", { graph_mailbox_id: sendingMailbox.id })}>Use {sendingMailbox.address}</Button>
            </div>
          </Note>
        )}
        <Card title="Outgoing email" actions={data.configured ? <Badge tone="green" dot>Sending with {LABEL[active]}</Badge> : <Badge tone="gray" dot>Not set up</Badge>}>
          <form onSubmit={submit} className="space-y-4">
            <div>
              <span className="mb-1 block text-[13px] font-medium text-ink-700">Send with</span>
              <Segmented<Method> label="Send with" value={shown} onChange={(v) => { set({ method: v }); setTest(null); }}
                options={[{ value: "smtp", label: "SMTP" }, { value: "microsoft365", label: "Microsoft 365" }, { value: "google", label: "Google Workspace" }]} />
              <p className="mt-1 text-xs text-ink-500">
                {shown === "smtp" ? "A mail server with a user name and password, or a relay."
                  : shown === "microsoft365" ? "Microsoft Graph, signed in as an app limited to one mailbox. Works with SMTP AUTH turned off."
                  : "The Gmail API, sending as one Workspace user through a service account."}
                {shown === active && data.configured && fromLine && <> Sends from <span className="font-medium text-ink-700">{fromLine}</span>.</>}
              </p>
            </div>
            {shown !== active && data.configured && (
              <Note>Email goes out through {LABEL[active]} until you switch. Save these settings and send a test first; the switch is offered when the test works.</Note>
            )}

            {shown === "smtp" && (
              <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
                <Field label="SMTP server">
                  <Input value={form.host} maxLength={253} autoComplete="off" spellCheck={false} placeholder="smtp.example.com" onChange={(e) => set({ host: e.target.value })} />
                </Field>
                <Field label="Port" hint={form.tls === "starttls" ? "Empty uses 587, the usual port for STARTTLS." : `Empty uses 587; ${form.tls === "tls" ? "TLS" : "a server without encryption"} usually needs ${DEFAULT_PORT[form.tls]}.`}>
                  <div><NumberInput value={form.port} min={1} max={65535} step={1} placeholder="587" ariaLabel="Port" onChange={(v) => set({ port: v })} /></div>
                </Field>
                <div className="sm:col-span-2">
                  <span className="mb-1 block text-[13px] font-medium text-ink-700">Security</span>
                  <Segmented<Security> label="Connection security" value={form.tls} onChange={(v) => set({ tls: v })}
                    options={[{ value: "starttls", label: "STARTTLS" }, { value: "tls", label: "TLS" }, { value: "none", label: "None" }]} />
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
                {/\.(office365|outlook)\.com$/i.test(form.host.trim()) && (
                  <Note tone="yellow" className="sm:col-span-2">Exchange Online turns password sign-in for SMTP off by default from January 2027. Choose Microsoft 365 above to keep sending without it.</Note>
                )}
              </div>
            )}

            {shown === "microsoft365" && (
              <div className="space-y-3.5">
                {data.graph_mailboxes.length > 0 && (
                  <div>
                    <span className="mb-1 block text-[13px] font-medium text-ink-700">Connection</span>
                    <Segmented<"mailbox" | "app"> label="Connection" value={form.graph_source} onChange={(v) => set({ graph_source: v })}
                      options={[{ value: "mailbox", label: "A ticket mailbox" }, { value: "app", label: "An app registration" }]} />
                  </div>
                )}
                {form.graph_source === "mailbox" && data.graph_mailboxes.length > 0 ? (
                  <Field label="Send from" hint="Uses the mailbox's app registration and credential (Ticket email › Mailboxes) and sends from its address. The app needs Mail.Send for that mailbox.">
                    <Select value={form.graph_mailbox_id} onChange={(e) => set({ graph_mailbox_id: e.target.value })}>
                      {data.graph_mailboxes.map((m) => <option key={m.id} value={m.id}>{m.name} ({m.address})</option>)}
                    </Select>
                  </Field>
                ) : (
                  <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
                    <Field label="Tenant ID" hint="Directory (tenant) ID, or the tenant's domain.">
                      <Input value={form.graph_tenant_id} spellCheck={false} autoComplete="off" placeholder="00000000-0000-0000-0000-000000000000" onChange={(e) => set({ graph_tenant_id: e.target.value })} />
                    </Field>
                    <Field label="Client ID" hint="Application (client) ID.">
                      <Input value={form.graph_client_id} spellCheck={false} autoComplete="off" placeholder="00000000-0000-0000-0000-000000000000" onChange={(e) => set({ graph_client_id: e.target.value })} />
                    </Field>
                    <Field label="Send from" hint="A user or shared mailbox; a shared mailbox needs no license." className="sm:col-span-2">
                      <Input type="email" value={form.graph_sender} autoComplete="off" placeholder="support@example.com" onChange={(e) => set({ graph_sender: e.target.value })} />
                    </Field>
                    <div className="sm:col-span-2">
                      <span className="mb-1 block text-[13px] font-medium text-ink-700">Sign in with</span>
                      <Segmented<"certificate" | "secret"> label="Credential" value={form.graph_auth} onChange={(v) => set({ graph_auth: v })}
                        options={[{ value: "certificate", label: "Certificate (recommended)" }, { value: "secret", label: "Client secret" }]} />
                    </div>
                    <div className="sm:col-span-2">
                      {form.graph_auth === "certificate" ? (
                        <CertificatePanel current={data.graph_certificate} next={data.graph_next_certificate} fileName="it-kajigger-outgoing-email.cer" busy={certBusy}
                          onCreate={() => void certificate("create")} onDiscardNext={() => void certificate("discard")} />
                      ) : (
                        <Field label="Client secret" hint={data.has_graph_secret ? "A secret is saved. Enter a new one only to replace it. Secrets expire after at most two years." : "The secret's value, not its ID. Stored encrypted and never shown again."}>
                          <Input type="password" value={form.graph_secret} autoComplete="new-password" placeholder={data.has_graph_secret ? "Saved" : ""} onChange={(e) => set({ graph_secret: e.target.value })} />
                        </Field>
                      )}
                    </div>
                  </div>
                )}
                <Field label="From name">
                  <Input value={form.from_name} maxLength={120} autoComplete="off" placeholder="Example IT" onChange={(e) => set({ from_name: e.target.value })} />
                </Field>
              </div>
            )}

            {shown === "google" && (
              <div className="space-y-3.5">
                <div>
                  <span className="mb-1 block text-[13px] font-medium text-ink-700">Service account key</span>
                  <input ref={keyInput} type="file" accept=".json,application/json" className="hidden" onChange={(e) => void readKeyFile(e.target.files?.[0])} />
                  {form.google_key ? (
                    <p className="flex flex-wrap items-center gap-2 text-[13px] text-ink-700"><FileKey2 className="size-4 text-ink-500" />{form.google_key_name} is read and will be stored encrypted when you save.
                      <Button size="sm" variant="ghost" onClick={() => set({ google_key: "", google_key_name: "" })}>Cancel</Button></p>
                  ) : data.has_google_key ? (
                    <div className="space-y-1.5 text-[13px]">
                      <p className="text-ink-700">Service account <span className="font-medium break-all">{data.config.google_client_email}</span>{data.config.google_project_id && <> in project {data.config.google_project_id}</>}</p>
                      {data.config.google_client_id && <p className="flex items-center gap-2 text-ink-600">Client ID <span className="font-mono text-[12px] text-ink-900">{data.config.google_client_id}</span><CopyButton text={data.config.google_client_id} variant="ghost" /></p>}
                      <Button size="sm" onClick={() => keyInput.current?.click()}>Upload a new key</Button>
                    </div>
                  ) : (
                    <Button size="sm" icon={FileKey2} onClick={() => keyInput.current?.click()}>Choose the JSON key file</Button>
                  )}
                  <p className="mt-1 text-xs text-ink-500">Domain-wide delegation lets this key act for any user in your domain, so keep it here only: IT-Kajigger stores it encrypted, never shows it again, and asks Google only for permission to send.</p>
                </div>
                <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
                  <Field label="Send as" hint="The Workspace user email is sent as.">
                    <Input type="email" value={form.google_sender} autoComplete="off" placeholder="support@example.com" onChange={(e) => set({ google_sender: e.target.value })} />
                  </Field>
                  <Field label="From address" hint="Optional: one of that user's aliases or send-as addresses.">
                    <Input type="email" value={form.google_from} autoComplete="off" placeholder="Same as the user" onChange={(e) => set({ google_from: e.target.value })} />
                  </Field>
                  <Field label="From name" className="sm:col-span-2">
                    <Input value={form.from_name} maxLength={120} autoComplete="off" placeholder="Example IT" onChange={(e) => set({ from_name: e.target.value })} />
                  </Field>
                </div>
              </div>
            )}

            <ErrorNote error={saveError} />
            <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
              {dirty && <Button onClick={() => { setForm(fromData(data, shown)); setSaveError(null); }}>Discard</Button>}
              <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save email settings</Button>
            </div>
          </form>
        </Card>
      </div>
      <div className="space-y-4">
        <Card title="Test">
          <div className="space-y-3 text-[13px] leading-relaxed text-ink-600">
            <p>Sends a short message through {LABEL[shown]} to your own address, <span className="font-medium break-all text-ink-800">{user.email}</span>, using the saved settings.</p>
            <Button icon={Send} loading={testing} disabled={dirty || !!problem} onClick={() => void sendTest()}>Send test email</Button>
            {dirty && <p className="text-ink-500">Save your changes first; the test uses the saved settings.</p>}
            {!dirty && problem && <p className="text-ink-500">{LABEL[shown]} is not ready: {problem}.</p>}
            {test && !dirty && (test.ok ? (
              <Note tone="green">
                <div className="space-y-2">
                  <span className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 size-4 shrink-0" /><span>Sent to {test.to ?? user.email} through {LABEL[test.method ?? shown]}. Check the inbox (and the spam folder) to confirm it arrived.</span></span>
                  {shown !== active && (
                    <Button size="sm" variant="primary" loading={busy} onClick={() => void switchTo(shown)}>Send all email through {LABEL[shown]}</Button>
                  )}
                </div>
              </Note>
            ) : (
              <Note tone="red"><span className="flex items-start gap-2"><XCircle className="mt-0.5 size-4 shrink-0" /><span className="min-w-0 break-words">The test email was not sent: {test.error || "unknown error"}</span></span></Note>
            ))}
          </div>
        </Card>
        {shown === "microsoft365" && form.graph_source === "app" && (
          <Card title="How to set this up">
            <MicrosoftSteps clientId={form.graph_client_id.trim()} mailbox={form.graph_sender.trim()} credential={form.graph_auth} />
          </Card>
        )}
        {shown === "google" && (
          <Card title="How to set this up">
            <GoogleSteps clientId={data.config.google_client_id} />
          </Card>
        )}
      </div>
    </div>
  );
}
