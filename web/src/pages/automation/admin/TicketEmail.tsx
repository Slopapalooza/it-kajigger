// Ticket email: who is emailed about tickets, and the mailboxes that turn incoming mail into tickets. Administrators only.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Inbox, Mail, Pencil, Plus, RefreshCw, RotateCw, Trash2, XCircle } from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, ErrorNote, Field, Input, Loading, Modal, PageHeader, Select, Switch, Tabs, Textarea, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { api, errorMessage, noPage, type List } from "@/lib/api";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { useInvalidate, type Client } from "@/lib/scope";
import { Note } from "@/pages/billing/common";
import { CertificatePanel, type CertView } from "@/pages/billing/MailCertificate";
import { emailKindLabel } from "@/pages/psa/ticket/types";
import { AdminOnly, isJsonEqual, RowMenu, Segmented, StringList, useUnsavedGuard } from "../shared";

type Settings = {
  requester_created: boolean; requester_reply: boolean; requester_resolved: boolean; tech_assigned: boolean; tech_client_reply: boolean;
  new_ticket_to: string[]; from_name: string; signature: string; add_cc_watchers: boolean; create_contacts: boolean;
};
type SettingsView = { settings: Settings; outgoing_configured?: boolean; smtp_configured: boolean };
type Mailbox = {
  id: number; name: string; kind: "imap" | "graph"; address: string; imap_host: string | null; imap_port: number | null; imap_security: "tls" | "starttls" | "none";
  imap_username: string | null; imap_folder: string; has_imap_password: boolean; graph_tenant_id: string | null; graph_client_id: string | null; has_graph_secret: boolean;
  graph_auth: "secret" | "certificate"; graph_certificate: CertView | null; graph_next_certificate: CertView | null; send_via_graph: boolean; default_client_id: number | null; default_client_name: string | null; default_priority: string; default_category: string | null;
  enabled: boolean; last_checked_at: string | null; last_error: string | null; messages_7d: number;
};
type InboundRow = { id: number; mailbox_name: string | null; from_addr: string | null; subject: string | null; outcome: string; note: string | null; ticket_id: number | null; ticket_number: number | null; created_at: string };
type OutboxRow = { id: number; ticket_id: number | null; ticket_number: number | null; kind: string; to_addrs: string[]; cc_addrs: string[]; subject: string; status: string; attempts: number; last_error: string | null; created_at: string; sent_at: string | null };

const outcomeTone = { reply: "blue", new_ticket: "green", backup: "purple", ignored: "gray", error: "red" } as const;
const outcomeLabel: Record<string, string> = { reply: "Reply", new_ticket: "New ticket", backup: "Backup result", ignored: "Skipped", error: "Error" };

function Toggle({ label, help, checked, onChange }: { label: string; help: ReactNode; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="py-2">
      <Switch checked={checked} onChange={onChange} label={label} />
      <p className="mt-0.5 ml-11 text-[12px] text-ink-500">{help}</p>
    </div>
  );
}

function NotificationsTab({ hasGraphSend }: { hasGraphSend: boolean }) {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const { data, error, isLoading } = useQuery({ queryKey: ["ticket-email-settings"], queryFn: () => api.get<SettingsView>("/mailboxes/settings") });
  const [form, setForm] = useState<Settings | null>(null);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  useEffect(() => { if (data && !form) setForm(data.settings); }, [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const dirty = !!data && !!form && !isJsonEqual(form, data.settings);
  useUnsavedGuard(dirty);
  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading || !data || !form) return <Loading />;
  const set = (p: Partial<Settings>) => setForm({ ...form, ...p });
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setSaveError(null);
    try {
      const next = await api.put<SettingsView>("/mailboxes/settings", form);
      qc.setQueryData(["ticket-email-settings"], next);
      setForm(next.settings);
      toast("Ticket email settings saved");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form onSubmit={save} className="grid items-start gap-4 lg:grid-cols-2">
      {!(data.outgoing_configured ?? data.smtp_configured) && !hasGraphSend && (
        <Note tone="yellow" className="lg:col-span-2">
          <span className="flex items-start gap-2"><AlertTriangle className="mt-0.5 size-4 shrink-0" /><span>Outgoing email is not set up, so nothing is sent yet. Set it up under <Link to="/admin/settings?tab=email" className="font-medium underline">Settings › Outgoing email</Link> (SMTP, Microsoft 365, or Google Workspace), or let a Microsoft 365 mailbox send its own ticket email.</span></span>
        </Note>
      )}
      <Card title="To the client">
        <div className="-my-1 divide-y divide-ink-100">
          <Toggle label="Acknowledge new tickets" checked={form.requester_created} onChange={(v) => set({ requester_created: v })}
            help="The requester gets the ticket number and how to add details." />
          <Toggle label="Email public replies" checked={form.requester_reply} onChange={(v) => set({ requester_reply: v })}
            help="Public replies go to the requester, with watchers copied. Internal notes never leave IT-Kajigger." />
          <Toggle label="Email when a ticket is resolved" checked={form.requester_resolved} onChange={(v) => set({ requester_resolved: v })}
            help="Replying to that email opens the ticket again." />
        </div>
      </Card>
      <Card title="To technicians">
        <div className="-my-1 divide-y divide-ink-100">
          <Toggle label="Assignments" checked={form.tech_assigned} onChange={(v) => set({ tech_assigned: v })}
            help="A technician hears when someone else assigns them a ticket." />
          <Toggle label="Client replies" checked={form.tech_client_reply} onChange={(v) => set({ tech_client_reply: v })}
            help="The assignee hears when the client answers by email; with nobody assigned, the addresses below do." />
          <div className="py-2.5">
            <span className="mb-1 block text-[13px] font-medium text-ink-700">New tickets from email, the tray, and the portal go to</span>
            <StringList value={form.new_ticket_to} onChange={(v) => set({ new_ticket_to: v })} placeholder="dispatch@example.com" addLabel="Add address"
              validate={(v) => (/^\S+@\S+\.\S+$/.test(v) ? null : "Enter an email address")} emptyText="Nobody" />
          </div>
        </div>
      </Card>
      <Card title="How ticket email looks">
        <div className="space-y-3.5">
          <Field label="Sender name" hint="Leave empty to use the sender name under Settings › Outgoing email.">
            <Input value={form.from_name} maxLength={80} placeholder="Acme Support" onChange={(e) => set({ from_name: e.target.value })} />
          </Field>
          <Field label="Signature" hint={<>Fills {"{{signature}}"} in ticket email to clients. Change the wording of each email under <Link to="/admin/email-templates" className="font-medium text-brand-700 hover:underline">Email templates</Link>.</>}>
            <Textarea rows={4} value={form.signature} maxLength={2000} onChange={(e) => set({ signature: e.target.value })} placeholder={"Acme Support\n555-0100"} />
          </Field>
        </div>
      </Card>
      <Card title="Incoming email">
        <div className="-my-1 divide-y divide-ink-100">
          <Toggle label="Add copied people as watchers" checked={form.add_cc_watchers} onChange={(v) => set({ add_cc_watchers: v })}
            help="Everyone on To or Cc of an incoming email (other than our own addresses) is copied on later replies." />
          <Toggle label="Add unknown senders as contacts" checked={form.create_contacts} onChange={(v) => set({ create_contacts: v })}
            help="When the sender's domain matches the contacts of exactly one client. Free mail domains never match." />
        </div>
        <p className="mt-3 border-t border-ink-100 pt-3 text-[12.5px] text-ink-500">
          Email from a technician's address is added to the ticket as an internal note: the sender of an email cannot be proven, so it is never sent on to the client. Technicians reply to clients in IT-Kajigger.
        </p>
      </Card>
      <div className={`flex flex-wrap items-center justify-end gap-2 lg:col-span-2 ${dirty || saveError ? "sticky bottom-4 z-10 rounded-xl border border-ink-200 bg-white px-4 py-3 shadow-card" : ""}`}>
        {saveError ? <div className="mr-auto min-w-0"><ErrorNote error={saveError} /></div> : dirty && <span className="mr-auto text-[13px] text-ink-600">Unsaved changes</span>}
        {dirty && <Button onClick={() => { setForm(data.settings); setSaveError(null); }}>Discard</Button>}
        <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save</Button>
      </div>
    </form>
  );
}

type MailboxForm = {
  name: string; kind: "imap" | "graph"; address: string; imap_host: string; imap_port: string; imap_security: "tls" | "starttls" | "none"; imap_username: string;
  imap_password: string; imap_folder: string; graph_tenant_id: string; graph_client_id: string; graph_auth: "secret" | "certificate"; graph_secret: string; send_via_graph: boolean;
  default_client_id: string; default_priority: string; default_category: string; enabled: boolean;
};

function MailboxDialog({ open, onClose, mailbox, clients, onSaved, onCreated }: {
  open: boolean; onClose: () => void; mailbox: Mailbox | null; clients: Client[]; onSaved: () => void; onCreated: (mb: Mailbox) => void;
}) {
  const { toast } = useFeedback();
  const blank: MailboxForm = { name: "", kind: "graph", address: "", imap_host: "", imap_port: "", imap_security: "tls", imap_username: "", imap_password: "", imap_folder: "INBOX",
    graph_tenant_id: "", graph_client_id: "", graph_auth: "certificate", graph_secret: "", send_via_graph: true, default_client_id: "", default_priority: "medium", default_category: "", enabled: true };
  const [form, setForm] = useState<MailboxForm>(blank);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  // The mailbox's certificates as the server last answered (they change without the form being saved).
  const [certs, setCerts] = useState<{ current: CertView | null; next: CertView | null }>({ current: null, next: null });
  const [certBusy, setCertBusy] = useState(false);
  useEffect(() => {
    if (!open) return;
    setError(null);
    setCerts({ current: mailbox?.graph_certificate ?? null, next: mailbox?.graph_next_certificate ?? null });
    setForm(mailbox ? {
      name: mailbox.name, kind: mailbox.kind, address: mailbox.address, imap_host: mailbox.imap_host ?? "", imap_port: mailbox.imap_port ? String(mailbox.imap_port) : "",
      imap_security: mailbox.imap_security, imap_username: mailbox.imap_username ?? "", imap_password: "", imap_folder: mailbox.imap_folder,
      graph_tenant_id: mailbox.graph_tenant_id ?? "", graph_client_id: mailbox.graph_client_id ?? "", graph_auth: mailbox.graph_auth ?? "secret", graph_secret: "",
      send_via_graph: mailbox.send_via_graph,
      default_client_id: mailbox.default_client_id ? String(mailbox.default_client_id) : "", default_priority: mailbox.default_priority,
      default_category: mailbox.default_category ?? "", enabled: mailbox.enabled,
    } : blank);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const set = (p: Partial<MailboxForm>) => setForm({ ...form, ...p });
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.name.trim() || !/^\S+@\S+\.\S+$/.test(form.address.trim())) return setError(new Error("Enter a name and the mailbox's email address."));
    if (form.kind === "imap" && (!form.imap_host.trim() || !form.imap_username.trim())) return setError(new Error("Enter the IMAP server and user name."));
    if (form.kind === "imap" && !mailbox?.has_imap_password && !form.imap_password) return setError(new Error("Enter the password (an app password for most providers)."));
    if (form.kind === "graph" && (!form.graph_tenant_id.trim() || !form.graph_client_id.trim())) return setError(new Error("Enter the tenant ID and client ID."));
    if (form.kind === "graph" && form.graph_auth === "secret" && !mailbox?.has_graph_secret && !form.graph_secret) return setError(new Error("Enter the client secret."));
    setBusy(true);
    setError(null);
    const body: Record<string, unknown> = {
      name: form.name, kind: form.kind, address: form.address.trim(), default_client_id: form.default_client_id ? Number(form.default_client_id) : null,
      default_priority: form.default_priority, default_category: form.default_category, enabled: form.enabled,
      ...(form.kind === "imap"
        ? { imap_host: form.imap_host, imap_port: form.imap_port ? Number(form.imap_port) : null, imap_security: form.imap_security, imap_username: form.imap_username,
            imap_folder: form.imap_folder, ...(form.imap_password ? { imap_password: form.imap_password } : {}), send_via_graph: false }
        : { graph_tenant_id: form.graph_tenant_id, graph_client_id: form.graph_client_id, graph_auth: form.graph_auth, send_via_graph: form.send_via_graph,
            ...(form.graph_secret && form.graph_auth === "secret" ? { graph_secret: form.graph_secret } : {}) }),
    };
    try {
      if (mailbox) {
        await api.patch(`/mailboxes/${mailbox.id}`, body);
      } else {
        let created = await api.post<Mailbox>("/mailboxes", body);
        // A mailbox that signs in with a certificate gets one right away, and stays open so it can be downloaded.
        if (created.kind === "graph" && created.graph_auth === "certificate") {
          created = await api.post<Mailbox>(`/mailboxes/${created.id}/certificate`);
          toast("Mailbox added. Download its certificate and upload it to the app registration.");
          onSaved();
          onCreated(created);
          return;
        }
      }
      toast(mailbox ? "Mailbox saved" : "Mailbox added");
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const certificate = async (action: "create" | "discard") => {
    if (!mailbox) return;
    setCertBusy(true);
    try {
      const row = action === "create"
        ? await api.post<Mailbox>(`/mailboxes/${mailbox.id}/certificate`)
        : await api.del<Mailbox>(`/mailboxes/${mailbox.id}/certificate/next`);
      setCerts({ current: row.graph_certificate, next: row.graph_next_certificate });
      onSaved();
      toast(action === "create" ? "Certificate created. Download it and upload it to the app registration." : "New certificate discarded");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setCertBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} size="lg" title={mailbox ? `Edit ${mailbox.name}` : "Add a mailbox"}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" type="submit" form="mailbox-form" loading={busy}>{mailbox ? "Save" : "Add mailbox"}</Button></>}>
      <form id="mailbox-form" onSubmit={submit} className="space-y-4">
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Name" required><Input value={form.name} onChange={(e) => set({ name: e.target.value })} placeholder="Support" /></Field>
          <Field label="Email address" required hint="The address clients write to. Ticket email uses it as the reply address.">
            <Input type="email" value={form.address} onChange={(e) => set({ address: e.target.value })} placeholder="support@example.com" />
          </Field>
        </div>
        <div>
          <span className="mb-1 block text-[13px] font-medium text-ink-700">Connection</span>
          <Segmented value={form.kind} label="Connection" onChange={(kind) => set({ kind })} disabled={!!mailbox}
            options={[{ value: "graph", label: "Microsoft 365" }, { value: "imap", label: "IMAP" }]} />
        </div>
        {form.kind === "graph" ? (
          <div className="space-y-3.5 rounded-lg border border-ink-200 p-3.5">
            <p className="text-[12.5px] text-ink-600">Register an app in Entra ID and give it this mailbox only, in Exchange Online: the <span className="font-mono text-[12px]">Application Mail.ReadWrite</span> role to read it (and <span className="font-mono text-[12px]">Application Mail.Send</span> to send from it) with RBAC for Applications, or the Entra permissions limited by an application access policy.</p>
            <div className="grid gap-3.5 sm:grid-cols-2">
              <Field label="Tenant ID"><Input value={form.graph_tenant_id} spellCheck={false} onChange={(e) => set({ graph_tenant_id: e.target.value })} /></Field>
              <Field label="Client ID"><Input value={form.graph_client_id} spellCheck={false} onChange={(e) => set({ graph_client_id: e.target.value })} /></Field>
              <div className="sm:col-span-2">
                <span className="mb-1 block text-[13px] font-medium text-ink-700">Sign in with</span>
                <Segmented value={form.graph_auth} label="Credential" onChange={(graph_auth) => set({ graph_auth })}
                  options={[{ value: "certificate", label: "Certificate (recommended)" }, { value: "secret", label: "Client secret" }]} />
              </div>
              {form.graph_auth === "certificate" ? (
                <div className="sm:col-span-2">
                  {mailbox
                    ? <CertificatePanel current={certs.current} next={certs.next} busy={certBusy} fileName={`it-kajigger-${mailbox.address.split("@")[0]}.cer`}
                        onCreate={() => void certificate("create")} onDiscardNext={() => void certificate("discard")} />
                    : <p className="text-[12.5px] text-ink-600">IT-Kajigger creates the certificate when you add the mailbox. Upload it to the app registration under Certificates & secrets, then test the connection.</p>}
                  {mailbox && mailbox.graph_auth !== "certificate" && <p className="mt-1.5 text-xs text-ink-500">Save to sign in with the certificate instead of the client secret.</p>}
                </div>
              ) : (
                <Field label="Client secret" hint={mailbox?.has_graph_secret ? "Saved. Enter a new one only to replace it." : "The secret's value, not its ID. Stored encrypted."} className="sm:col-span-2">
                  <Input type="password" value={form.graph_secret} autoComplete="new-password" placeholder={mailbox?.has_graph_secret ? "Saved" : ""} onChange={(e) => set({ graph_secret: e.target.value })} />
                </Field>
              )}
            </div>
            <Switch checked={form.send_via_graph} onChange={(v) => set({ send_via_graph: v })} label="Send ticket email for these tickets from this mailbox" />
          </div>
        ) : (
          <div className="grid gap-3.5 rounded-lg border border-ink-200 p-3.5 sm:grid-cols-2">
            <Field label="IMAP server"><Input value={form.imap_host} spellCheck={false} onChange={(e) => set({ imap_host: e.target.value })} placeholder="imap.gmail.com" /></Field>
            <Field label="Port" hint="Empty: 993 with TLS, 143 otherwise."><Input inputMode="numeric" value={form.imap_port} onChange={(e) => set({ imap_port: e.target.value.replace(/\D/g, "") })} /></Field>
            <div className="sm:col-span-2">
              <Segmented value={form.imap_security} label="Security" onChange={(imap_security) => set({ imap_security })}
                options={[{ value: "tls", label: "TLS" }, { value: "starttls", label: "STARTTLS" }, { value: "none", label: "None" }]} />
            </div>
            <Field label="User name"><Input value={form.imap_username} autoComplete="off" onChange={(e) => set({ imap_username: e.target.value })} /></Field>
            <Field label="Password" hint={mailbox?.has_imap_password ? "Saved. Enter a new one only to replace it." : "Most providers need an app password."}>
              <Input type="password" value={form.imap_password} autoComplete="new-password" placeholder={mailbox?.has_imap_password ? "Saved" : ""} onChange={(e) => set({ imap_password: e.target.value })} />
            </Field>
            <Field label="Folder"><Input value={form.imap_folder} onChange={(e) => set({ imap_folder: e.target.value })} /></Field>
          </div>
        )}
        <div className="grid gap-3.5 sm:grid-cols-3">
          <Field label="Client for unknown senders" hint="When the sender matches no contact.">
            <Select value={form.default_client_id} onChange={(e) => set({ default_client_id: e.target.value })}>
              <option value="">None (triage)</option>
              {clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
            </Select>
          </Field>
          <Field label="Priority">
            <Select value={form.default_priority} onChange={(e) => set({ default_priority: e.target.value })}>
              {["low", "medium", "high", "critical"].map((p) => <option key={p} value={p}>{p[0]!.toUpperCase() + p.slice(1)}</option>)}
            </Select>
          </Field>
          <Field label="Category"><Input value={form.default_category} onChange={(e) => set({ default_category: e.target.value })} /></Field>
        </div>
        <Switch checked={form.enabled} onChange={(v) => set({ enabled: v })} label="Read this mailbox every minute" />
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function MailboxesTab({ mailboxes, refresh }: { mailboxes: Mailbox[]; refresh: () => void }) {
  const { toast, confirm } = useFeedback();
  const clients = useQuery({ queryKey: ["list", "/clients", "all"], queryFn: () => api.get<List<Client>>("/clients", { limit: 1000 }) });
  const [editing, setEditing] = useState<Mailbox | null | undefined>(undefined);
  const [busy, setBusy] = useState<number | null>(null);
  const run = async (mb: Mailbox, action: "test" | "check") => {
    setBusy(mb.id);
    try {
      const res = await api.post<{ ok: boolean; error?: string; processed?: number; certificate_switched?: boolean }>(`/mailboxes/${mb.id}/${action}`);
      if (!res.ok) toast(res.error ?? "Failed", "error");
      else if (res.certificate_switched) toast(`${mb.name}: signed in with the new certificate, which is now in use`);
      else toast(action === "test" ? `${mb.name}: signed in and opened the mailbox` : `${mb.name}: ${res.processed ?? 0} new message(s)`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const remove = async (mb: Mailbox) => {
    if (!(await confirm({ title: `Remove ${mb.name}?`, message: "IT-Kajigger stops reading it. Tickets that came from it are kept.", confirmLabel: "Remove", danger: true }))) return;
    try {
      await api.del(`/mailboxes/${mb.id}`);
      toast("Mailbox removed");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <>
      <div className="mb-3 flex justify-end"><Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>Add mailbox</Button></div>
      {mailboxes.length === 0 ? (
        <Card><p className="py-6 text-center text-[13px] text-ink-500">No mailboxes yet. Add the support address clients write to, and its mail becomes tickets.</p></Card>
      ) : (
        <div className="grid gap-3 lg:grid-cols-2">
          {mailboxes.map((mb) => {
            const menu: MenuItem[] = [
              { label: "Edit", icon: Pencil, onSelect: () => setEditing(mb) },
              { label: "Test the connection", icon: CheckCircle2, onSelect: () => void run(mb, "test") },
              { label: "Check for mail now", icon: RefreshCw, onSelect: () => void run(mb, "check") },
              "separator",
              { label: "Remove", icon: Trash2, danger: true, onSelect: () => void remove(mb) },
            ];
            return (
              <div key={mb.id} className="rounded-xl border border-ink-200 bg-white p-4 shadow-card">
                <div className="flex items-start gap-3">
                  <span className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-ink-100 text-ink-600"><Inbox className="size-4.5" /></span>
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-ink-900">{mb.name}</span>
                      <Badge tone={mb.kind === "graph" ? "blue" : "gray"}>{mb.kind === "graph" ? "Microsoft 365" : "IMAP"}</Badge>
                      {!mb.enabled && <Badge>Paused</Badge>}
                    </div>
                    <p className="truncate text-[13px] text-ink-600">{mb.address}</p>
                  </div>
                  <RowMenu label={`Actions for ${mb.name}`} items={menu} loading={busy === mb.id} />
                </div>
                <div className="mt-3 space-y-1 text-[12.5px] text-ink-600">
                  {mb.last_error
                    ? <p className="flex items-start gap-1.5 text-red-700"><XCircle className="mt-0.5 size-3.5 shrink-0" /><span className="min-w-0 break-words">{mb.last_error}</span></p>
                    : mb.last_checked_at ? <p className="flex items-center gap-1.5"><CheckCircle2 className="size-3.5 text-emerald-600" />Checked <Tooltip content={fmtDateTime(mb.last_checked_at)}><span>{timeAgo(mb.last_checked_at)}</span></Tooltip></p>
                    : <p className="text-ink-400">Not checked yet</p>}
                  <p>{mb.messages_7d} message(s) in the last 7 days{mb.default_client_name ? ` · unknown senders go to ${mb.default_client_name}` : ""}{mb.kind === "graph" && mb.send_via_graph ? " · sends ticket email" : ""}</p>
                </div>
              </div>
            );
          })}
        </div>
      )}
      <MailboxDialog key={editing ? editing.id : "new"} open={editing !== undefined} onClose={() => setEditing(undefined)} mailbox={editing ?? null}
        clients={clients.data?.items ?? []} onSaved={refresh} onCreated={(mb) => setEditing(mb)} />
    </>
  );
}

function InboundTab() {
  const { data, error, isLoading } = useQuery({ queryKey: ["list", "/mailboxes/log"], queryFn: () => api.get<List<InboundRow>>("/mailboxes/log"), refetchInterval: 30_000 });
  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading) return <Loading />;
  const rows = data?.items ?? [];
  return (
    <Card pad={false}>
      {rows.length === 0 ? <p className="py-8 text-center text-[13px] text-ink-500">No incoming email yet.</p> : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead><tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
              <th className="px-4 py-2">Received</th><th className="px-3 py-2">From</th><th className="px-3 py-2">Subject</th><th className="px-3 py-2">Result</th>
            </tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} className="border-b border-ink-100 last:border-0">
                  <td className="px-4 py-2 whitespace-nowrap text-ink-600"><Tooltip content={fmtDateTime(r.created_at)}><span>{timeAgo(r.created_at)}</span></Tooltip></td>
                  <td className="max-w-56 truncate px-3 py-2">{r.from_addr}</td>
                  <td className="max-w-80 truncate px-3 py-2">{r.subject}</td>
                  <td className="px-3 py-2">
                    <span className="inline-flex items-center gap-2">
                      <Badge tone={outcomeTone[r.outcome as keyof typeof outcomeTone] ?? "gray"}>{outcomeLabel[r.outcome] ?? r.outcome}</Badge>
                      {r.ticket_id && <Link to={`/tickets/${r.ticket_id}`} className="font-medium text-brand-700 hover:underline">#{r.ticket_number}</Link>}
                      {r.note && <span className="text-ink-500">{r.note}</span>}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function OutboxTab() {
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const { data, error, isLoading } = useQuery({ queryKey: ["list", "/mailboxes/outbox"], queryFn: () => api.get<List<OutboxRow>>("/mailboxes/outbox"), refetchInterval: 15_000 });
  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading) return <Loading />;
  const rows = data?.items ?? [];
  const retry = async (r: OutboxRow) => {
    try {
      await api.post(`/mailboxes/outbox/${r.id}/retry`);
      toast("Sending again");
      invalidate("list");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <Card pad={false}>
      {rows.length === 0 ? <p className="py-8 text-center text-[13px] text-ink-500">No ticket email sent yet.</p> : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-[13px]">
            <thead><tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
              <th className="px-4 py-2">Created</th><th className="px-3 py-2">Ticket</th><th className="px-3 py-2">What</th><th className="px-3 py-2">To</th><th className="px-3 py-2">Status</th><th className="w-10" />
            </tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} className="border-b border-ink-100 last:border-0">
                  <td className="px-4 py-2 whitespace-nowrap text-ink-600"><Tooltip content={fmtDateTime(r.created_at)}><span>{timeAgo(r.created_at)}</span></Tooltip></td>
                  <td className="px-3 py-2">{r.ticket_id ? <Link to={`/tickets/${r.ticket_id}`} className="font-medium text-brand-700 hover:underline">#{r.ticket_number}</Link> : "—"}</td>
                  <td className="px-3 py-2">{emailKindLabel[r.kind] ?? r.kind}</td>
                  <td className="max-w-64 truncate px-3 py-2">{[...r.to_addrs, ...r.cc_addrs].join(", ")}</td>
                  <td className="px-3 py-2">
                    {r.status === "sent" ? <Badge tone="green" dot>Sent</Badge>
                      : r.status === "failed" ? <Tooltip content={r.last_error ?? ""}><span><Badge tone="red" dot>Failed</Badge></span></Tooltip>
                      : <Tooltip content={r.last_error ?? "Waiting to be sent"}><span><Badge tone="blue" dot>Queued</Badge></span></Tooltip>}
                  </td>
                  <td className="px-3 py-2">{r.status === "failed" && <Button size="sm" variant="ghost" icon={RotateCw} aria-label="Send again" onClick={() => void retry(r)} />}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

function TicketEmailPage() {
  const invalidate = useInvalidate();
  const [tab, setTab] = useState("settings");
  const boxes = useQuery({ queryKey: ["list", "/mailboxes"], queryFn: () => api.get<List<Mailbox>>("/mailboxes") });
  const mailboxes = boxes.data?.items ?? [];
  return (
    <>
      <PageHeader icon={Mail} title="Ticket email" />
      <Tabs value={tab} onChange={setTab} tabs={[
        { id: "settings", label: "Settings" },
        { id: "mailboxes", label: "Mailboxes", count: mailboxes.length },
        { id: "incoming", label: "Received" },
        { id: "outgoing", label: "Sent" },
      ]}>
        {tab === "settings" && <NotificationsTab hasGraphSend={mailboxes.some((m) => m.kind === "graph" && m.send_via_graph)} />}
        {tab === "mailboxes" && (boxes.error ? <ErrorNote error={boxes.error} /> : boxes.isLoading ? <Loading /> : <MailboxesTab mailboxes={mailboxes} refresh={() => invalidate("list")} />)}
        {tab === "incoming" && <InboundTab />}
        {tab === "outgoing" && <OutboxTab />}
      </Tabs>
    </>
  );
}

export default function TicketEmail() {
  return <AdminOnly><TicketEmailPage /></AdminOnly>;
}
