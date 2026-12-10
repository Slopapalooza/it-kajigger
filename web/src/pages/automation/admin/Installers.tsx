// Agent installers: enrollment tokens with their install commands. Agent builds live on the Agent updates page.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Ban, Download, KeyRound, PackageOpen, Plus } from "lucide-react";
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { LookupSelect } from "@/components/form";
import { Badge, Button, Card, Checkbox, EmptyState, ErrorNote, Field, Input, Loading, Modal, PageHeader, Select, Tooltip, useFeedback, type Tone } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDate, fmtDateTime, timeAgo } from "@/lib/format";
import { useCanEdit, useInvalidate, useIsAdmin, useScope, type Client } from "@/lib/scope";
import { FolderIndex, FolderSelect, useFolders } from "@/pages/rmm/folders";
import { CopyField } from "../shared";

type Token = {
  id: number; name: string | null; token_prefix: string; client_id: number; client_name: string | null; device_role: "auto" | "workstation" | "server";
  folder_id: number | null; folder_name: string | null; expires_at: string | null; max_uses: number | null; uses: number; revoked_at: string | null;
  active: boolean; created_at: string; created_by_name: string | null;
};
type Created = { id: number; token: string; install_command: string; manual_command: string; download_url: string; agent_published: boolean; plain_http?: boolean };
type Release = { component: string; active: boolean };

const ROLE_LABEL: Record<string, string> = { auto: "Detect automatically", workstation: "Workstation", server: "Server" };

function tokenStatus(t: Token): { label: string; tone: Tone } {
  if (t.revoked_at) return { label: "Revoked", tone: "gray" };
  if (t.expires_at && new Date(t.expires_at).getTime() <= Date.now()) return { label: "Expired", tone: "gray" };
  if (t.max_uses !== null && t.uses >= t.max_uses) return { label: "Used up", tone: "gray" };
  return { label: "Active", tone: "green" };
}

function NewTokenDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: () => void }) {
  const scope = useScope();
  const { confirm } = useFeedback();
  const [form, setForm] = useState({ name: "", client_id: null as number | null, device_role: "auto", folder_id: null as number | null, expires: "7", max_uses: "" });
  const folderList = useFolders(form.client_id, open && !!form.client_id);
  const folders = useMemo(() => new FolderIndex(folderList.data?.items ?? []), [folderList.data]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<Created | null>(null);
  const copied = useRef(false);
  const client = useQuery({ queryKey: ["client", form.client_id], queryFn: () => api.get<Client>(`/clients/${form.client_id}`), enabled: open && !!form.client_id, staleTime: 30_000 });

  useEffect(() => {
    if (!open) return;
    setForm({ name: "", client_id: scope.clientId ?? null, device_role: "auto", folder_id: null, expires: "7", max_uses: "" });
    setError(null);
    setResult(null);
    copied.current = false;
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const days = form.expires.trim() === "" ? 0 : Number(form.expires);
    const uses = form.max_uses.trim() === "" ? null : Number(form.max_uses);
    if (!form.client_id) return setError(new Error("Choose the client the devices belong to."));
    if (!Number.isInteger(days) || days < 0 || days > 3650) return setError(new Error("Expiry must be a whole number of days, or empty for no expiry."));
    if (uses !== null && (!Number.isInteger(uses) || uses < 1)) return setError(new Error("Maximum uses must be a whole number of 1 or more, or empty for no limit."));
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<Created>("/rmm/enrollment-tokens", {
        name: form.name.trim(), client_id: form.client_id, device_role: form.device_role,
        ...(form.folder_id ? { folder_id: form.folder_id } : {}), ...(days > 0 ? { expires_in_days: days } : {}), ...(uses !== null ? { max_uses: uses } : {}),
      });
      setResult(res);
      onCreated();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const close = async () => {
    if (result && !copied.current) {
      const ok = await confirm({
        title: "Close without copying?",
        message: "The token and install commands cannot be shown again. If you close now you will need to create another token.",
        confirmLabel: "Close anyway", danger: true,
      });
      if (!ok) return;
    }
    onClose();
  };
  const markCopied = () => { copied.current = true; };

  if (result) {
    return (
      <Modal open={open} onClose={() => void close()} size="lg" title="Enrollment token created" footer={<Button variant="primary" onClick={() => void close()}>Done</Button>}>
        <div className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-[13px] text-amber-900">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span><span className="font-semibold">Copy what you need now.</span> The token and these commands are shown only once. Anyone who has the token can enroll devices into {client.data?.name ?? "this client"} until it expires or is revoked.</span>
          </div>
          {!result.agent_published && (
            <div className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-[13px] text-red-800">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>No agent build is published on this server yet, so the install command has nothing to download. An administrator needs to upload an agent build first (under Administration, Agent updates).</span>
            </div>
          )}
          {result.plain_http && (
            <div className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-[13px] text-red-800">
              <AlertTriangle className="mt-0.5 size-4 shrink-0" />
              <span>This server's address starts with <code className="font-mono">http://</code>, so anyone on the network path between a device and the server can read and change what the agent receives, including the scripts it runs. The agent refuses to install against it unless you add <code className="font-mono">-AllowHttp</code> to the install command (or <code className="font-mono">--allow-http</code> to the manual one). Use that only for a test setup; give the server an https:// address for real devices.</span>
            </div>
          )}
          <CopyField
            label="Install command"
            value={result.install_command}
            onCopied={markCopied}
            hint="On the device, open PowerShell as administrator, paste this one line, and press Enter. It downloads the agent, installs it as a service, and enrolls the device."
          />
          <CopyField
            label="Manual command"
            value={result.manual_command}
            onCopied={markCopied}
            hint={<>If you copied <code className="font-mono">itkj-agent.exe</code> to the device yourself, run this from its folder in an elevated prompt. The agent can be downloaded from <a className="text-brand-700 underline" href={result.download_url}>{result.download_url}</a>.</>}
          />
          <CopyField label="Token" value={result.token} onCopied={markCopied} hint="Only needed if you script the installation yourself." />
          {client.data?.device_approval === "manual" && (
            <p className="rounded-lg bg-ink-50 px-3 py-2 text-[13px] text-ink-700">
              {client.data.name} requires approval for new devices. After the install, each device waits under Devices, Awaiting approval until a technician approves it.
            </p>
          )}
        </div>
      </Modal>
    );
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="New enrollment token"
      description="A token lets the agent installer add devices to one client."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="new-token" loading={busy}>Create token</Button>
        </>
      }
    >
      <form id="new-token" onSubmit={submit} className="space-y-3.5">
        <Field label="Client" required hint="Devices installed with this token are added to this client.">
          <LookupSelect lookup={{ path: "/clients/", query: { sort: "name" } }} value={form.client_id} required placeholder="Choose a client…" onChange={(id) => setForm({ ...form, client_id: id, folder_id: null })} />
        </Field>
        <Field label="Label" hint="Optional. A note to recognize the token later, for example the site or the rollout.">
          <Input value={form.name} maxLength={120} placeholder="Head office rollout" onChange={(e) => setForm({ ...form, name: e.target.value })} />
        </Field>
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Device role" hint={form.device_role === "auto" ? "The agent reports whether the device is a server; everything else is a workstation." : "Every device installed with this token gets this role."}>
            <Select value={form.device_role} onChange={(e) => setForm({ ...form, device_role: e.target.value })}>
              <option value="auto">{ROLE_LABEL.auto}</option>
              <option value="workstation">{ROLE_LABEL.workstation}</option>
              <option value="server">{ROLE_LABEL.server}</option>
            </Select>
          </Field>
          <Field label="Folder" hint="Optional. Devices enroll into this folder and get its policies. Without one, each device lands in the folder that takes its class.">
            {form.client_id
              ? <FolderSelect folders={folders} clientId={form.client_id} value={form.folder_id ? String(form.folder_id) : ""} allowEmpty emptyLabel="By device class"
                  onChange={(v) => setForm({ ...form, folder_id: v ? Number(v) : null })} />
              : <Select disabled><option>Choose a client first</option></Select>}
          </Field>
          <Field label="Expires after (days)" hint="Leave empty for a token that never expires.">
            <Input type="number" min={1} max={3650} value={form.expires} placeholder="Never" onChange={(e) => setForm({ ...form, expires: e.target.value })} />
          </Field>
          <Field label="Maximum uses" hint="Leave empty for no limit. Each enrolled device counts once.">
            <Input type="number" min={1} value={form.max_uses} placeholder="Unlimited" onChange={(e) => setForm({ ...form, max_uses: e.target.value })} />
          </Field>
        </div>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <li className="flex gap-3">
      <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-brand-600 text-[13px] font-semibold text-white">{n}</span>
      <div className="min-w-0">
        <div className="text-sm font-semibold text-ink-900">{title}</div>
        <p className="mt-0.5 text-[13px] leading-relaxed text-ink-600">{children}</p>
      </div>
    </li>
  );
}

export default function Installers() {
  const scope = useScope();
  const canWrite = useCanEdit("devices.manage");
  const isAdmin = useIsAdmin();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const [creating, setCreating] = useState(false);
  const [showInactive, setShowInactive] = useState(false);
  const tokens = useQuery({
    queryKey: ["list", "/rmm/enrollment-tokens", scope.query],
    queryFn: () => api.get<List<Token>>("/rmm/enrollment-tokens", scope.query),
  });
  const releases = useQuery({ queryKey: ["list", "/rmm/agent-releases"], queryFn: () => api.get<List<Release>>("/rmm/agent-releases") });
  const agentPublished = releases.data ? releases.data.items.some((r) => r.component === "agent" && r.active) : null;

  const all = tokens.data?.items ?? [];
  const rows = useMemo(() => (showInactive ? all : all.filter((t) => tokenStatus(t).label === "Active")), [all, showInactive]);
  const inactiveCount = all.length - all.filter((t) => tokenStatus(t).label === "Active").length;

  const revoke = async (t: Token) => {
    if (!(await confirm({
      title: "Revoke this token?",
      message: `Installers that use ${t.name ? `"${t.name}"` : `the token starting ${t.token_prefix}`} stop working at once. Devices that are already enrolled are not affected.`,
      confirmLabel: "Revoke token", danger: true,
    }))) return;
    try {
      await api.del(`/rmm/enrollment-tokens/${t.id}`);
      toast("Token revoked");
      invalidate("list");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setCreating(true)}>New token</Button>;
  const approval = scope.client?.device_approval;

  return (
    <>
      <PageHeader
        icon={Download}
        title="Agent installers"
        subtitle={<ScopeNote />}
        actions={<><Link to={scope.to("/admin/agent-updates")}><Button icon={PackageOpen}>Agent builds</Button></Link>{newButton}</>}
      />
      {agentPublished === false && (
        <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-[13px] text-amber-900">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          <span>
            <span className="font-semibold">No agent build is published yet.</span> Install commands download the agent from this server, so they will fail until a build is uploaded.{" "}
            {isAdmin ? <Link to={scope.to("/admin/agent-updates")} className="font-semibold underline">Upload one under Agent updates.</Link> : "Ask an administrator to upload one."}
          </span>
        </div>
      )}
      <Card title="How to add a device" className="mb-4">
        <ol className="grid gap-5 md:grid-cols-3">
          <Step n={1} title="Create a token for the client">
            It ties new devices to one client, with an optional role, folder, expiry, and device limit.
          </Step>
          <Step n={2} title="Run the install command on the device">
            Paste the token's one-line command into PowerShell running as administrator.
          </Step>
          <Step n={3} title="Approve it, if the client requires that">
            {approval === "manual"
              ? `${scope.client!.name} requires approval; the device stays dormant until approved.`
              : approval === "automatic"
                ? `${scope.client!.name} approves new devices automatically.`
                : "Clients set to manual approval keep new devices dormant until approved."}
            {" "}
            <Link to={scope.to("/devices?approval=pending")} className="font-medium text-brand-700 hover:underline">Devices awaiting approval</Link>
          </Step>
        </ol>
      </Card>

      <Card
        title="Enrollment tokens"
        pad={false}
        className="mb-4"
        actions={inactiveCount > 0 || showInactive ? <Checkbox checked={showInactive} onChange={setShowInactive} label={`Show revoked, expired, and used up (${inactiveCount})`} /> : undefined}
      >
        {tokens.error ? <div className="p-4"><ErrorNote error={tokens.error} /></div> : tokens.isLoading ? <Loading /> : rows.length === 0 ? (
          <EmptyState icon={KeyRound} title={all.length ? "No active tokens" : "No enrollment tokens yet"} action={newButton || undefined}>
            {all.length ? "Earlier tokens are revoked, expired, or used up. Create a new one to add more devices." : "Create a token to get the install command for a client's devices."}
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
                  <th className="px-4 py-2">Token</th>
                  {!scope.clientId && <th className="px-3 py-2 max-sm:hidden">Client</th>}
                  <th className="hidden px-3 py-2 xl:table-cell">Device role</th><th className="hidden px-3 py-2 xl:table-cell">Folder</th><th className="px-3 py-2 max-sm:hidden">Uses</th><th className="px-3 py-2 max-sm:hidden">Expires</th>
                  <th className="px-3 py-2">Status</th><th className="hidden px-3 py-2 lg:table-cell">Created</th><th className="w-24 px-3 py-2" />
                </tr>
              </thead>
              <tbody>
                {rows.map((t) => {
                  const st = tokenStatus(t);
                  return (
                    <tr key={t.id} className="border-b border-ink-100 last:border-0">
                      <td className="px-4 py-2.5">
                        <div className="font-medium text-ink-900">{t.name || <span className="font-normal text-ink-500">No label</span>}</div>
                        <code className="font-mono text-[12px] text-ink-500">{t.token_prefix}…</code>
                      </td>
                      {!scope.clientId && <td className="px-3 py-2.5 max-sm:hidden"><Link to={`/c/${t.client_id}`} className="text-ink-800 hover:text-brand-700">{t.client_name ?? `Client #${t.client_id}`}</Link></td>}
                      <td className="hidden px-3 py-2.5 whitespace-nowrap xl:table-cell">{t.device_role === "auto" ? "Automatic" : ROLE_LABEL[t.device_role]}</td>
                      <td className="hidden px-3 py-2.5 xl:table-cell">{t.folder_id && t.folder_name ? <Link to={scope.forClient(t.client_id, `/devices?folder_id=${t.folder_id}`)} className="text-brand-700 hover:underline">{t.folder_name}</Link> : <span className="text-ink-400">By device class</span>}</td>
                      <td className="px-3 py-2.5 whitespace-nowrap tabular-nums max-sm:hidden">{t.uses}<span className="text-ink-400"> / {t.max_uses ?? "∞"}</span></td>
                      <td className="px-3 py-2.5 whitespace-nowrap max-sm:hidden">{t.expires_at ? <Tooltip content={fmtDateTime(t.expires_at)}><span>{fmtDate(t.expires_at)}</span></Tooltip> : <span className="text-ink-400">Never</span>}</td>
                      <td className="px-3 py-2.5"><Badge tone={st.tone} dot>{st.label}</Badge></td>
                      <td className="hidden px-3 py-2.5 whitespace-nowrap text-ink-600 lg:table-cell">
                        <Tooltip content={fmtDateTime(t.created_at)}><span>{timeAgo(t.created_at)}</span></Tooltip>
                        {t.created_by_name && <span className="text-ink-400"> by {t.created_by_name}</span>}
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        {canWrite && !t.revoked_at && <Button size="sm" icon={Ban} onClick={() => void revoke(t)}>Revoke</Button>}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <NewTokenDialog open={creating} onClose={() => setCreating(false)} onCreated={() => invalidate("list")} />
    </>
  );
}
