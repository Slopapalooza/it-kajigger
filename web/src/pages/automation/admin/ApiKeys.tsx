// API keys: list, create (the key is shown once), revoke. Its own admin page (every technician's keys) and a panel on
// My account (a technician's own keys).
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, KeyRound, Plus, Trash2 } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Expiry } from "@/components/bits";
import { Button, Card, EmptyState, ErrorNote, Field, Input, Loading, Modal, PageHeader, Tooltip, useFeedback } from "@/components/ui";
import { api, ApiError, errorMessage, type List } from "@/lib/api";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { useCanWrite, useInvalidate, useIsAdmin, useUser } from "@/lib/scope";
import { AdminOnly, CopyField } from "../shared";

type ApiKey = { id: number; name: string; key_prefix: string; expires_at: string | null; last_used_at: string | null; created_at: string; user_name: string };

function NewKeyDialog({ open, onClose, onCreated }: { open: boolean; onClose: () => void; onCreated: () => void }) {
  const { confirm } = useFeedback();
  const user = useUser();
  const [name, setName] = useState("");
  const [expires, setExpires] = useState("");
  // A key outlives the session, so the server asks for the password again (or, without one, a recent single sign-on).
  const [password, setPassword] = useState("");
  const [reauth, setReauth] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [key, setKey] = useState<string | null>(null);
  const copied = useRef(false);
  useEffect(() => {
    if (open) {
      setName("");
      setExpires("");
      setPassword("");
      setReauth(false);
      setError(null);
      setKey(null);
      copied.current = false;
    }
  }, [open]);
  const today = new Date().toISOString().slice(0, 10);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return setError(new Error("Give the key a name that says what uses it."));
    if (expires && expires <= today) return setError(new Error("Choose an expiry date in the future."));
    if (user.has_password && !password) return setError(new Error("Enter your password to create a key."));
    setBusy(true);
    setError(null);
    try {
      // Expire at the end of the chosen day in the administrator's own time zone.
      const expires_at = expires ? new Date(`${expires}T23:59:59`).toISOString() : undefined;
      const res = await api.post<{ id: number; key: string }>("/api-keys", { name: name.trim(), ...(expires_at ? { expires_at } : {}), ...(password ? { password } : {}) });
      setKey(res.key);
      setPassword("");
      onCreated();
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") setReauth(true);
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const close = async () => {
    if (key && !copied.current && !(await confirm({
      title: "Close without copying?", message: "The key cannot be shown again. If you close now you will need to create another one.", confirmLabel: "Close anyway", danger: true,
    }))) return;
    onClose();
  };

  if (key) {
    return (
      <Modal open={open} onClose={() => void close()} title="API key created" footer={<Button variant="primary" onClick={() => void close()}>Done</Button>}>
        <div className="space-y-4">
          <div className="flex items-start gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-[13px] text-amber-900">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" />
            <span><span className="font-semibold">Copy the key now.</span> Only a fingerprint is stored, so it cannot be shown again.</span>
          </div>
          <CopyField label="API key" value={key} onCopied={() => { copied.current = true; }} hint={<>Send it as <code className="font-mono">Authorization: Bearer &lt;key&gt;</code>.</>} />
        </div>
      </Modal>
    );
  }
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title="New API key"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="new-key" loading={busy}>Create key</Button>
        </>
      }
    >
      <form id="new-key" onSubmit={submit} className="space-y-3.5">
        <Field label="Name" required hint="What will use the key, for example a reporting script.">
          <Input value={name} maxLength={120} autoFocus onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Expires on" hint="Optional. Leave empty for a key that works until it is revoked.">
          <Input type="date" min={today} value={expires} onChange={(e) => setExpires(e.target.value)} />
        </Field>
        {user.has_password ? (
          <Field label="Your password" required hint="Confirms it is you: the key keeps working after you sign out.">
            <Input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
        ) : (
          <p className="text-[12.5px] text-ink-600">You sign in with single sign-on, so a key can be created only within 10 minutes of signing in.</p>
        )}
        <p className="rounded-md bg-ink-50 px-3 py-2 text-[12.5px] text-ink-600">The key acts as you ({user.name}) and can do whatever your role allows.</p>
        <ErrorNote error={error} />
        {reauth && (
          <Button onClick={() => { window.location.href = "/api/v1/auth/sso/start?next=" + encodeURIComponent(window.location.pathname); }}>Sign in again</Button>
        )}
      </form>
    </Modal>
  );
}

export function ApiKeysPanel({ title = "API keys" }: { title?: string }) {
  const isAdmin = useIsAdmin();
  const canWrite = useCanWrite();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const [creating, setCreating] = useState(false);
  const { data, error, isLoading } = useQuery({ queryKey: ["list", "/api-keys"], queryFn: () => api.get<List<ApiKey>>("/api-keys") });
  const keys = data?.items ?? [];
  const revoke = async (k: ApiKey) => {
    if (!(await confirm({ title: `Revoke ${k.name}?`, message: "Anything that uses this key stops working immediately. This cannot be undone.", confirmLabel: "Revoke key", danger: true }))) return;
    try {
      await api.del(`/api-keys/${k.id}`);
      toast("API key revoked");
      invalidate("list");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const newButton = canWrite && <Button size="sm" icon={Plus} onClick={() => setCreating(true)}>New API key</Button>;
  return (
    <Card title={title} pad={false} actions={newButton}
      help="Each key acts as the technician who created it, with that technician's role and clients. Creating one asks for the password again. A password change revokes the technician's keys unless they choose to keep them; an administrator's reset of the password or two-factor always does.">
      {error ? <div className="p-4"><ErrorNote error={error} /></div> : isLoading ? <Loading /> : keys.length === 0 ? (
        <EmptyState icon={KeyRound} title="No API keys" action={newButton || undefined} />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
                <th className="px-4 py-2">Name</th><th className="px-3 py-2 max-sm:hidden">Key</th>{isAdmin && <th className="px-3 py-2 max-sm:hidden">Technician</th>}<th className="px-3 py-2 max-xl:hidden">Created</th>
                <th className="px-3 py-2 max-sm:hidden">Last used</th><th className="px-3 py-2">Expires</th><th className="w-24 px-3 py-2" />
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => (
                <tr key={k.id} className="border-b border-ink-100 last:border-0">
                  <td className="px-4 py-2.5 font-medium text-ink-900">{k.name}</td>
                  <td className="px-3 py-2.5 max-sm:hidden"><code className="font-mono text-[12px] text-ink-600">{k.key_prefix}…</code></td>
                  {isAdmin && <td className="px-3 py-2.5 max-sm:hidden">{k.user_name}</td>}
                  <td className="px-3 py-2.5 whitespace-nowrap text-ink-600 max-xl:hidden"><Tooltip content={fmtDateTime(k.created_at)}><span>{timeAgo(k.created_at)}</span></Tooltip></td>
                  <td className="px-3 py-2.5 whitespace-nowrap text-ink-600 max-sm:hidden">{k.last_used_at ? <Tooltip content={fmtDateTime(k.last_used_at)}><span>{timeAgo(k.last_used_at)}</span></Tooltip> : <span className="text-ink-300">Never</span>}</td>
                  <td className="px-3 py-2.5 whitespace-nowrap">{k.expires_at ? <Expiry date={k.expires_at} /> : <span className="text-ink-400">Never</span>}</td>
                  <td className="px-3 py-2.5 text-right">{canWrite && <Button size="sm" icon={Trash2} onClick={() => void revoke(k)}>Revoke</Button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <NewKeyDialog open={creating} onClose={() => setCreating(false)} onCreated={() => invalidate("list")} />
    </Card>
  );
}

/** Administration > API keys: every technician's keys. */
export default function ApiKeys() {
  return (
    <AdminOnly>
      <PageHeader icon={KeyRound} title="API keys" />
      <ApiKeysPanel title="All technicians' keys" />
    </AdminOnly>
  );
}
