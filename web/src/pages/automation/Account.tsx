// My account: name, password, two-factor authentication, and (for technicians) their own API keys.
import { KeyRound, ShieldCheck, ShieldOff, UserCog } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, Checkbox, DL, ErrorNote, Field, Input, Modal, PageHeader, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useInvalidate, useIsAdmin, useUser } from "@/lib/scope";
import { ApiKeysPanel } from "./admin/ApiKeys";
import { qrMatrix, qrPath } from "./qr";
import { CopyButton } from "./shared";

function ProfileCard({ canEdit }: { canEdit: boolean }) {
  const user = useUser();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [name, setName] = useState(user.name);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const dirty = name.trim() !== user.name;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return setError(new Error("Enter your name."));
    setBusy(true);
    setError(null);
    try {
      await api.patch("/me", { name: name.trim() });
      toast("Name updated");
      invalidate("auth-status");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Profile">
      <form onSubmit={submit} className="space-y-3.5">
        <Field label="Name" required hint="Shown on tickets, notes, and the audit log.">
          <Input value={name} maxLength={120} disabled={!canEdit} onChange={(e) => setName(e.target.value)} />
        </Field>
        <DL items={[
          ["Email", user.email],
          ["Role", <Badge tone={user.role === "admin" ? "brand" : user.role === "readonly" ? "gray" : "blue"}>{user.role_name || (user.role === "admin" ? "Administrator" : user.role === "readonly" ? "Read-only" : "Technician")}</Badge>],
          ["Clients", user.role === "admin" || user.all_clients ? "All clients" : `${user.client_ids.length} selected`],
          ["Sign-in", user.has_password && user.sso_linked ? "Password or single sign-on" : user.has_password ? "Password" : "Single sign-on"],
        ]} />
        <p className="text-xs text-ink-500">An administrator changes your email, role, and clients under Administration › Technicians.</p>
        <ErrorNote error={error} />
        {canEdit && (
          <div className="flex justify-end border-t border-ink-100 pt-3.5">
            <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save name</Button>
          </div>
        )}
      </form>
    </Card>
  );
}

function PasswordCard() {
  const user = useUser();
  const { toast } = useFeedback();
  const [form, setForm] = useState({ current: "", next: "", confirm: "" });
  // Keys made by whoever knew the old password stop working with it, unless the technician keeps them.
  const [revokeKeys, setRevokeKeys] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.current) return setError(new Error("Enter your current password."));
    if (form.next.length < 12) return setError(new Error("The new password must be at least 12 characters."));
    if (form.next !== form.confirm) return setError(new Error("The new password and its confirmation do not match."));
    if (form.next === form.current) return setError(new Error("Choose a password that differs from the current one."));
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ api_keys_revoked?: number }>("/me/password", { current: form.current, new: form.next, keep_api_keys: !revokeKeys });
      const n = res.api_keys_revoked ?? 0;
      toast(n > 0 ? `Password changed; ${n} API ${n === 1 ? "key" : "keys"} revoked` : "Password changed");
      setForm({ current: "", next: "", confirm: "" });
      setRevokeKeys(true);
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  if (!user.has_password) {
    return (
      <Card title="Password">
        <p className="text-[13px] text-ink-600">You sign in with single sign-on, so this account has no password. An administrator can set one under Administration › Technicians.</p>
      </Card>
    );
  }
  return (
    <Card title="Password">
      <form onSubmit={submit} className="space-y-3.5">
        <Field label="Current password" required>
          <Input type="password" autoComplete="current-password" value={form.current} onChange={(e) => setForm({ ...form, current: e.target.value })} />
        </Field>
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="New password" required hint="At least 12 characters.">
            <Input type="password" autoComplete="new-password" value={form.next} onChange={(e) => setForm({ ...form, next: e.target.value })} />
          </Field>
          <Field label="Confirm new password" required error={form.confirm && form.next !== form.confirm ? "Does not match yet." : undefined}>
            <Input type="password" autoComplete="new-password" value={form.confirm} onChange={(e) => setForm({ ...form, confirm: e.target.value })} />
          </Field>
        </div>
        <Checkbox checked={revokeKeys} onChange={setRevokeKeys} label="Also revoke my API keys"
          help="Signs out your other sessions either way. Keep the keys only if you are sure nobody else knew the old password." />
        <ErrorNote error={error} />
        <div className="flex justify-end border-t border-ink-100 pt-3.5">
          <Button variant="primary" type="submit" loading={busy} disabled={!form.current || !form.next || !form.confirm}>Change password</Button>
        </div>
      </form>
    </Card>
  );
}

function QrCode({ value }: { value: string }) {
  const drawn = useMemo(() => {
    try {
      const modules = qrMatrix(value, "M");
      return { size: modules.length + 8, path: qrPath(modules, 4) };
    } catch {
      return null;
    }
  }, [value]);
  if (!drawn) return null;
  return (
    <svg viewBox={`0 0 ${drawn.size} ${drawn.size}`} className="size-44 shrink-0 rounded-lg border border-ink-200 bg-white" role="img" aria-label="QR code for your authenticator app" shapeRendering="crispEdges">
      <rect width={drawn.size} height={drawn.size} fill="#fff" />
      <path d={drawn.path} fill="#000" />
    </svg>
  );
}

function TwoFactorCard({ canEdit }: { canEdit: boolean }) {
  const user = useUser();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [setup, setSetup] = useState<{ secret: string; url: string } | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [disabling, setDisabling] = useState(false);
  const [password, setPassword] = useState("");
  // Setting up an authenticator asks for the current password first (the server requires it for technicians with
  // admin access permissions, so a stolen session cannot add its own second factor). Kept only until setup ends.
  const [starting, setStarting] = useState(false);
  const [setupPassword, setSetupPassword] = useState("");

  const begin = async (e?: FormEvent) => {
    e?.preventDefault();
    if (!setupPassword) return setError(new Error("Enter your password to continue."));
    setBusy(true);
    setError(null);
    try {
      setSetup(await api.post<{ secret: string; url: string }>("/me/totp/setup", { password: setupPassword }));
      setCode("");
      setStarting(false);
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const enable = async (e: FormEvent) => {
    e.preventDefault();
    if (!/^\d{6}$/.test(code.trim())) return setError(new Error("Enter the 6-digit code from your authenticator app."));
    setBusy(true);
    setError(null);
    try {
      await api.post("/me/totp/enable", { code: code.trim(), password: setupPassword });
      toast("Two-factor authentication is on");
      setSetup(null);
      setSetupPassword("");
      invalidate("auth-status");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const disable = async (e: FormEvent) => {
    e.preventDefault();
    if (!password) return setError(new Error("Enter your password to confirm."));
    setBusy(true);
    setError(null);
    try {
      await api.post("/me/totp/disable", { password });
      toast("Two-factor authentication is off");
      setDisabling(false);
      setPassword("");
      invalidate("auth-status");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const grouped = setup?.secret.replace(/(.{4})(?=.)/g, "$1 ") ?? "";
  if (!user.has_password && !user.totp_enabled) {
    return (
      <Card title="Two-factor authentication">
        <p className="text-[13px] text-ink-600">Codes from an authenticator app apply to password sign-in. Single sign-on uses your identity provider's own checks.</p>
      </Card>
    );
  }
  return (
    <Card title="Two-factor authentication">
      {user.totp_enabled ? (
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-emerald-50 text-emerald-600"><ShieldCheck className="size-5" /></span>
            <div>
              <div className="text-sm font-semibold text-ink-900">Two-factor authentication is on</div>
              <p className="mt-0.5 max-w-xl text-[13px] text-ink-500">You are asked for a code from your authenticator app each time you sign in. If you lose the device, an administrator can reset two-factor for you.</p>
            </div>
          </div>
          {canEdit && user.has_password && <Button icon={ShieldOff} onClick={() => { setDisabling(true); setPassword(""); setError(null); }}>Turn off</Button>}
        </div>
      ) : setup ? (
        <form onSubmit={enable} className="space-y-4">
          <ol className="list-decimal space-y-1 pl-5 text-[13px] text-ink-700">
            <li>Open an authenticator app such as Microsoft Authenticator, Google Authenticator, or 1Password.</li>
            <li>Add an account by scanning the QR code, or by entering the setup key by hand.</li>
            <li>Enter the 6-digit code the app shows to finish.</li>
          </ol>
          <div className="flex flex-wrap items-start gap-5">
            <QrCode value={setup.url} />
            <div className="min-w-0 flex-1 space-y-3">
              <div>
                <div className="mb-1 flex items-center justify-between gap-2">
                  <span className="text-[13px] font-medium text-ink-700">Setup key</span>
                  <CopyButton text={setup.secret} />
                </div>
                <code className="block rounded-md border border-ink-200 bg-ink-50 px-3 py-2 font-mono text-[13px] tracking-wider break-all text-ink-900 select-all">{grouped}</code>
                <p className="mt-1 text-xs text-ink-500">Time-based, 6 digits, 30-second period. Treat the key like a password.</p>
              </div>
              <div>
                <div className="mb-1 flex items-center justify-between gap-2">
                  <span className="text-[13px] font-medium text-ink-700">Setup link</span>
                  <CopyButton text={setup.url} />
                </div>
                <code className="block rounded-md border border-ink-200 bg-ink-50 px-3 py-2 font-mono text-[12px] break-all text-ink-700 select-all">{setup.url}</code>
                <p className="mt-1 text-xs text-ink-500">Some password managers accept this link directly.</p>
              </div>
            </div>
          </div>
          <Field label="Code from the app" required className="max-w-56">
            <Input value={code} inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="123456" className="font-mono text-base tracking-[0.3em]" onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} />
          </Field>
          <ErrorNote error={error} />
          <div className="flex justify-end gap-2 border-t border-ink-100 pt-3.5">
            <Button onClick={() => { setSetup(null); setSetupPassword(""); setError(null); }}>Cancel</Button>
            <Button variant="primary" type="submit" loading={busy} disabled={code.length !== 6}>Turn on two-factor</Button>
          </div>
        </form>
      ) : (
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-3">
            <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-amber-50 text-amber-600"><ShieldOff className="size-5" /></span>
            <div>
              <div className="text-sm font-semibold text-ink-900">Two-factor authentication is off</div>
              <p className="mt-0.5 max-w-xl text-[13px] text-ink-500">
                Add a second step so a stolen password is not enough to sign in.
              </p>
              {error && !disabling && !starting ? <ErrorNote error={error} className="mt-2" /> : null}
            </div>
          </div>
          {canEdit && <Button variant="primary" icon={ShieldCheck} onClick={() => { setStarting(true); setSetupPassword(""); setError(null); }}>Set up two-factor</Button>}
        </div>
      )}
      <Modal
        open={starting}
        onClose={() => { setStarting(false); setSetupPassword(""); }}
        size="sm"
        title="Set up two-factor authentication"
        footer={
          <>
            <Button onClick={() => { setStarting(false); setSetupPassword(""); }}>Cancel</Button>
            <Button variant="primary" type="submit" form="totp-start" loading={busy}>Continue</Button>
          </>
        }
      >
        <form id="totp-start" onSubmit={begin} className="space-y-3.5">
          <p className="text-sm text-ink-700">Confirm it is you before adding an authenticator to this account.</p>
          <Field label="Your password" required>
            <Input type="password" autoComplete="current-password" autoFocus value={setupPassword} onChange={(e) => setSetupPassword(e.target.value)} />
          </Field>
          <ErrorNote error={error} />
        </form>
      </Modal>
      <Modal
        open={disabling}
        onClose={() => setDisabling(false)}
        size="sm"
        title="Turn off two-factor authentication?"
        footer={
          <>
            <Button onClick={() => setDisabling(false)}>Cancel</Button>
            <Button variant="danger" type="submit" form="totp-disable" loading={busy}>Turn off</Button>
          </>
        }
      >
        <form id="totp-disable" onSubmit={disable} className="space-y-3.5">
          <p className="text-sm text-ink-700">Signing in will need only your password. Your authenticator entry stops working and can be deleted.</p>
          <Field label="Your password" required>
            <Input type="password" autoComplete="current-password" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
          <ErrorNote error={error} />
        </form>
      </Modal>
    </Card>
  );
}

export default function Account() {
  const isAdmin = useIsAdmin();
  return (
    <>
      <PageHeader icon={UserCog} title="My account" />
      <div className="grid max-w-5xl items-start gap-4 lg:grid-cols-2">
        <ProfileCard canEdit />
        <PasswordCard />
        <div className="lg:col-span-2"><TwoFactorCard canEdit /></div>
        {/* Administrators manage every key under Administration › API keys; everyone else sees their own here, read-only
            roles included, so a key nobody remembers making stands out. */}
        {!isAdmin && <div className="lg:col-span-2"><ApiKeysPanel /></div>}
        {isAdmin && (
          <div className="lg:col-span-2">
            <Card title="API keys" actions={<Link to="/admin/api-keys"><Button size="sm" icon={KeyRound}>Manage API keys</Button></Link>}>
              <p className="text-[13px] text-ink-600">Your keys and every technician's are under Administration › API keys.</p>
            </Card>
          </div>
        )}
      </div>
    </>
  );
}
