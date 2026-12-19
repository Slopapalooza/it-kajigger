// Technicians: the people who sign in to IT-Kajigger. Administrators only.
import { useQuery } from "@tanstack/react-query";
import { Building2, KeyRound, Link2Off, Pencil, Plus, ShieldCheck, ShieldOff, Trash2, UserCheck, Users as UsersIcon, UserX, Wand2 } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { Badge, Button, Checkbox, ErrorNote, Field, Input, Loading, Modal, PageHeader, Select, Switch, Tooltip, useFeedback, type MenuItem, type Tone } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDateTime, initials, plural, timeAgo } from "@/lib/format";
import { useAuthStatus, useInvalidate, useMode, useUser, type Client } from "@/lib/scope";
import { AdminOnly, CopyButton, RowMenu, Segmented } from "../shared";

type Level = "admin" | "technician" | "readonly";
type Technician = {
  id: number; email: string; name: string; role: Level; role_id: number; role_name: string; role_builtin: string | null;
  client_access: "all" | "selected"; client_ids: number[]; totp_enabled: boolean; disabled: boolean; has_password: boolean; sso_linked: boolean;
  last_login_at: string | null; created_at: string;
};
export type Role = { id: number; name: string; description: string | null; permissions: string[]; builtin: Level | null; level: Level; users: number };

export const levelTone: Record<Level, Tone> = { admin: "brand", technician: "blue", readonly: "gray" };

function generatePassword(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const bytes = new Uint8Array(20);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("").replace(/(.{5})(?=.)/g, "$1-");
}

function PasswordField({ value, onChange, label, required, hint }: { value: string; onChange: (v: string) => void; label: string; required?: boolean; hint?: string }) {
  const [generated, setGenerated] = useState(false);
  return (
    <Field label={label} required={required} hint={generated ? "Generated. Copy it and pass it on securely; it is not shown again after you save." : hint ?? "At least 12 characters."}>
      <div className="flex gap-2">
        <Input
          type={generated ? "text" : "password"}
          autoComplete="new-password"
          className={generated ? "font-mono" : undefined}
          value={value}
          minLength={12}
          required={required}
          onChange={(e) => { onChange(e.target.value); setGenerated(false); }}
        />
        {generated && value ? <CopyButton text={value} size="md" /> : null}
        <Button icon={Wand2} onClick={() => { onChange(generatePassword()); setGenerated(true); }}>Generate</Button>
      </div>
    </Field>
  );
}

/** A searchable checklist of clients. */
export function ClientChecklist({ clients, value, onChange }: { clients: Client[]; value: number[]; onChange: (v: number[]) => void }) {
  const [q, setQ] = useState("");
  const shown = clients.filter((c) => !q || c.name.toLowerCase().includes(q.toLowerCase()));
  const set = new Set(value);
  return (
    <div className="rounded-lg border border-ink-200">
      <div className="flex items-center gap-2 border-b border-ink-100 p-2">
        <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Find a client" className="h-8" />
        <span className="shrink-0 text-[12px] text-ink-500">{value.length} selected</span>
      </div>
      <div className="max-h-48 space-y-1 overflow-y-auto p-2">
        {shown.length === 0 && <p className="px-1 text-[13px] text-ink-400">No clients match.</p>}
        {shown.map((c) => (
          <div key={c.id}>
            <Checkbox checked={set.has(c.id)} label={c.name}
              onChange={(on) => onChange(on ? [...value, c.id] : value.filter((id) => id !== c.id))} />
          </div>
        ))}
      </div>
    </div>
  );
}

function UserDialog({ open, onClose, user, roles, clients, onSaved }: {
  open: boolean; onClose: () => void; user: Technician | null; roles: Role[]; clients: Client[]; onSaved: () => void;
}) {
  const me = useUser();
  const status = useAuthStatus();
  const { single } = useMode(); // one company: client access does not apply
  const ssoOn = !!status.data?.sso?.enabled;
  const { toast } = useFeedback();
  const defaultRole = roles.find((r) => r.builtin === "technician")?.id ?? roles[0]?.id ?? 0;
  const blank = { name: "", email: "", role_id: defaultRole, password: "", disabled: false, client_access: "all" as "all" | "selected", client_ids: [] as number[] };
  const [form, setForm] = useState(blank);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const isSelf = user?.id === me.id;
  const role = roles.find((r) => r.id === form.role_id);
  const roleIsAdmin = role?.builtin === "admin";
  useEffect(() => {
    if (!open) return;
    setError(null);
    setForm(user
      ? { name: user.name, email: user.email, role_id: user.role_id, password: "", disabled: user.disabled, client_access: user.client_access, client_ids: user.client_ids ?? [] }
      : blank);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) return setError(new Error("Enter the technician's name."));
    if (!/^\S+@\S+\.\S+$/.test(form.email.trim())) return setError(new Error("Enter a valid email address."));
    const needPassword = !user && !ssoOn;
    if ((needPassword || form.password) && form.password.length < 12) return setError(new Error("The password must be at least 12 characters."));
    if (!roleIsAdmin && form.client_access === "selected" && form.client_ids.length === 0) return setError(new Error("Choose at least one client, or give access to all clients."));
    setBusy(true);
    setError(null);
    const access = roleIsAdmin ? {} : { client_access: form.client_access, client_ids: form.client_access === "selected" ? form.client_ids : [] };
    try {
      if (user) {
        await api.patch(`/users/${user.id}`, {
          name: form.name.trim(), email: form.email.trim(),
          ...(isSelf ? {} : { role_id: form.role_id, disabled: form.disabled, ...access }),
          ...(form.password ? { password: form.password } : {}),
        });
        toast(form.password ? "Technician saved. Their sessions and API keys were ended." : "Technician saved");
      } else {
        await api.post("/users", { name: form.name.trim(), email: form.email.trim(), role_id: form.role_id, password: form.password, ...access });
        toast("Technician created");
      }
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={user ? `Edit ${user.name}` : "New technician"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="user-form" loading={busy}>{user ? "Save changes" : "Create technician"}</Button>
        </>
      }
    >
      <form id="user-form" onSubmit={submit} className="space-y-3.5">
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Name" required>
            <Input value={form.name} maxLength={120} autoFocus={!user} onChange={(e) => setForm({ ...form, name: e.target.value })} />
          </Field>
          <Field label="Email" required hint={ssoOn ? "Also matches the single sign-on account." : undefined}>
            <Input type="email" autoComplete="off" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
          </Field>
        </div>
        <Field label="Role" hint={isSelf ? "You cannot change your own role. Ask another administrator." : role?.description ?? undefined}>
          <Select value={form.role_id} disabled={isSelf} onChange={(e) => setForm({ ...form, role_id: Number(e.target.value) })}>
            {roles.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
          </Select>
        </Field>
        {!roleIsAdmin && !single && (
          <Field label="Clients" hint={form.client_access === "all" ? "Works with every client, including new ones." : "Sees and works with only these clients. Policies, scripts, and other settings that apply across clients are left out."}>
            <div className="space-y-2">
              <Segmented value={form.client_access} disabled={isSelf} label="Client access"
                onChange={(v) => setForm({ ...form, client_access: v })}
                options={[{ value: "all", label: "All clients" }, { value: "selected", label: "Selected clients" }]} />
              {form.client_access === "selected" && <ClientChecklist clients={clients} value={form.client_ids} onChange={(client_ids) => setForm({ ...form, client_ids })} />}
            </div>
          </Field>
        )}
        {isSelf ? (
          <p className="text-[13px] text-ink-600">Change your own password and two-factor authentication under <Link to="/account" className="font-medium text-brand-700 hover:underline">My account</Link>.</p>
        ) : <PasswordField
          label={user ? "New password" : "Password"}
          required={!user && !ssoOn}
          value={form.password}
          onChange={(password) => setForm({ ...form, password })}
          hint={user
            ? "Leave empty to keep the current password. At least 12 characters."
            : ssoOn ? `Optional: with no password the technician signs in only with ${status.data?.sso?.label}.` : undefined}
        />}
        {user && (
          <div className="rounded-lg border border-ink-200 p-3">
            <Switch checked={!form.disabled} disabled={isSelf} onChange={(on) => setForm({ ...form, disabled: !on })} label={form.disabled ? "Sign-in disabled" : "Can sign in"} />
            <p className="mt-1 text-xs text-ink-500">
              {isSelf ? "You cannot disable your own account." : "Disabling signs the technician out everywhere and blocks new sign-ins. Their history is kept."}
            </p>
          </div>
        )}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function UsersPage() {
  const me = useUser();
  const { single } = useMode();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const { data, error, isLoading } = useQuery({ queryKey: ["list", "/users"], queryFn: () => api.get<List<Technician>>("/users") });
  const roles = useQuery({ queryKey: ["list", "/roles"], queryFn: () => api.get<List<Role>>("/roles") });
  const clients = useQuery({ queryKey: ["list", "/clients", "all"], queryFn: () => api.get<List<Client>>("/clients", { limit: 1000 }) });
  const clientNames = useMemo(() => new Map((clients.data?.items ?? []).map((c) => [c.id, c.name])), [clients.data]);
  const [editing, setEditing] = useState<Technician | null | undefined>(undefined);
  const refresh = () => invalidate("list", "auth-status");
  const users = data?.items ?? [];

  const patch = async (u: Technician, body: Record<string, unknown>, done: string) => {
    try {
      await api.patch(`/users/${u.id}`, body);
      toast(done);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const resetTotp = async (u: Technician) => {
    if (await confirm({
      title: `Reset two-factor for ${u.name}?`,
      message: "Their authenticator app stops working for this account and they sign in with only a password until they set two-factor up again. Their sessions and API keys are ended. Do this when they have lost their device.",
      confirmLabel: "Reset two-factor", danger: true,
    })) await patch(u, { reset_totp: true }, "Two-factor authentication reset");
  };
  const unlinkSSO = async (u: Technician) => {
    if (await confirm({
      title: `Unlink single sign-on for ${u.name}?`,
      message: "The next single sign-on links the account again by its email address. Do this when their identity provider account was replaced: until then, a sign-in from another identity at the provider is refused.",
      confirmLabel: "Unlink",
    })) await patch(u, { unlink_sso: true }, "Single sign-on unlinked");
  };
  const setDisabled = async (u: Technician, disabled: boolean) => {
    if (disabled && !(await confirm({ title: `Disable ${u.name}?`, message: "They are signed out everywhere and cannot sign in until you enable the account again.", confirmLabel: "Disable", danger: true }))) return;
    await patch(u, { disabled }, disabled ? "Technician disabled" : "Technician enabled");
  };
  const remove = async (u: Technician) => {
    if (!(await confirm({
      title: `Delete ${u.name}?`,
      message: "The account is removed permanently. Tickets, notes, and audit entries they created are kept. To keep the account but block access, disable it instead.",
      confirmLabel: "Delete technician", danger: true,
    }))) return;
    try {
      await api.del(`/users/${u.id}`);
      toast("Technician deleted");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const clientSummary = (u: Technician) => {
    if (u.role === "admin" || u.client_access === "all") return <span className="text-ink-600">All clients</span>;
    const names = u.client_ids.map((id) => clientNames.get(id) ?? `#${id}`);
    return (
      <Tooltip content={names.join(", ") || "None"}>
        <span className="inline-flex items-center gap-1.5 text-ink-700"><Building2 className="size-3.5 text-ink-400" />{plural(names.length, "client")}</span>
      </Tooltip>
    );
  };

  return (
    <>
      <PageHeader
        icon={UsersIcon}
        title="Technicians"
        subtitle={<span>{isLoading ? "Loading…" : `${plural(users.length, "account")} · ${users.filter((u) => u.totp_enabled).length} with two-factor authentication`}</span>}
        actions={
          <>
            <Link to="/admin/roles"><Button icon={ShieldCheck}>Roles</Button></Link>
            <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New technician</Button>
          </>
        }
      />
      <div className="overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card">
        {error ? <div className="p-4"><ErrorNote error={error} /></div> : isLoading ? <Loading /> : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
                  <th className="px-4 py-2">Technician</th><th className="px-3 py-2">Role</th>{!single && <th className="px-3 py-2 max-sm:hidden">Clients</th>}
                  <th className="px-3 py-2 max-sm:hidden">Sign-in</th><th className="px-3 py-2 max-sm:hidden">Status</th>
                  <th className="px-3 py-2 max-xl:hidden">Last sign-in</th><th className="w-12 px-3 py-2" />
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const self = u.id === me.id;
                  const menu: MenuItem[] = [
                    { label: "Edit", icon: Pencil, onSelect: () => setEditing(u) },
                    { label: "Reset two-factor", icon: ShieldOff, disabled: !u.totp_enabled, onSelect: () => void resetTotp(u) },
                    { label: "Unlink single sign-on", icon: Link2Off, disabled: !u.sso_linked, onSelect: () => void unlinkSSO(u) },
                    ...(self ? [] : [
                      u.disabled
                        ? { label: "Enable sign-in", icon: UserCheck, onSelect: () => void setDisabled(u, false) }
                        : { label: "Disable sign-in", icon: UserX, onSelect: () => void setDisabled(u, true) },
                      "separator" as const,
                      { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(u) },
                    ]),
                  ];
                  return (
                    <tr key={u.id} className="cursor-pointer border-b border-ink-100 last:border-0 hover:bg-ink-50" onClick={(e) => { if (!(e.target as HTMLElement).closest("a,button")) setEditing(u); }}>
                      <td className="px-4 py-2.5">
                        <div className="flex items-center gap-3">
                          <span className={`flex size-8 shrink-0 items-center justify-center rounded-full text-xs font-semibold ${u.disabled ? "bg-ink-100 text-ink-400" : "bg-ink-800 text-white"}`}>{initials(u.name)}</span>
                          <div className="min-w-0">
                            <div className={`font-medium ${u.disabled ? "text-ink-500" : "text-ink-900"}`}>{u.name}{self && <span className="ml-2 text-[12px] font-normal text-ink-500">(you)</span>}</div>
                            <div className="truncate text-[12.5px] text-ink-500">{u.email}</div>
                          </div>
                        </div>
                      </td>
                      <td className="px-3 py-2.5"><Badge tone={levelTone[u.role]}>{u.role_name}</Badge></td>
                      {!single && <td className="px-3 py-2.5 whitespace-nowrap max-sm:hidden">{clientSummary(u)}</td>}
                      <td className="px-3 py-2.5 whitespace-nowrap max-sm:hidden">
                        <span className="inline-flex items-center gap-2">
                          {u.has_password && <span className="text-ink-600">Password</span>}
                          {u.sso_linked && <Badge tone="purple"><KeyRound className="size-3" />SSO</Badge>}
                          {u.totp_enabled && <Tooltip content="Two-factor authentication is on"><ShieldCheck className="size-4 text-emerald-600" /></Tooltip>}
                          {!u.has_password && !u.sso_linked && <span className="text-ink-400">Not yet</span>}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 max-sm:hidden"><Badge tone={u.disabled ? "gray" : "green"} dot>{u.disabled ? "Disabled" : "Active"}</Badge></td>
                      <td className="px-3 py-2.5 whitespace-nowrap text-ink-600 max-xl:hidden">
                        {u.last_login_at ? <Tooltip content={fmtDateTime(u.last_login_at)}><span>{timeAgo(u.last_login_at)}</span></Tooltip> : <span className="text-ink-300">Never</span>}
                      </td>
                      <td className="px-3 py-2.5 text-right"><RowMenu label={`Actions for ${u.name}`} items={menu} /></td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
      <UserDialog open={editing !== undefined} onClose={() => setEditing(undefined)} user={editing ?? null}
        roles={roles.data?.items ?? []} clients={clients.data?.items ?? []} onSaved={refresh} />
    </>
  );
}

export default function Users() {
  return <AdminOnly><UsersPage /></AdminOnly>;
}
