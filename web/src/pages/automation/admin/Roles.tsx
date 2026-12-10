// Roles: named sets of permissions given to technicians. Administrators only.
import { useQuery } from "@tanstack/react-query";
import { Copy, Lock, Pencil, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Badge, Button, Checkbox, ErrorNote, Field, Input, Loading, Modal, PageHeader, Textarea, useFeedback, type MenuItem } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { plural } from "@/lib/format";
import { useInvalidate } from "@/lib/scope";
import { AdminOnly, RowMenu } from "../shared";
import { levelTone, type Role } from "./Users";

type Permission = { key: string; group: string; label: string; help: string; write: boolean; all_clients?: boolean };
type RolesResponse = { items: Role[]; total: number; permissions: Permission[] };

const levelLabel = { admin: "Administrator", technician: "Can make changes", readonly: "Read-only" } as const;

function groups(perms: Permission[]): [string, Permission[]][] {
  const out = new Map<string, Permission[]>();
  for (const p of perms) {
    if (p.key === "admin") continue;
    out.set(p.group, [...(out.get(p.group) ?? []), p]);
  }
  return [...out.entries()];
}

function RoleDialog({ open, onClose, role, copyOf, catalog, onSaved }: {
  open: boolean; onClose: () => void; role: Role | null; copyOf: Role | null; catalog: Permission[]; onSaved: () => void;
}) {
  const { toast } = useFeedback();
  const [form, setForm] = useState({ name: "", description: "", permissions: [] as string[] });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const locked = role?.builtin === "admin";
  useEffect(() => {
    if (!open) return;
    setError(null);
    if (role) setForm({ name: role.name, description: role.description ?? "", permissions: role.permissions });
    else if (copyOf) setForm({ name: `${copyOf.name} (copy)`, description: copyOf.description ?? "", permissions: copyOf.builtin === "admin" ? [] : copyOf.permissions });
    else setForm({ name: "", description: "", permissions: ["tickets.view", "docs.view", "devices.view"] });
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const has = (k: string) => form.permissions.includes(k);
  const toggle = (k: string, on: boolean) => {
    let next = on ? [...form.permissions, k] : form.permissions.filter((p) => p !== k);
    // Changing something implies seeing it.
    const view = k.replace(/\.(edit|delete|reveal)$/, ".view");
    if (on && view !== k && catalog.some((p) => p.key === view) && !next.includes(view)) next = [...next, view];
    if (!on && k.endsWith(".view")) next = next.filter((p) => !(p.startsWith(k.slice(0, -5) + ".") && p !== k));
    setForm({ ...form, permissions: next });
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form.name.trim()) return setError(new Error("Enter a name for the role."));
    setBusy(true);
    setError(null);
    try {
      const body = { name: form.name.trim(), description: form.description, ...(locked ? {} : { permissions: form.permissions }) };
      if (role) await api.patch(`/roles/${role.id}`, body);
      else await api.post("/roles", body);
      toast(role ? "Role saved" : "Role created");
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={open} onClose={onClose} size="lg" title={role ? `Edit ${role.name}` : "New role"}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" type="submit" form="role-form" loading={busy}>{role ? "Save changes" : "Create role"}</Button></>}>
      <form id="role-form" onSubmit={submit} className="space-y-4">
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Name" required><Input value={form.name} maxLength={80} onChange={(e) => setForm({ ...form, name: e.target.value })} /></Field>
          <Field label="Description"><Textarea rows={1} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} /></Field>
        </div>
        {locked ? (
          <p className="flex items-center gap-2 rounded-lg bg-ink-50 p-3 text-[13px] text-ink-600"><Lock className="size-4" />The Administrator role always has every permission on every client.</p>
        ) : (
          <div className="grid items-start gap-4 sm:grid-cols-2">
            {groups(catalog).map(([group, perms]) => (
              <fieldset key={group} className="rounded-lg border border-ink-200 p-3">
                <legend className="px-1 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">{group}</legend>
                <div className="space-y-2">
                  {perms.map((p) => (
                    <div key={p.key}>
                      <Checkbox checked={has(p.key)} onChange={(on) => toggle(p.key, on)} label={<span className="font-medium text-ink-800">{p.label}</span>} />
                      <p className="ml-6 text-[12px] text-ink-500">{p.help}{p.all_clients ? " Not given to technicians limited to selected clients." : ""}</p>
                    </div>
                  ))}
                </div>
              </fieldset>
            ))}
          </div>
        )}
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function RolesPage() {
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const { data, error, isLoading } = useQuery({ queryKey: ["list", "/roles"], queryFn: () => api.get<RolesResponse>("/roles") });
  const [editing, setEditing] = useState<{ role: Role | null; copyOf: Role | null } | null>(null);
  const catalog = data?.permissions ?? [];
  const label = (k: string) => catalog.find((p) => p.key === k)?.label ?? k;
  // Chips in the editor's order (grouped by area), not the order they were ticked in.
  const order = (k: string) => { const i = catalog.findIndex((p) => p.key === k); return i < 0 ? catalog.length : i; };

  const remove = async (r: Role) => {
    if (!(await confirm({ title: `Delete ${r.name}?`, message: "The role is removed. Technicians must have another role first.", confirmLabel: "Delete role", danger: true }))) return;
    try {
      await api.del(`/roles/${r.id}`);
      toast("Role deleted");
      invalidate("list");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  return (
    <>
      <PageHeader icon={ShieldCheck} title="Roles" subtitle="Which clients a technician works with is set on the technician."
        actions={<Button variant="primary" icon={Plus} onClick={() => setEditing({ role: null, copyOf: null })}>New role</Button>} />
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
        <div className="grid items-start gap-3 lg:grid-cols-2">
          {(data?.items ?? []).map((r) => {
            const menu: MenuItem[] = [
              { label: "Edit", icon: Pencil, onSelect: () => setEditing({ role: r, copyOf: null }) },
              { label: "Duplicate", icon: Copy, onSelect: () => setEditing({ role: null, copyOf: r }) },
              ...(r.builtin ? [] : ["separator" as const, { label: "Delete", icon: Trash2, danger: true, disabled: r.users > 0, onSelect: () => void remove(r) }]),
            ];
            return (
              <div key={r.id} className="flex flex-col rounded-xl border border-ink-200 bg-white p-4 shadow-card">
                <div className="flex items-start gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-ink-900">{r.name}</span>
                      {levelLabel[r.level] !== r.name && <Badge tone={levelTone[r.level]}>{levelLabel[r.level]}</Badge>}
                      {r.builtin && <Badge>Built in</Badge>}
                    </div>
                    {r.description && <p className="mt-1 text-[13px] text-ink-600">{r.description}</p>}
                  </div>
                  <RowMenu label={`Actions for ${r.name}`} items={menu} />
                </div>
                <div className="mt-3 flex flex-wrap gap-1.5">
                  {r.builtin === "admin"
                    ? <span className="text-[12.5px] text-ink-500">Every permission</span>
                    : r.permissions.length === 0 ? <span className="text-[12.5px] text-ink-400">No permissions</span>
                    : [...r.permissions].sort((a, b) => order(a) - order(b)).map((p) => <span key={p} className="rounded-md bg-ink-100 px-1.5 py-0.5 text-[12px] text-ink-700">{label(p)}</span>)}
                </div>
                <div className="pt-3 text-[12.5px] text-ink-500">{plural(r.users, "technician")}</div>
              </div>
            );
          })}
        </div>
      )}
      <RoleDialog open={!!editing} onClose={() => setEditing(null)} role={editing?.role ?? null} copyOf={editing?.copyOf ?? null}
        catalog={catalog} onSaved={() => invalidate("list", "auth-status")} />
    </>
  );
}

export default function Roles() {
  return <AdminOnly><RolesPage /></AdminOnly>;
}
