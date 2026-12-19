// Policy list: a tree per device class, with defaults, usage counts, and the enabled switch.
import { Copy, CornerDownRight, GitBranch, Globe2, Pencil, Plus, SlidersHorizontal, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import { Badge, Button, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, Modal, PageHeader, Select, Switch, Textarea, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { api, ApiError, errorMessage } from "@/lib/api";
import { fmtDateTime, plural, timeAgo } from "@/lib/format";
import { useCan, useCanWrite, useInvalidate, useMode, useScope } from "@/lib/scope";
import { classPlural, DEVICE_CLASSES, usePolicies, type DeviceClass, type PolicyRow } from "./policy/types";
import { RowMenu } from "./shared";

type Draft = { name: string; description: string; device_class: DeviceClass; parent_id: number | null };

function NewPolicyDialog({ open, onClose, rows, preset }: { open: boolean; onClose: () => void; rows: PolicyRow[]; preset: Partial<Draft> }) {
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [d, setD] = useState<Draft>({ name: "", description: "", device_class: "windows_workstation", parent_id: null });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (open) {
      setD({ name: "", description: "", device_class: "windows_workstation", parent_id: null, ...preset });
      setError(null);
    }
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const parents = rows.filter((r) => r.device_class === d.device_class);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!d.name.trim()) {
      setError(new Error("Give the policy a name."));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ id: number }>("/rmm/policies", {
        name: d.name.trim(), description: d.description.trim(), device_class: d.device_class, config: {}, ...(d.parent_id ? { parent_id: d.parent_id } : {}),
      });
      toast("Policy created");
      invalidate("list");
      onClose();
      navigate(scope.to(`/policies/${res.id}`));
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
      title="New policy"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="new-policy" loading={busy}>Create policy</Button>
        </>
      }
    >
      <form id="new-policy" onSubmit={submit} className="space-y-3.5">
        <Field label="Name" required>
          <Input value={d.name} maxLength={120} autoFocus placeholder="Front desk kiosks" onChange={(e) => setD({ ...d, name: e.target.value })} />
        </Field>
        <Field label="Description">
          <Textarea rows={2} value={d.description} onChange={(e) => setD({ ...d, description: e.target.value })} />
        </Field>
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Device class" help="A policy applies only to devices of its class; All devices applies to every device.">
            <Select value={d.device_class} onChange={(e) => setD({ ...d, device_class: e.target.value as DeviceClass, parent_id: null })}>
              {DEVICE_CLASSES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
            </Select>
          </Field>
          <Field label="Inherits from">
            <Select value={d.parent_id ?? ""} onChange={(e) => setD({ ...d, parent_id: e.target.value ? Number(e.target.value) : null })}>
              <option value="">Nothing (start empty)</option>
              {parents.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </Select>
          </Field>
        </div>
        <p className="text-[12.5px] text-ink-500">
          {d.parent_id
            ? "It follows the parent in everything until you override a setting."
            : "It starts with nothing configured. To start from another policy's settings, duplicate that policy instead."}
        </p>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

export default function Policies() {
  const scope = useScope();
  const { single } = useMode();
  const everyone = single ? "all devices" : "all clients";
  const navigate = useNavigate();
  const writable = useCanWrite();
  const canWrite = useCan("automation.edit") && writable;
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const { data, error, isLoading } = usePolicies();
  const [creating, setCreating] = useState<Partial<Draft> | null>(null);
  const [blocked, setBlocked] = useState<{ policy: PolicyRow; children: PolicyRow[]; message?: string } | null>(null);
  const [busy, setBusy] = useState<number | null>(null);
  const rows = useMemo(() => data?.items ?? [], [data]);

  /** Rows in display order per class: each parent followed by its descendants, with their depth. */
  const groups = useMemo(() => {
    const out: { cls: DeviceClass; items: { row: PolicyRow; depth: number }[] }[] = [];
    for (const c of DEVICE_CLASSES) {
      const inClass = rows.filter((r) => r.device_class === c.value);
      if (!inClass.length) continue;
      const ids = new Set(inClass.map((r) => r.id));
      const items: { row: PolicyRow; depth: number }[] = [];
      const walk = (parent: number | null, depth: number) => {
        for (const r of inClass.filter((x) => (parent === null ? x.parent_id === null || !ids.has(x.parent_id) : x.parent_id === parent))) {
          items.push({ row: r, depth });
          if (depth < 12) walk(r.id, depth + 1);
        }
      };
      walk(null, 0);
      out.push({ cls: c.value, items });
    }
    return out;
  }, [rows]);

  const refresh = () => invalidate("list", "policy");
  const act = async (p: PolicyRow, fn: () => Promise<unknown>, done: string) => {
    setBusy(p.id);
    try {
      await fn();
      toast(done);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };

  const toggle = async (p: PolicyRow, enabled: boolean) => {
    if (!enabled && p.devices > 0) {
      const ok = await confirm({
        title: `Disable ${p.name}?`,
        message: `It applies to ${plural(p.devices, "device")}. While it is disabled they keep only the other policies of their folders, and its settings stop applying.`,
        confirmLabel: "Disable policy", danger: true,
      });
      if (!ok) return;
    }
    await act(p, () => api.patch(`/rmm/policies/${p.id}`, { enabled }), enabled ? "Policy enabled" : "Policy disabled");
  };

  const duplicate = async (p: PolicyRow) => {
    setBusy(p.id);
    try {
      const res = await api.post<{ id: number }>(`/rmm/policies/${p.id}/duplicate`, {});
      toast("Policy duplicated");
      refresh();
      navigate(scope.to(`/policies/${res.id}`));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };

  const remove = async (p: PolicyRow) => {
    const children = rows.filter((r) => r.parent_id === p.id);
    if (children.length) {
      setBlocked({ policy: p, children });
      return;
    }
    const consequences = [
      p.assignments ? `It is removed from ${plural(p.assignments, "folder level")}${p.global ? `, including the policies for ${everyone}` : ""}.` : null,
      p.devices ? `${plural(p.devices, "device")} lose its settings and keep the other policies of their folders.` : null,
    ].filter(Boolean);
    const ok = await confirm({
      title: `Delete ${p.name}?`,
      message: (
        <div className="space-y-2">
          <p>The policy and its settings are deleted permanently.</p>
          {consequences.map((c) => <p key={c}>{c}</p>)}
        </div>
      ),
      confirmLabel: "Delete policy", danger: true,
    });
    if (!ok) return;
    setBusy(p.id);
    try {
      await api.del(`/rmm/policies/${p.id}`);
      toast("Policy deleted");
      refresh();
    } catch (e) {
      // 409: another policy started inheriting from this one since the list loaded.
      if (e instanceof ApiError && e.status === 409) setBlocked({ policy: p, children: [], message: e.message });
      else toast(errorMessage(e), "error");
      refresh();
    } finally {
      setBusy(null);
    }
  };

  const newButton = canWrite && <Button variant="primary" icon={Plus} onClick={() => setCreating({})}>New policy</Button>;

  return (
    <>
      <PageHeader
        icon={SlidersHorizontal}
        title="Policies"
        actions={newButton}
      />
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : rows.length === 0 ? (
        <div className="rounded-xl border border-ink-200 bg-white shadow-card">
          <EmptyState icon={SlidersHorizontal} title="No policies yet" action={newButton || undefined}>Create a policy to start monitoring and managing devices.</EmptyState>
        </div>
      ) : (
        <div className="space-y-4">
          {groups.map(({ cls, items }) => (
            <section key={cls} className="overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card">
              <header className="flex items-center justify-between gap-3 border-b border-ink-100 px-4 py-2.5">
                <h2 className="text-[13px] font-semibold tracking-wide text-ink-700 uppercase">{classPlural(cls)}</h2>
                <span className="text-[12.5px] text-ink-500">{plural(items.length, "policy", "policies")}</span>
              </header>
              <div className="overflow-x-auto">
                {/* Fixed column widths keep the columns of every device class lined up with each other. */}
                <table className="w-full table-fixed border-collapse text-left text-[13.5px] xl:min-w-[760px]">
                  <thead>
                    <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
                      <th className="px-4 py-2">Policy</th>
                      <th className="w-24 px-3 py-2 text-right"><span className="inline-flex items-center gap-1">Devices<HelpTip>Approved devices this policy applies to now.</HelpTip></span></th>
                      <th className="w-44 px-3 py-2 text-right max-md:hidden"><span className="inline-flex items-center gap-1">Assigned to<HelpTip>Folder levels that list this policy: {single ? "all devices or a folder" : "all clients, a client, or a folder"} on the Devices page.</HelpTip></span></th>
                      <th className="hidden w-36 px-3 py-2 xl:table-cell">Updated</th>
                      <th className="w-20 px-3 py-2 md:w-28">Enabled</th>
                      <th className="w-12 px-3 py-2" />
                    </tr>
                  </thead>
                  <tbody>
                    {items.map(({ row: p, depth }) => {
                      const href = scope.to(`/policies/${p.id}`);
                      const menu: MenuItem[] = [
                        { label: canWrite ? "Edit" : "View", icon: Pencil, onSelect: () => navigate(href) },
                        ...(canWrite ? [
                          { label: "New child policy", icon: GitBranch, onSelect: () => setCreating({ device_class: p.device_class, parent_id: p.id }) },
                          { label: "Duplicate", icon: Copy, onSelect: () => void duplicate(p) },
                          "separator" as const,
                          { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(p) },
                        ] : []),
                      ];
                      return (
                        <tr
                          key={p.id}
                          className="cursor-pointer border-b border-ink-100 last:border-0 hover:bg-ink-50"
                          onClick={(e) => {
                            if ((e.target as HTMLElement).closest("a,button,label,[role=menu],[role=dialog]")) return;
                            navigate(href);
                          }}
                        >
                          <td className="px-4 py-2.5">
                            <div className="flex items-start gap-2" style={{ paddingLeft: depth * 24 }}>
                              {depth > 0 && <CornerDownRight className="mt-0.5 size-4 shrink-0 text-ink-300" aria-hidden />}
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-2">
                                  <Link to={href} className={p.enabled ? "font-medium text-ink-900 hover:text-brand-700" : "font-medium text-ink-500 hover:text-brand-700"}>{p.name}</Link>
                                  {/* On phones the Assigned to column is hidden, so the global level shows as a badge instead. */}
                                  {p.global && <Badge tone="brand" className="md:hidden"><Globe2 className="size-3" />{single ? "All devices" : "All clients"}</Badge>}
                                  {p.children > 0 && <Badge>{plural(p.children, "child policy", "child policies")}</Badge>}
                                </div>
                                <p className="mt-0.5 max-w-xl truncate text-[12.5px] text-ink-500">
                                  {depth > 0 && p.parent_name && !p.description?.includes(p.parent_name) ? <>Inherits from {p.parent_name}{p.description ? " · " : ""}</> : null}
                                  {p.description}
                                </p>
                              </div>
                            </div>
                          </td>
                          <td className="px-3 py-2.5 text-right tabular-nums">
                            {p.devices ? <Link to={scope.to(`/devices?policy_id=${p.id}`)} className="text-brand-700 hover:underline">{p.devices}</Link> : <span className="text-ink-300">0</span>}
                          </td>
                          <td className="px-3 py-2.5 text-right tabular-nums max-md:hidden">
                            {p.global ? (
                              <span className="inline-flex items-center gap-1 font-medium text-brand-700">
                                <Globe2 className="size-3.5" />{single ? "All devices" : "All clients"}{p.assignments > 1 && <span className="font-normal text-ink-700"> + {plural(p.assignments - 1, "folder")}</span>}
                              </span>
                            ) : p.assignments ? plural(p.assignments, "folder") : <span className="text-amber-700">Not assigned</span>}
                          </td>
                          <td className="hidden px-3 py-2.5 whitespace-nowrap text-ink-600 xl:table-cell"><Tooltip content={fmtDateTime(p.updated_at)}><span>{timeAgo(p.updated_at)}</span></Tooltip></td>
                          <td className="px-3 py-2.5">
                            {canWrite
                              ? <Switch checked={p.enabled} disabled={busy === p.id} ariaLabel={`Policy ${p.name}`} onChange={(v) => void toggle(p, v)} />
                              : <Badge tone={p.enabled ? "green" : "gray"}>{p.enabled ? "Enabled" : "Disabled"}</Badge>}
                          </td>
                          <td className="px-3 py-2.5 text-right">
                            <RowMenu label={`Actions for ${p.name}`} items={menu} loading={busy === p.id} />
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          ))}
          <p className="px-1 text-[12.5px] text-ink-500">
            Policies apply through device folders: a device gets the policies of its folder and of every level above it{single ? "" : " (its client and all clients)"}. They combine setting by setting; where two set the same one, the deeper folder's wins.
            To assign one, open the folder tree on the <Link to="/devices" className="font-medium text-brand-700 hover:underline">Devices</Link> page and
            choose <span className="font-medium text-ink-700">Policies and settings…</span> in a folder&apos;s menu, or in the menu of{" "}
            {single ? "the top level" : <span className="font-medium text-ink-700">All clients</span>} for every device.
          </p>
        </div>
      )}

      <NewPolicyDialog open={creating !== null} onClose={() => setCreating(null)} rows={rows} preset={creating ?? {}} />
      <Modal
        open={!!blocked}
        onClose={() => setBlocked(null)}
        size="sm"
        title={`${blocked?.policy.name ?? "This policy"} cannot be deleted yet`}
        footer={<Button variant="primary" onClick={() => setBlocked(null)}>OK</Button>}
      >
        <div className="space-y-3 text-sm text-ink-700">
          <p>
            {blocked?.children.length
              ? `${plural(blocked.children.length, "policy inherits", "policies inherit")} from it, and deleting it would leave ${blocked.children.length === 1 ? "that policy" : "them"} without the settings ${blocked.children.length === 1 ? "it relies" : "they rely"} on.`
              : `The server refused: ${blocked?.message ?? "other policies inherit from this one"}.`}
          </p>
          {!!blocked?.children.length && (
            <ul className="space-y-1">
              {blocked.children.map((c) => (
                <li key={c.id}>
                  <Link to={scope.to(`/policies/${c.id}`)} className="font-medium text-brand-700 hover:underline" onClick={() => setBlocked(null)}>{c.name}</Link>
                </li>
              ))}
            </ul>
          )}
          <p>Open each child policy and change what it inherits from (or delete it), then delete this one.</p>
        </div>
      </Modal>
    </>
  );
}
