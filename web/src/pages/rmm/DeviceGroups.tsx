// Device groups: the saved device searches. List, open, rename, share, trim filters, and delete them; new groups are
// saved from the device list's filters.
import { useQueries } from "@tanstack/react-query";
import { Bookmark, Monitor, Pencil, Trash2 } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { DataTable, type Column } from "@/components/table";
import { Badge, Button, Checkbox, EmptyState, ErrorNote, Field, HelpTip, Input, Modal, PageHeader, Textarea, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCan, useInvalidate, useIsAdmin, useScope, useUser } from "@/lib/scope";
import { filterLabel, groupFilters, type DeviceGroup } from "./deviceFilters";
import { useAll, useLocalList } from "./lists";
import { Ago, dash, FilterChip } from "./parts";
import { usePolicies } from "./PatchRules";
import type { Device } from "./types";

/** The device list showing a group's devices. */
export function groupHref(base: (p: string) => string, g: Pick<DeviceGroup, "filters">): string {
  const qs = new URLSearchParams(groupFilters(g)).toString();
  return base("/devices") + (qs ? `?${qs}` : "");
}

function EditGroupDialog({ group, onClose }: { group: DeviceGroup | null; onClose: () => void }) {
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const policies = usePolicies();
  const me = useUser();
  const isAdmin = useIsAdmin();
  // Only the technician who saved a group (or an administrator) changes who sees it; the server checks the same.
  const canShare = !!group && (isAdmin || group.created_by === null || group.created_by === me.id);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [shared, setShared] = useState(true);
  const [filters, setFilters] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!group) return;
    setName(group.name);
    setDescription(group.description ?? "");
    setShared(group.shared);
    setFilters(groupFilters(group));
    setError(null);
  }, [group]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!group) return;
    setBusy(true);
    setError(null);
    try {
      await api.patch(`/rmm/groups/${group.id}`, { name: name.trim(), description: description.trim() || null, shared, filters });
      toast("Group saved");
      invalidate("rmm-groups", "list");
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const entries = Object.entries(filters);
  return (
    <Modal
      open={!!group}
      onClose={onClose}
      size="sm"
      title="Edit group"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="edit-group-form" loading={busy} disabled={!name.trim() || entries.length === 0}>Save</Button>
        </>
      }
    >
      <form id="edit-group-form" onSubmit={submit} className="space-y-3.5">
        <Field label="Name" required><Input required autoFocus value={name} maxLength={200} onChange={(e) => setName(e.target.value)} /></Field>
        <Field label="Description"><Textarea rows={2} value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
        <Checkbox checked={shared} onChange={setShared} disabled={!canShare} label="Share with all technicians" />
        <div>
          <div className="mb-1 text-[13px] font-medium text-ink-700">Filters</div>
          <div className="flex flex-wrap gap-1.5">
            {entries.map(([k, v]) => (
              <FilterChip
                key={k}
                label={filterLabel(k, v, { policies: policies.data?.items })}
                onRemove={() => setFilters((f) => Object.fromEntries(Object.entries(f).filter(([key]) => key !== k)))}
              />
            ))}
          </div>
          <p className="mt-1.5 text-xs text-ink-500">
            {entries.length === 0 ? "A group needs at least one filter." : "To add filters, open the group on the device list and save it as a new group."}
          </p>
        </div>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

export default function DeviceGroups() {
  const scope = useScope();
  const me = useUser();
  const canManage = useCan("devices.manage");
  const isAdmin = useIsAdmin();
  // The server lets a technician limited to some clients change only their own groups and personal ones: a shared group
  // someone else made spans clients (it can pick agent rollout pilots).
  const mayChange = (g: DeviceGroup) => canManage && (isAdmin || me.all_clients || !g.shared || g.created_by === me.id);
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const all = useAll<DeviceGroup>("rmm-groups", "/rmm/groups", {}, { limit: 1000 });
  const policies = usePolicies();
  const list = useLocalList(all, {
    text: (g) => `${g.name} ${g.description ?? ""} ${g.created_by_name ?? ""}`,
    sort: "name",
  });
  const [editing, setEditing] = useState<DeviceGroup | null>(null);

  // How many devices each group matches right now (within the selected client).
  const counts = useQueries({
    queries: list.rows.map((g) => ({
      queryKey: ["list", "/rmm/devices", "group-count", g.id, scope.query],
      queryFn: () => api.get<List<Device>>("/rmm/devices", { ...scope.query, group_id: g.id, limit: 1 }),
      staleTime: 30_000,
    })),
  });
  const countOf = new Map(list.rows.map((g, i) => [g.id, counts[i]?.data?.total]));

  const remove = async (g: DeviceGroup) => {
    if (!(await confirm({ title: `Delete the group "${g.name}"?`, message: "Only the saved search is deleted. Devices are not affected.", confirmLabel: "Delete group", danger: true }))) return;
    try {
      await api.del(`/rmm/groups/${g.id}`);
      toast("Group deleted");
      invalidate("rmm-groups");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const columns: Column<DeviceGroup>[] = [
    {
      key: "name", header: "Group", sort: true,
      cell: (g) => (
        <div className="max-w-md min-w-48">
          <Link to={groupHref(scope.to, g)} className="font-medium text-ink-900 hover:text-brand-700">{g.name}</Link>
          {g.description && <div className="text-[12.5px] text-ink-500">{g.description}</div>}
        </div>
      ),
    },
    {
      key: "filters", header: "Filters",
      cell: (g) => (
        <span className="inline-flex max-w-xl flex-wrap gap-1">
          {Object.entries(groupFilters(g)).map(([k, v]) => <Badge key={k}>{filterLabel(k, v, { policies: policies.data?.items, groups: all.data })}</Badge>)}
        </span>
      ),
    },
    {
      key: "devices", header: "Devices", className: "text-right",
      cell: (g) => {
        const n = countOf.get(g.id);
        return n === undefined ? dash : <Link to={groupHref(scope.to, g)} className="font-medium tabular-nums hover:underline">{n}</Link>;
      },
    },
    {
      key: "shared", header: "Visible to",
      cell: (g) => (g.shared
        ? <span className="whitespace-nowrap text-ink-700">All technicians</span>
        : <span className="whitespace-nowrap text-ink-700">{g.created_by === me.id ? "Only you" : `Only ${g.created_by_name ?? "its creator"}`}</span>),
    },
    {
      key: "updated_at", header: "Saved", sort: true, className: "hidden xl:table-cell",
      cell: (g) => <span className="whitespace-nowrap text-ink-600"><Ago ts={g.updated_at} />{g.created_by_name ? ` by ${g.created_by_name}` : ""}</span>,
    },
    {
      key: "actions", header: "", className: "w-28 text-right",
      cell: (g) => (
        <div className="flex justify-end gap-0.5" onClick={(e) => e.stopPropagation()}>
          <Link to={groupHref(scope.to, g)}><Button variant="ghost" size="sm" icon={Monitor} aria-label={`Show the devices in ${g.name}`} /></Link>
          {mayChange(g) && <Button variant="ghost" size="sm" icon={Pencil} aria-label={`Edit ${g.name}`} onClick={() => setEditing(g)} />}
          {mayChange(g) && <Button variant="ghost" size="sm" icon={Trash2} aria-label={`Delete ${g.name}`} onClick={() => void remove(g)} />}
        </div>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        icon={Bookmark}
        title={<span className="inline-flex items-center gap-1.5">Device groups<HelpTip side="bottom">Saved searches of the device list. A group always shows the devices that match right now, and applies no policies; folders do that.</HelpTip></span>}
        subtitle={<><span className="tabular-nums">{plural(all.data?.length ?? 0, "group")}</span><ScopeNote /></>}
        actions={<Link to={scope.to("/devices")}><Button icon={Monitor}>Devices</Button></Link>}
      />
      {all.error ? <ErrorNote error={all.error} /> : (
        <DataTable
          columns={columns}
          list={list}
          onRowClick={canManage ? (g) => { if (mayChange(g)) setEditing(g); } : undefined}
          searchPlaceholder="Search groups…"
          empty={
            <EmptyState
              icon={Bookmark}
              title={list.q ? "No groups match" : "No device groups yet"}
              action={!list.q && <Link to={scope.to("/devices")}><Button variant="primary" icon={Monitor}>Open devices</Button></Link>}
            >
              {list.q || !canManage ? null : "Filter the device list, then choose Groups › Save current filters as group."}
            </EmptyState>
          }
        />
      )}
      <EditGroupDialog group={editing} onClose={() => setEditing(null)} />
    </>
  );
}
