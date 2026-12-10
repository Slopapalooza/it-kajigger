// Panels a detail page adds around the attributes: journal, change log, rack elevation, next available IPs.
import { useQuery } from "@tanstack/react-query";
import { History, NotebookPen, Plus, Trash2 } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { Markdown } from "@/components/markdown";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, Card, cx, EmptyState, ErrorNote, IconButton, Loading, Modal, Select, Spinner, Textarea, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { useCan, useNetBoxScope } from "@/lib/scope";
import { ChoiceBadge, DASH, isChoice } from "./cells";
import { ObjectForm } from "./ObjectForm";
import { humanize, nbBase, objectsPath, pagePath, useNbRefresh, type NbRecord, type RegistryEntry } from "./registry";

// ---------------------------------------------------------------- journal

const JOURNAL_KINDS = [
  { value: "info", label: "Info" }, { value: "success", label: "Success" }, { value: "warning", label: "Warning" }, { value: "danger", label: "Danger" },
];

export function Journal({ entry, record }: { entry: RegistryEntry; record: NbRecord }) {
  const { clientId } = useNetBoxScope();
  const canWrite = useCan("netbox.edit");
  const { toast, confirm } = useFeedback();
  const refresh = useNbRefresh();
  const path = objectsPath(clientId, "extras/journal-entries");
  const target = { assigned_object_type: entry.content_type, assigned_object_id: record.id };
  const entries = useQuery({
    queryKey: ["netbox-journal", path, target],
    queryFn: () => api.get<List<NbRecord>>(path, { ...target, limit: 100, ordering: "-created" }),
  });
  const [kind, setKind] = useState("info");
  const [comments, setComments] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const add = async (e: FormEvent) => {
    e.preventDefault();
    if (!comments.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await api.post(path, { ...target, kind, comments });
      setComments("");
      setKind("info");
      toast("Journal entry added");
      refresh();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const remove = async (j: NbRecord) => {
    if (!(await confirm({ title: "Delete this journal entry?", message: "The entry is deleted in NetBox. This cannot be undone.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await api.del(`${path}/${j.id}`);
      toast("Journal entry deleted");
      refresh();
    } catch (err) {
      toast(errorMessage(err), "error");
    }
  };

  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <div className="xl:col-span-2">
        <Card title="Journal" pad={false}>
          {entries.isLoading ? (
            <Loading />
          ) : entries.error ? (
            <div className="p-4"><ErrorNote error={entries.error} /></div>
          ) : entries.data!.items.length === 0 ? (
            <EmptyState icon={NotebookPen} title="No journal entries yet">
              Use the journal for dated notes about this record, such as maintenance work or changes made on site. Entries are stored in NetBox.
            </EmptyState>
          ) : (
            <ul className="divide-y divide-ink-100">
              {entries.data!.items.map((j) => (
                <li key={j.id} className="px-4 py-3">
                  <div className="mb-1.5 flex items-center gap-2 text-[12.5px] text-ink-500">
                    {isChoice(j.kind) && <ChoiceBadge choice={j.kind} />}
                    <span title={timeAgo(j.created)}>{fmtDateTime(j.created)}</span>
                    {j.created_by && typeof j.created_by === "object" && <span>· {j.created_by.display ?? j.created_by.username}</span>}
                    {canWrite && <span className="ml-auto"><IconButton size="sm" label="Delete entry" icon={Trash2} onClick={() => void remove(j)} /></span>}
                  </div>
                  <Markdown className="text-sm">{j.comments}</Markdown>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
      {canWrite && (
        <Card title="Add an entry">
          <form onSubmit={add} className="space-y-3">
            <Select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Kind">
              {JOURNAL_KINDS.map((k) => <option key={k.value} value={k.value}>{k.label}</option>)}
            </Select>
            <Textarea rows={5} value={comments} onChange={(e) => setComments(e.target.value)} placeholder="What happened? Markdown is supported." aria-label="Comments" />
            <ErrorNote error={error} />
            <Button variant="primary" type="submit" icon={Plus} loading={busy} disabled={!comments.trim()}>Add entry</Button>
          </form>
        </Card>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- change log

function show(v: unknown): string {
  if (v === null || v === undefined || v === "") return "—";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

/** Fields that differ between the data before and after a change. */
function diffRows(change: NbRecord): { field: string; before: unknown; after: unknown }[] {
  const pre = (change.prechange_data ?? {}) as Record<string, unknown>;
  const post = (change.postchange_data ?? {}) as Record<string, unknown>;
  const keys = [...new Set([...Object.keys(pre), ...Object.keys(post)])].filter((k) => k !== "last_updated" && k !== "created");
  return keys
    .filter((k) => JSON.stringify(pre[k] ?? null) !== JSON.stringify(post[k] ?? null))
    .filter((k) => !(isBlankish(pre[k]) && isBlankish(post[k])))
    .map((k) => ({ field: k, before: pre[k], after: post[k] }));
}

const isBlankish = (v: unknown) => v === null || v === undefined || v === "" || (Array.isArray(v) && v.length === 0) || (typeof v === "object" && v !== null && Object.keys(v).length === 0);

export function ChangeLog({ entry, record }: { entry: RegistryEntry; record: NbRecord }) {
  const { clientId } = useNetBoxScope();
  const list = useList<NbRecord>(objectsPath(clientId, "core/object-changes"), { changed_object_type: entry.content_type, changed_object_id: record.id }, { pageSize: 25 });
  const [open, setOpen] = useState<NbRecord | null>(null);
  const columns: Column<NbRecord>[] = [
    { key: "time", header: "Time", cell: (c) => <span className="whitespace-nowrap" title={timeAgo(c.time)}>{fmtDateTime(c.time)}</span> },
    { key: "action", header: "Action", cell: (c) => (isChoice(c.action) ? <ChoiceBadge choice={c.action} /> : DASH) },
    { key: "user_name", header: "User", cell: (c) => c.user_name || c.user?.display || DASH },
    {
      key: "summary", header: "Changed",
      cell: (c) => {
        const rows = diffRows(c);
        if (c.action?.value !== "update") return <span className="text-ink-500">{c.object_repr}</span>;
        if (!rows.length) return <span className="text-ink-400">No field changes</span>;
        return <span className="text-ink-700">{rows.slice(0, 4).map((r) => humanize(r.field)).join(", ")}{rows.length > 4 ? ` +${rows.length - 4}` : ""}</span>;
      },
    },
    { key: "message", header: "Message", wide: true, cell: (c) => c.message || DASH },
  ];
  const rows = open ? diffRows(open) : [];
  return (
    <>
      <DataTable
        columns={columns}
        list={list}
        dense
        hideSearch
        onRowClick={setOpen}
        empty={<EmptyState icon={History} title="No changes recorded">NetBox has no change log entries for this record.</EmptyState>}
      />
      <Modal
        open={!!open}
        onClose={() => setOpen(null)}
        size="lg"
        title={open ? `${open.action?.label ?? "Change"} by ${open.user_name || "unknown"}` : ""}
        description={open ? fmtDateTime(open.time) : undefined}
        footer={<Button onClick={() => setOpen(null)}>Close</Button>}
      >
        {rows.length === 0 ? (
          <p className="py-4 text-center text-sm text-ink-500">No field values changed.</p>
        ) : (
          <table className="w-full table-fixed text-left text-[13px]">
            <thead>
              <tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                <th className="w-1/4 py-1.5 pr-3">Field</th><th className="py-1.5 pr-3">Before</th><th className="py-1.5">After</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.field} className="border-b border-ink-100 align-top last:border-0">
                  <td className="py-1.5 pr-3 text-ink-600">{humanize(r.field)}</td>
                  <td className="py-1.5 pr-3 font-mono text-[12px] break-words text-red-700">{show(r.before)}</td>
                  <td className="py-1.5 font-mono text-[12px] break-words text-emerald-700">{show(r.after)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Modal>
    </>
  );
}

// ---------------------------------------------------------------- rack elevation

function ElevationFace({ clientId, rackId, face }: { clientId: number; rackId: number; face: "front" | "rear" }) {
  const [state, setState] = useState<"loading" | "ok" | "error">("loading");
  // The drawing is NetBox's own SVG, loaded as an image so nothing inside it can run or call out.
  const src = `/api/v1${nbBase(clientId)}/o/dcim/racks/${rackId}/elevation?face=${face}&render=svg&unit_width=260&unit_height=24&legend_width=34`;
  return (
    <figure className="min-w-0">
      <figcaption className="mb-2 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">{face === "front" ? "Front" : "Rear"}</figcaption>
      {state === "loading" && <div className="flex h-40 w-[294px] items-center justify-center"><Spinner /></div>}
      {state === "error" && <p className="w-[294px] rounded-md bg-ink-50 px-3 py-6 text-center text-[13px] text-ink-500">The {face} elevation could not be loaded.</p>}
      <img
        src={src}
        alt={`${face === "front" ? "Front" : "Rear"} elevation of the rack`}
        className={cx("max-w-full rounded border border-ink-200 bg-white", state !== "ok" && "hidden")}
        onLoad={() => setState("ok")}
        onError={() => setState("error")}
      />
    </figure>
  );
}

export function RackElevation({ record, ownerClientId }: { record: NbRecord; ownerClientId?: number }) {
  const { clientId } = useNetBoxScope();
  if (!clientId) {
    return (
      <Card title="Elevation">
        <p className="text-[13px] text-ink-600">
          The elevation is drawn in the client view.{" "}
          {ownerClientId
            ? <Link className="font-semibold text-brand-700 hover:underline" to={`/c/${ownerClientId}${pagePath("dcim/racks", record.id)}?tab=elevation`}>Open this rack for its client</Link>
            : "This rack's tenant is not linked to a client."}
        </p>
      </Card>
    );
  }
  return (
    <Card title="Elevation">
      <div className="flex flex-wrap gap-8">
        <ElevationFace clientId={clientId} rackId={record.id} face="front" />
        <ElevationFace clientId={clientId} rackId={record.id} face="rear" />
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------- available IPs

type FreeIp = { family: number; address: string; vrf: unknown };

export function AvailableIps({ record }: { record: NbRecord }) {
  const scope = useNetBoxScope();
  const { clientId } = scope;
  const canWrite = useCan("netbox.edit");
  const { toast } = useFeedback();
  const refresh = useNbRefresh();
  const path = `${objectsPath(clientId, "ipam/prefixes")}/${record.id}/available-ips`;
  const free = useQuery({
    queryKey: ["netbox-available", path],
    queryFn: () => api.get<List<FreeIp>>(path, { limit: 8 }),
    enabled: !!clientId,
  });
  const [busy, setBusy] = useState(false);
  const [last, setLast] = useState<NbRecord | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [addAddress, setAddAddress] = useState<string | null>(null);
  const defaults = useMemo(() => (addAddress ? { address: addAddress } : undefined), [addAddress]);

  if (!clientId) return null;
  const items = free.data?.items ?? [];
  const allocate = async () => {
    setBusy(true);
    setError(null);
    try {
      const ip = await api.post<NbRecord>(path, {});
      setLast(ip);
      toast(`Allocated ${ip.address}`);
      refresh();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card
      title="Next available IPs"
      help="Allocate creates the first free address as an IP address record in NetBox, under this client's tenant."
      actions={canWrite && items.length > 0 ? <Button size="sm" variant="primary" icon={Plus} loading={busy} onClick={() => void allocate()}>Allocate {items[0]!.address}</Button> : undefined}
    >
      {free.isLoading ? (
        <div className="flex justify-center py-4"><Spinner /></div>
      ) : free.error ? (
        <ErrorNote error={free.error} />
      ) : items.length === 0 ? (
        <p className="py-2 text-[13px] text-ink-500">This prefix has no free addresses.</p>
      ) : (
        <ul className="-my-1 divide-y divide-ink-100">
          {items.map((ip, i) => (
            <li key={ip.address} className="flex items-center gap-2 py-1.5">
              <span className="font-mono text-[13px] text-ink-900">{ip.address}</span>
              {i === 0 && <span className="rounded bg-emerald-50 px-1.5 py-0.5 text-[11px] font-medium text-emerald-700">next</span>}
              {canWrite && <button className="ml-auto text-[12.5px] font-medium text-brand-700 hover:underline" onClick={() => setAddAddress(ip.address)}>Add with details</button>}
            </li>
          ))}
        </ul>
      )}
      {last && (
        <p className="mt-3 rounded-md bg-emerald-50 px-3 py-2 text-[13px] text-emerald-800">
          Allocated{" "}
          <Link className="font-mono font-semibold underline-offset-2 hover:underline" to={scope.to(pagePath("ipam/ip-addresses", last.id))}>{last.address}</Link>.
          Open it to set a DNS name or assign it to an interface.
        </p>
      )}
      <ErrorNote className="mt-3" error={error} />
      <ObjectForm open={addAddress !== null} onClose={() => setAddAddress(null)} endpoint="ipam/ip-addresses" defaults={defaults} />
    </Card>
  );
}
