// Client settings: details, device folders and policies, device approval, the client's own IT folder, NetBox tenant, enrollment, and archiving.
// In single company mode the same page is "Company settings", without billing and archiving.
import { useQuery } from "@tanstack/react-query";
import { Archive, Building2, Download, FolderTree, RotateCcw, Settings } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router";
import { FormFields } from "@/components/form";
import { Badge, Button, Card, EmptyState, ErrorNote, Loading, PageHeader, Spinner, Switch, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCan, useCanEdit, useCanWrite, useInvalidate, useIsAdmin, useMode, useScope, type Client } from "@/lib/scope";
import { ClientBillingCard } from "@/pages/billing/ClientBillingCard";
import { clientFields } from "@/pages/Clients";
import { ClientNetBoxCard } from "@/pages/netbox/ClientNetBoxCard";
import { FolderIndex, PolicyListEditor, REPLACE_HINT, useFolders } from "@/pages/rmm/folders";
import { useAddDevice } from "@/pages/rmm/AddDevice";
import { isJsonEqual, Segmented, useUnsavedGuard } from "./shared";
import { ClientItFolderCard } from "./admin/ItFolder";

// Device approval is on the Devices card, and the hourly rate is edited on the Billing card.
const detailFields = clientFields.filter((f) => f.name !== "device_approval" && f.name !== "hourly_rate");
// Single company mode: no tax ID (it matches clients to accounting customers) and no billing in the section name.
const singleFields = detailFields.filter((f) => f.name !== "tax_id").map((f) => (f.section === "Service and billing" ? { ...f, section: "Service" } : f));

function pick(c: Record<string, any>): Record<string, any> {
  const out: Record<string, any> = {};
  for (const f of detailFields) out[f.name] = c[f.name] ?? (f.type === "tags" ? [] : f.type === "number" ? null : "");
  return out;
}

function DetailsCard({ client, canWrite, onSaved }: { client: Client; canWrite: boolean; onSaved: () => void }) {
  const { single } = useMode(); // the tax ID only matches clients to accounting customers
  const { toast } = useFeedback();
  const [values, setValues] = useState<Record<string, any>>(() => pick(client));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [loaded, setLoaded] = useState(client);
  // Refresh the form when the saved record changes (after a save, or an edit made elsewhere) unless edits are in progress.
  const dirty = !isJsonEqual(values, pick(loaded));
  useEffect(() => {
    if (!dirty && !isJsonEqual(pick(client), pick(loaded))) {
      setValues(pick(client));
      setLoaded(client);
    }
  }, [client]); // eslint-disable-line react-hooks/exhaustive-deps
  useUnsavedGuard(dirty && canWrite);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const row = await api.patch<Client>(`/clients/${client.id}`, values);
      setLoaded(row);
      setValues(pick(row));
      toast("Client saved");
      onSaved();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Details">
      <form onSubmit={submit} className="space-y-3.5">
        <fieldset disabled={!canWrite}>
          <FormFields fields={single ? singleFields : detailFields} values={values} set={(name, v) => setValues((cur) => ({ ...cur, [name]: v }))} />
        </fieldset>
        <ErrorNote error={error} />
        {canWrite && (
          <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
            {dirty && <Button onClick={() => { setValues(pick(loaded)); setError(null); }}>Discard</Button>}
            <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save details</Button>
          </div>
        )}
      </form>
    </Card>
  );
}

/** The client's root level (its ordered policies) and the default folder structure. */
function ClientFoldersCard({ clientId, canWrite }: { clientId: number; canWrite: boolean }) {
  const scope = useScope();
  const { single } = useMode();
  const invalidate = useInvalidate();
  const isAdmin = useIsAdmin();
  const { toast, confirm } = useFeedback();
  const list = useFolders(clientId);
  const folders = useMemo(() => new FolderIndex(list.data?.items ?? []), [list.data]);
  const root = folders.root(clientId);
  const [ids, setIds] = useState<number[] | null>(null);
  const [replace, setReplace] = useState<boolean | null>(null);
  const [busy, setBusy] = useState(false);
  const current = root?.policies.map((p: { id: number }) => p.id) ?? [];
  const value = ids ?? current;
  const repl = replace ?? root?.replace_inherited ?? false;
  const dirty = JSON.stringify(value) !== JSON.stringify(current) || repl !== (root?.replace_inherited ?? false);
  const save = async () => {
    if (!root) return;
    setBusy(true);
    try {
      await api.patch(`/rmm/device-folders/${root.id}`, { policy_ids: value, replace_inherited: repl });
      toast("Client policies saved");
      setIds(null); setReplace(null);
      invalidate("rmm-", "list");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  const applyTemplate = async () => {
    const ok = await confirm({
      title: "Apply the default folders?",
      message: "Adds the folders of the default structure (Settings › Device folders) that this client does not have yet, and moves devices that sit in the client's root into the folder their class belongs in. Existing folders are left alone.",
      confirmLabel: "Apply",
    });
    if (!ok) return;
    try {
      const res = await api.post<{ folders_created: number; devices_placed: number }>("/rmm/folder-template/apply", { client_ids: [clientId], place_devices: true });
      toast(`${plural(res.folders_created, "folder")} created, ${plural(res.devices_placed, "device")} placed`);
      invalidate("rmm-", "list");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const subfolders = Math.max(0, folders.flat(clientId).length - 1);
  return (
    <Card
      title={single ? "Policies" : "Client policies"}
      help={`These policies apply to every device of this ${single ? "company" : "client"}. Where settings differ, they win over the policies for ${single ? "all devices" : "all clients"}, and the policies of a device's own folder win over them.`}
      actions={<Link to={scope.forClient(clientId, "/devices")} className="text-[13px] font-medium text-brand-700 hover:underline">Open the folder tree</Link>}
    >
      {list.error ? <ErrorNote error={list.error} /> : list.isLoading ? <Loading /> : !root ? <p className="text-[13px] text-ink-500">This client has no folders yet.</p> : (
        <div className="space-y-4">
          <PolicyListEditor value={value} onChange={setIds} disabled={!canWrite} />
          <div className="space-y-1">
            <Switch checked={repl} disabled={!canWrite} onChange={setReplace} label={single ? "Replace the policies for all devices" : "Replace the policies for all clients"} />
            <p className="pl-11 text-[12.5px] text-ink-500">{REPLACE_HINT}</p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {canWrite && <Button variant="primary" loading={busy} disabled={!dirty} onClick={() => void save()}>Save</Button>}
            {dirty && <Button variant="ghost" onClick={() => { setIds(null); setReplace(null); }}>Discard</Button>}
            {isAdmin && (
              <span className="ml-auto inline-flex items-center gap-2">
                <span className="text-[12.5px] text-ink-500">{subfolders ? plural(subfolders, "folder") : "No folders"}</span>
                <Button icon={FolderTree} onClick={() => void applyTemplate()}>Apply default folders</Button>
              </span>
            )}
          </div>
        </div>
      )}
    </Card>
  );
}

function DevicesCard({ client, canWrite, onSaved }: { client: Client; canWrite: boolean; onSaved: () => void }) {
  const scope = useScope();
  const addDevice = useAddDevice();
  const canAdd = useCanEdit("devices.manage");
  // Enrollment tokens are retiring: deployment IDs replaced them (Add device). Ones that still work are listed here.
  const tokens = useQuery({
    queryKey: ["list", "/rmm/enrollment-tokens", { client_id: client.id }],
    queryFn: () => api.get<List<{ active: boolean }>>("/rmm/enrollment-tokens", { client_id: client.id }),
    enabled: canAdd,
  });
  const activeTokens = tokens.data?.items.filter((t) => t.active).length ?? 0;
  const { toast } = useFeedback();
  const [busy, setBusy] = useState(false);
  const change = async (mode: "automatic" | "manual") => {
    if (mode === client.device_approval) return;
    setBusy(true);
    try {
      await api.patch(`/clients/${client.id}`, { device_approval: mode });
      toast(mode === "manual" ? "New devices now wait for approval" : "New devices are now approved automatically");
      onSaved();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card
      title="Devices"
      actions={canAdd ? <Button size="sm" icon={Download} onClick={addDevice}>Add device</Button> : undefined}
    >
      <p className="text-[13px] text-ink-600">
        {client.device_count ? `${plural(client.device_count, "device")} enrolled, ${client.devices_online} online.` : "No devices are enrolled yet."}
      </p>
      <div className="mt-3.5 border-t border-ink-100 pt-3.5">
        <div className="mb-1.5 text-[13px] font-medium text-ink-700">New devices</div>
        <div className="flex flex-wrap items-center gap-3">
          <Segmented<"automatic" | "manual">
            label="Device approval mode"
            value={client.device_approval}
            disabled={!canWrite || busy}
            onChange={(v) => void change(v)}
            options={[{ value: "automatic", label: "Approve automatically", tone: "green" }, { value: "manual", label: "Require approval", tone: "yellow" }]}
          />
          {busy && <Spinner className="size-4" />}
        </div>
        <p className="mt-2 text-[12.5px] text-ink-500">
          {client.device_approval === "manual"
            ? "A newly installed agent stays dormant until a technician approves the device."
            : "Anyone with this client's install command can add a device."}
        </p>
        <NewClientApprovalDefault />
        {activeTokens > 0 && (
          <p className="mt-2 text-[12.5px] text-ink-500">
            {activeTokens === 1 ? "1 enrollment token" : `${activeTokens} enrollment tokens`} from older install commands still {activeTokens === 1 ? "works" : "work"} for this client.{" "}
            <Link to={scope.forClient(client.id, "/admin/installers")} className="font-medium text-brand-700 hover:underline">Review</Link>
          </p>
        )}
      </div>
    </Card>
  );
}

/** The device approval new clients start with (setting client_defaults), for administrators. */
function NewClientApprovalDefault() {
  const isAdmin = useIsAdmin();
  const writable = useCanWrite();
  const { toast } = useFeedback();
  const setting = useQuery({
    queryKey: ["settings", "client_defaults"],
    queryFn: () => api.get<{ device_approval?: "automatic" | "manual" }>("/settings/client_defaults"),
    enabled: isAdmin,
  });
  const invalidate = useInvalidate();
  const [busy, setBusy] = useState(false);
  if (!isAdmin || !setting.data) return null;
  const value = setting.data.device_approval === "automatic" ? "automatic" : "manual";
  const change = async (mode: "automatic" | "manual") => {
    if (mode === value) return;
    setBusy(true);
    try {
      await api.put("/settings/client_defaults", { ...setting.data, device_approval: mode });
      invalidate("client_defaults");
      toast(mode === "manual" ? "New clients will require device approval" : "New clients will approve devices automatically");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="mt-3 flex flex-wrap items-center gap-2 text-[12.5px] text-ink-500">
      <span>New clients start with:</span>
      <Segmented<"automatic" | "manual">
        label="Device approval for new clients"
        value={value}
        disabled={!writable || busy}
        onChange={(v) => void change(v)}
        options={[{ value: "automatic", label: "Approve automatically", tone: "green" }, { value: "manual", label: "Require approval", tone: "yellow" }]}
      />
    </div>
  );
}

export default function ClientSettings() {
  const scope = useScope();
  const { single } = useMode();
  const navigate = useNavigate();
  // Each card is gated by the permission the server checks for its writes.
  const writable = useCanWrite();
  const canWrite = useCan("clients.edit") && writable;
  const canPolicies = useCan("automation.edit") && writable;
  const canBilling = useCan("billing.edit") && canWrite;
  const canExport = useCanEdit("clients.export");
  const isAdmin = useIsAdmin();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const id = scope.clientId;
  const { data: client, error, isLoading } = useQuery({ queryKey: ["client", id], queryFn: () => api.get<Client>(`/clients/${id}`), enabled: !!id, staleTime: 30_000 });

  if (!id) {
    return (
      <>
        <PageHeader icon={Settings} title="Client settings" />
        <div className="rounded-xl border border-ink-200 bg-white shadow-card">
          <EmptyState icon={Building2} title="Pick a client first" action={<Link to="/clients"><Button variant="primary">Go to clients</Button></Link>}>
            Choose a client from the switcher at the top of the page.
          </EmptyState>
        </div>
      </>
    );
  }
  if (noPage(error, client)) return <ErrorNote error={error} />;
  if (isLoading || !client) return <Loading />;

  const refresh = () => invalidate("client", "list", "dashboard", "nav-counts");
  const archive = async () => {
    if (!(await confirm({
      title: `Archive ${client.name}?`,
      message: (
        <div className="space-y-2">
          <p>The client disappears from lists, the client switcher, and dashboards. Its tickets, documentation, and devices are kept; nothing is deleted.</p>
          <p>You can restore it later from the client list by showing archived clients.</p>
        </div>
      ),
      confirmLabel: "Archive client", danger: true,
    }))) return;
    try {
      await api.del(`/clients/${client.id}`);
      toast(`${client.name} archived`);
      refresh();
      navigate("/clients");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const restore = async () => {
    try {
      await api.post(`/clients/${client.id}/restore`);
      toast(`${client.name} restored`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  return (
    <>
      <PageHeader
        icon={Settings}
        title={single ? "Company settings" : "Client settings"}
        subtitle={<><span>{client.name}</span>{client.archived_at && <Badge tone="yellow">Archived</Badge>}</>}
      />
      {client.archived_at && (
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-[13px] text-amber-900">
          <span>This client is archived and hidden from lists.</span>
          {canWrite && <Button size="sm" icon={RotateCcw} onClick={restore}>Restore client</Button>}
        </div>
      )}
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="min-w-0 space-y-4">
          <DetailsCard key={client.id} client={client} canWrite={canWrite} onSaved={refresh} />
          <ClientFoldersCard clientId={client.id} canWrite={canPolicies} />
        </div>
        <div className="min-w-0 space-y-4">
          {!single && <ClientBillingCard key={client.id} client={client} canWrite={canBilling} onSaved={refresh} />}
          <DevicesCard client={client} canWrite={canWrite} onSaved={refresh} />
          {/* Single company mode has one folder setting, under Administration › Settings › IT folder. */}
          {isAdmin && !single && <ClientItFolderCard key={`it-folder-${client.id}`} clientId={client.id} />}
          <ClientNetBoxCard clientId={client.id} />
        </div>
      </div>
      {canWrite && !client.archived_at && !single && (
        <section className="mt-4 rounded-xl border border-red-200 bg-white shadow-card">
          <header className="border-b border-red-100 px-4 py-2.5"><h3 className="text-[13px] font-semibold tracking-wide text-red-700 uppercase">Danger zone</h3></header>
          <div className="flex flex-wrap items-center justify-between gap-4 p-4">
            <div className="max-w-2xl">
              <div className="text-sm font-medium text-ink-900">Archive this client</div>
              <p className="mt-0.5 text-[13px] text-ink-500">
                Hides the client and its records without deleting anything. You can restore it later.
                {canExport && <> Moving to another provider? <Link to={scope.to("/client-export")} className="text-brand-700 hover:underline">Make a client export</Link> first.</>}
              </p>
            </div>
            <Button variant="danger" icon={Archive} onClick={archive}>Archive client</Button>
          </div>
        </section>
      )}
    </>
  );
}
