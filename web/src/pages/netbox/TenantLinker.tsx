// The control that ties a client to a NetBox tenant. Used by the client settings card and the "not linked" screen.
import { Link2, Plus } from "lucide-react";
import { useState } from "react";
import { Button, ErrorNote, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useUser } from "@/lib/scope";
import { TenantSelect, type RelationValue } from "./RelationSelect";
import { useLinkRefresh, useTenants } from "./registry";

type LinkResult = { linked: boolean; created: boolean; tenant: { id: number; name: string; slug: string; url: string } };

/** Removes the client's tenant mapping after a confirmation. Nothing changes in NetBox. */
export function useUnlink(clientId: number) {
  const { toast, confirm } = useFeedback();
  const refresh = useLinkRefresh();
  const [busy, setBusy] = useState(false);
  const unlink = async (tenantName?: string | null, clientName?: string | null) => {
    const ok = await confirm({
      title: `Unlink ${tenantName ? `tenant ${tenantName}` : "the NetBox tenant"}?`,
      message: `${clientName ?? "This client"} will no longer show NetBox records. Nothing is deleted or changed in NetBox, and you can link the tenant again at any time.`,
      confirmLabel: "Unlink",
      danger: true,
    });
    if (!ok) return false;
    setBusy(true);
    try {
      await api.del(`/clients/${clientId}/netbox/link`);
      toast("Tenant unlinked");
      refresh();
      return true;
    } catch (e) {
      toast(errorMessage(e), "error");
      return false;
    } finally {
      setBusy(false);
    }
  };
  return { unlink, busy };
}

/** Pick an unlinked tenant and link it, or create a tenant named after the client. */
export function TenantLinker({ clientId, clientName, onLinked }: { clientId: number; clientName?: string; onLinked?: () => void }) {
  const { toast, confirm } = useFeedback();
  const refresh = useLinkRefresh();
  const limited = !useUser().all_clients;
  const tenants = useTenants();
  const [tenant, setTenant] = useState<RelationValue | null>(null);
  const [busy, setBusy] = useState<"link" | "create" | null>(null);
  const [error, setError] = useState<unknown>(null);
  const unlinked = (tenants.data?.items ?? []).filter((t) => t.client_id === null);
  const sameName = clientName ? unlinked.find((t) => t.name.toLowerCase() === clientName.toLowerCase()) : undefined;

  const run = async (kind: "link" | "create") => {
    if (kind === "create") {
      const ok = await confirm({
        title: "Create a NetBox tenant?",
        message: sameName
          ? `NetBox already has an unlinked tenant named "${sameName.name}". It will be linked to this client instead of creating a second one.`
          : `A tenant named "${clientName ?? "this client"}" will be created in NetBox and linked to this client.`,
        confirmLabel: sameName ? "Link tenant" : "Create tenant",
      });
      if (!ok) return;
    }
    setBusy(kind);
    setError(null);
    try {
      const res = await api.post<LinkResult>(`/clients/${clientId}/netbox/link`, kind === "create" ? { create: true } : { tenant_id: tenant!.id });
      toast(res.created ? `Created and linked tenant ${res.tenant.name}` : `Linked to tenant ${res.tenant.name}`);
      setTenant(null);
      refresh();
      onLinked?.();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(null);
    }
  };

  const pickable = tenants.isLoading || unlinked.length > 0;
  return (
    <div className="space-y-3 text-left">
      {pickable && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <TenantSelect
              className="min-w-56 flex-1"
              value={tenant}
              onChange={setTenant}
              onlyUnlinked
              ariaLabel="NetBox tenant"
              placeholder={tenants.isLoading ? "Loading tenants…" : "Choose an unlinked tenant…"}
              disabled={tenants.isLoading}
            />
            <Button variant="primary" icon={Link2} disabled={!tenant} loading={busy === "link"} onClick={() => void run("link")}>Link</Button>
          </div>
          <div className="flex items-center gap-3 text-[12.5px] text-ink-500">
            <span className="h-px flex-1 bg-ink-200" />
            or
            <span className="h-px flex-1 bg-ink-200" />
          </div>
        </>
      )}
      <Button icon={Plus} className="w-full" loading={busy === "create"} onClick={() => void run("create")}>Create a new tenant for this client</Button>
      {limited && <p className="text-center text-[12.5px] text-ink-500">To link a tenant that already exists in NetBox, ask an administrator.</p>}
      <ErrorNote error={error ?? tenants.error} />
    </div>
  );
}
