// Enrollment tokens, retiring: install commands use the deployment IDs of clients and folders now (Add device). Agents
// installed with a token switch to their client's deployment ID when they connect after updating, and tokens still work
// until they are revoked. This page lists them so they can be revoked; nothing links here but the client settings.
import { useQuery } from "@tanstack/react-query";
import { Ban, Download, Info, KeyRound } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, Checkbox, EmptyState, ErrorNote, Loading, PageHeader, Tooltip, useFeedback, type Tone } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDate, fmtDateTime, timeAgo } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope } from "@/lib/scope";
import { useAddDevice } from "@/pages/rmm/AddDevice";

type Token = {
  id: number; name: string | null; token_prefix: string; client_id: number; client_name: string | null; device_role: "auto" | "workstation" | "server";
  folder_id: number | null; folder_name: string | null; expires_at: string | null; max_uses: number | null; uses: number; revoked_at: string | null;
  active: boolean; created_at: string; created_by_name: string | null;
};

const ROLE_LABEL: Record<string, string> = { auto: "Detect automatically", workstation: "Workstation", server: "Server" };

function tokenStatus(t: Token): { label: string; tone: Tone } {
  if (t.revoked_at) return { label: "Revoked", tone: "gray" };
  if (t.expires_at && new Date(t.expires_at).getTime() <= Date.now()) return { label: "Expired", tone: "gray" };
  if (t.max_uses !== null && t.uses >= t.max_uses) return { label: "Used up", tone: "gray" };
  return { label: "Active", tone: "green" };
}

export default function Installers() {
  const scope = useScope();
  const canWrite = useCanEdit("devices.manage");
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const [showInactive, setShowInactive] = useState(false);
  const tokens = useQuery({
    queryKey: ["list", "/rmm/enrollment-tokens", scope.query],
    queryFn: () => api.get<List<Token>>("/rmm/enrollment-tokens", scope.query),
  });

  const all = tokens.data?.items ?? [];
  const rows = useMemo(() => (showInactive ? all : all.filter((t) => tokenStatus(t).label === "Active")), [all, showInactive]);
  const inactiveCount = all.length - all.filter((t) => tokenStatus(t).label === "Active").length;

  const revoke = async (t: Token) => {
    if (!(await confirm({
      title: "Revoke this token?",
      message: `Install commands that use ${t.name ? `"${t.name}"` : `the token starting ${t.token_prefix}`} stop working at once. Devices that are already enrolled are not affected.`,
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

  const addDevice = useAddDevice();

  return (
    <>
      <PageHeader
        icon={KeyRound}
        title="Enrollment tokens"
        subtitle={<ScopeNote />}
        actions={canWrite ? <Button variant="primary" icon={Download} onClick={addDevice}>Add device</Button> : undefined}
      />
      <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-ink-200 bg-ink-50 px-3 py-2.5 text-[13px] text-ink-700">
        <Info className="mt-0.5 size-4 shrink-0 text-ink-500" />
        <span>
          Install commands no longer use tokens: Add device gives each client and folder a deployment ID that never changes. Agents installed
          with a token move to their client's deployment ID once they update and connect, and a token keeps working until you revoke it.
          Revoke the ones nobody needs.
        </span>
      </div>
      <Card
        title="Enrollment tokens"
        pad={false}
        className="mb-4"
        actions={inactiveCount > 0 || showInactive ? <Checkbox checked={showInactive} onChange={setShowInactive} label={`Show revoked, expired, and used up (${inactiveCount})`} /> : undefined}
      >
        {tokens.error ? <div className="p-4"><ErrorNote error={tokens.error} /></div> : tokens.isLoading ? <Loading /> : rows.length === 0 ? (
          <EmptyState icon={KeyRound} title={all.length ? "No active tokens" : "No enrollment tokens"}>
            {all.length ? "Every token is revoked, expired, or used up." : "Use Add device to install the agent."}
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

    </>
  );
}
