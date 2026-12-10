// RMM › Ghost Shell workspaces: every open workspace across clients, recent ones, and (for administrators) the kill switches.
import { useQuery } from "@tanstack/react-query";
import { Ghost } from "lucide-react";
import { Link } from "react-router";
import { Badge, Button, Card, ErrorNote, HelpTip, Loading, PageHeader, Switch, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useInvalidate, useIsAdmin, useScope } from "@/lib/scope";
import { Ago } from "../parts";
import { fmtLeft, type Workspace } from "./api";

function useWorkspaces(state: "open" | "recent", clientId: number | null) {
  return useQuery({
    queryKey: ["ghost-workspaces", state, clientId ?? 0],
    queryFn: () => api.get<List<Workspace>>("/rmm/ghost", { state, client_id: clientId ?? undefined, limit: state === "recent" ? 50 : 200 }),
    refetchInterval: 10_000,
  });
}

function profile(w: Workspace) {
  const parts = ["Host tools"];
  if (w.terminal) parts.push("terminal");
  return parts.join(" + ");
}

export default function GhostWorkspaces() {
  const scope = useScope();
  const isAdmin = useIsAdmin();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const open = useWorkspaces("open", scope.clientId ?? null);
  const recent = useWorkspaces("recent", scope.clientId ?? null);
  const switches = useQuery({ queryKey: ["ghost-settings"], queryFn: () => api.get<{ host_tools: boolean; terminal: boolean }>("/rmm/ghost/settings") });

  const revoke = async (w: Workspace) => {
    if (!(await confirm({ title: `Revoke ${w.technician}'s workspace on ${w.device_name}?`, message: "The grant on the device ends at once and any terminal stops. The technician sees that an administrator revoked it.", confirmLabel: "Revoke", danger: true }))) return;
    try {
      await api.post(`/rmm/ghost/${w.id}/revoke`, {});
      toast("Workspace revoked");
      invalidate("ghost-workspaces");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const setSwitch = async (key: "host_tools" | "terminal", value: boolean) => {
    const next = { ...(switches.data ?? { host_tools: true, terminal: true }), [key]: value };
    if (!value && !(await confirm({
      title: key === "host_tools" ? "Turn Ghost Shell off for every client?" : "Turn the Ghost Shell terminal off for every client?",
      message: key === "host_tools" ? "Every open workspace closes now, and none can be opened until this is on again." : "Every open terminal stops now. Panels keep working.",
      confirmLabel: "Turn off", danger: true,
    }))) return;
    try {
      await api.put("/rmm/ghost/settings", next);
      invalidate("ghost-settings", "ghost-workspaces", "ghost-eligibility");
      toast(value ? "Turned on" : "Turned off");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  return (
    <div>
      <PageHeader icon={Ghost} title="Ghost Shell workspaces" />
      <div className="mb-4 grid items-start gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
      <Card title="Open now" pad={false} actions={<Badge>{open.data?.total ?? 0}</Badge>}>
        {open.isLoading ? <Loading /> : open.error ? <ErrorNote error={open.error} className="m-3" /> : !open.data?.items.length ? (
          <p className="px-4 py-5 text-center text-[13px] text-ink-500">No workspace is open.</p>
        ) : (
          <WorkspaceTable rows={open.data.items} actions={(w) => (
            <span className="inline-flex gap-1.5">
              {w.is_mine && <Link to={scope.forClient(w.client_id, `/devices/${w.device_id}/ghost`)}><Button size="sm">Open</Button></Link>}
              {isAdmin && <Button size="sm" className="border-red-200 text-red-800 hover:bg-red-50" onClick={() => void revoke(w)}>Revoke</Button>}
            </span>
          )} live />
        )}
      </Card>
        <Card title="Kill switches" actions={<span className="text-[12px] text-ink-400">all clients</span>}>
          {switches.error ? <ErrorNote error={switches.error} /> : (
            <div className="space-y-3 text-[13px]">
              <div className="flex items-center justify-between gap-3">
                <span><b className="font-medium">Ghost Shell</b><br /><span className="text-ink-500">Off closes every workspace and blocks new ones.</span></span>
                <Switch checked={!!switches.data?.host_tools} disabled={!isAdmin || !switches.data} onChange={(v) => void setSwitch("host_tools", v)} />
              </div>
              <div className="flex items-center justify-between gap-3">
                <span><b className="font-medium">Terminal</b><br /><span className="text-ink-500">Off stops every terminal; the panels keep working.</span></span>
                <Switch checked={!!switches.data?.terminal} disabled={!isAdmin || !switches.data} onChange={(v) => void setSwitch("terminal", v)} />
              </div>
              {!isAdmin && <p className="text-xs text-ink-500">Only administrators change these.</p>}
              <p className="text-xs text-ink-500">Other Ghost Shell settings are per policy, under <Link to="/policies" className="font-medium text-brand-700 hover:underline">Policies</Link>.</p>
            </div>
          )}
        </Card>
      </div>
      <Card title="Recent workspaces" pad={false}>
        {recent.isLoading ? <Loading /> : recent.error ? <ErrorNote error={recent.error} className="m-3" /> : !recent.data?.items.length ? (
          <p className="px-4 py-5 text-center text-[13px] text-ink-500">No workspaces yet.</p>
        ) : (
          <WorkspaceTable rows={recent.data.items} />
        )}
      </Card>
    </div>
  );
}

function WorkspaceTable({ rows, actions, live }: { rows: Workspace[]; actions?: (w: Workspace) => React.ReactNode; live?: boolean }) {
  const scope = useScope();
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-[13px]">
        <thead className="border-b border-ink-100 bg-ink-50/60 text-left text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
          <tr>
            <th className="px-3 py-2">Technician</th><th className="px-3 py-2">Device</th>
            <th className="px-3 py-2"><span className="inline-flex items-center gap-1">Access<HelpTip>Host tools are the Events, Services, Printers and Processes panels the policy allows; the terminal is a shell running as SYSTEM.</HelpTip></span></th>
            <th className="px-3 py-2">Ticket</th><th className="px-3 py-2">Opened</th><th className="px-3 py-2">State</th>{actions && <th />}
          </tr>
        </thead>
        <tbody>
          {rows.map((w) => {
            const closed = !!w.closed_at;
            const tone = closed ? "gray" : w.state === "ready" && w.online ? "green" : "yellow";
            const label = closed ? (w.close_reason?.startsWith("revoked") ? "Revoked" : "Closed") : w.state === "ready" && w.online ? "Ready" : "Reconnecting";
            return (
              <tr key={w.id} className="border-t border-ink-100 align-top first:border-0">
                <td className="px-3 py-2 font-medium whitespace-nowrap">{w.technician}</td>
                <td className="px-3 py-2 whitespace-nowrap">
                  <Link to={scope.forClient(w.client_id, `/devices/${w.device_id}`)} className="font-medium text-ink-900 hover:text-brand-700 hover:underline">{w.device_name}</Link>
                  <div className="text-xs text-ink-500">{w.client_name}</div>
                </td>
                <td className="px-3 py-2 whitespace-nowrap">{profile(w)}</td>
                <td className="max-w-56 truncate px-3 py-2">
                  {w.ticket_id ? <Link to={scope.forClient(w.client_id, `/tickets/${w.ticket_id}`)} className="hover:text-brand-700 hover:underline" title={w.ticket_subject ?? undefined}>#{w.ticket_number} {w.ticket_subject}</Link> : <span className="text-ink-400">—</span>}
                </td>
                <td className="px-3 py-2 whitespace-nowrap">{live ? <>{fmtDateTime(w.created_at)}<div className="text-xs text-ink-500">{fmtLeft(w.seconds_left)}</div></> : <Ago ts={w.created_at} />}</td>
                <td className="px-3 py-2">
                  <Badge tone={tone} dot>{label}</Badge>
                  {closed && w.close_reason && <div className="mt-1 max-w-64 text-xs text-ink-500">{w.close_reason.charAt(0).toUpperCase() + w.close_reason.slice(1)}</div>}
                </td>
                {actions && <td className="px-3 py-2 text-right">{actions(w)}</td>}
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
