// Services panel: IT-Kajigger's service manager for the device, through the Service Control Manager.
import { ChevronDown, Play, RefreshCcw, RotateCw, Square } from "lucide-react";
import { useMemo, useState } from "react";
import { Badge, Button, Card, EmptyState, ErrorNote, Loading, Menu, type MenuItem } from "@/components/ui";
import { SearchInput } from "@/components/table";
import { useGhostRead, type Workspace } from "./api";
import { ReadOnlyBadge } from "./parts";
import { ChangeDialog, type ChangeRequest } from "./ChangeDialog";

export type Service = {
  name: string; display_name: string; status: string; start_type: string | null; account: string | null; pid: number | null; description: string | null;
};

const statusTone = (s: string) => (s === "running" ? "green" : s === "stopped" ? "gray" : "yellow") as "green" | "gray" | "yellow";
const statusWords: Record<string, string> = {
  running: "Running", stopped: "Stopped", start_pending: "Starting", stop_pending: "Stopping", paused: "Paused",
  pause_pending: "Pausing", continue_pending: "Resuming", unknown: "Unknown",
};
const startWords: Record<string, string> = { auto: "Automatic", manual: "Manual", disabled: "Disabled" };

export function serviceChange(s: Service, action: "start" | "stop" | "restart" | "set_startup", startup?: "auto" | "manual" | "disabled"): ChangeRequest {
  const name = s.display_name || s.name;
  const expect = { status: s.status, start_type: s.start_type, pid: s.pid };
  const seen = `${name} is ${(statusWords[s.status] ?? s.status).toLowerCase()}${s.pid ? ` as process ${s.pid}` : ""}, startup ${(startWords[s.start_type ?? ""] ?? "unknown").toLowerCase()}.`;
  const base = { operation: "services.control", expect, check: seen };
  switch (action) {
    case "start":
      return { ...base, title: `Start ${name}?`, impact: <>Starts the service as its own account. Programs that wait for it continue.</>, params: { name: s.name, action }, confirmLabel: "Start", done: `${name} is running` };
    case "stop":
      return {
        ...base, title: `Stop ${name}?`, danger: true, confirmLabel: "Stop",
        impact: <><b className="font-semibold">Affects everyone who uses this computer.</b> Anything that needs {name} stops working until it is started again, and services that depend on it stop too.</>,
        params: { name: s.name, action }, done: `${name} is stopped`,
      };
    case "restart":
      return {
        ...base, title: `Restart ${name}?`, confirmLabel: "Restart",
        impact: <><b className="font-semibold">Affects everyone who uses this computer.</b> {name} stops for a few seconds and starts again; work in progress in it may be lost.</>,
        params: { name: s.name, action }, done: `${name} was restarted`,
      };
    default:
      return {
        ...base, title: `Set ${name} to start ${startWords[startup!]?.toLowerCase()}?`, confirmLabel: "Change startup type",
        impact: <>Changes when Windows starts {name} from the next restart on. It does not start or stop it now.</>,
        params: { name: s.name, action: "set_startup", startup }, done: `Startup type of ${name} changed`,
      };
  }
}

export default function ServicesPanel({ ws }: { ws: Workspace }) {
  const canChange = ws.write.includes("services");
  const q = useGhostRead<{ services: Service[] }>(ws.id, "services.list");
  const [filter, setFilter] = useState("");
  const [only, setOnly] = useState<"all" | "running" | "stopped">("all");
  const [change, setChange] = useState<ChangeRequest | null>(null);
  const rows = useMemo(() => {
    const f = filter.toLowerCase();
    return (q.data?.services ?? []).filter((s) =>
      (only === "all" || (only === "running" ? s.status === "running" : s.status !== "running")) &&
      (!f || s.name.toLowerCase().includes(f) || s.display_name.toLowerCase().includes(f)));
  }, [q.data, filter, only]);

  return (
    <div>
      <div className="mb-3.5 flex flex-wrap items-start justify-between gap-3">
        <h2 className="flex items-center gap-2 text-xl font-semibold">Services{!canChange && <ReadOnlyBadge />}</h2>
        <Button icon={RefreshCcw} loading={q.isFetching} onClick={() => void q.refetch()}>Refresh</Button>
      </div>
      <Card pad={false} className="overflow-hidden">
        <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
          <SearchInput value={filter} onChange={setFilter} placeholder="Find a service" />
          {(["all", "running", "stopped"] as const).map((o) => (
            <Button key={o} size="sm" variant={only === o ? "secondary" : "ghost"} onClick={() => setOnly(o)}>{o === "all" ? "All" : o === "running" ? "Running" : "Not running"}</Button>
          ))}
          <span className="ml-auto text-[12.5px] text-ink-500">{rows.length} services</span>
        </div>
        {q.isLoading ? <Loading label="Reading services on the device" /> : q.error ? <ErrorNote error={q.error} className="m-3" /> : rows.length === 0 ? (
          <EmptyState title="No services match" />
        ) : (
          <div className="max-h-[640px] overflow-auto">
            <table className="w-full text-[13px]">
              <thead className="sticky top-0 bg-ink-50 text-left text-xs font-semibold text-ink-600">
                <tr><th className="px-3 py-2">Name</th><th className="px-3 py-2">Status</th><th className="px-3 py-2">Startup</th><th className="hidden px-3 py-2 lg:table-cell">Account</th><th className="px-3 py-2">Process</th><th /></tr>
              </thead>
              <tbody>
                {rows.map((s) => {
                  const items: MenuItem[] = [
                    { label: "Start", icon: Play, disabled: s.status === "running", onSelect: () => setChange(serviceChange(s, "start")) },
                    { label: "Stop", icon: Square, disabled: s.status === "stopped", onSelect: () => setChange(serviceChange(s, "stop")) },
                    { label: "Restart", icon: RotateCw, disabled: s.status !== "running", onSelect: () => setChange(serviceChange(s, "restart")) },
                    "separator",
                    ...(["auto", "manual", "disabled"] as const).map((t) => ({
                      label: `Startup: ${startWords[t]}`, disabled: s.start_type === t, onSelect: () => setChange(serviceChange(s, "set_startup", t)),
                    })),
                  ];
                  return (
                    <tr key={s.name} className="border-t border-ink-100 align-top hover:bg-ink-50">
                      <td className="px-3 py-2">
                        <div className="font-medium text-ink-900">{s.display_name || s.name}</div>
                        <div className="text-xs text-ink-500">{s.name}{s.description ? <span className="max-md:hidden"> · {s.description.slice(0, 120)}{s.description.length > 120 ? "…" : ""}</span> : null}</div>
                      </td>
                      <td className="px-3 py-2"><Badge tone={statusTone(s.status)} dot>{statusWords[s.status] ?? s.status}</Badge></td>
                      <td className="px-3 py-2 text-ink-700">{startWords[s.start_type ?? ""] ?? "—"}</td>
                      <td className="hidden max-w-56 truncate px-3 py-2 text-ink-600 lg:table-cell">{s.account ?? "—"}</td>
                      <td className="px-3 py-2 font-mono text-xs text-ink-600">{s.pid ?? "—"}</td>
                      <td className="px-3 py-2 text-right">
                        {canChange && <Menu trigger={<Button size="sm">Actions<ChevronDown className="size-3.5 text-ink-400" /></Button>} items={items} />}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <ChangeDialog workspace={ws} request={change} onClose={() => setChange(null)} />
    </div>
  );
}
