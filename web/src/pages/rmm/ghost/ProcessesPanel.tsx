// Processes panel: what runs on the device, and ending one process.
import { ArrowDown, RefreshCcw } from "lucide-react";
import { useMemo, useState } from "react";
import { Button, Card, cx, EmptyState, ErrorNote, HelpTip, Loading } from "@/components/ui";
import { SearchInput } from "@/components/table";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { useGhostRead, type Workspace } from "./api";
import { ReadOnlyBadge } from "./parts";
import { ChangeDialog, type ChangeRequest } from "./ChangeDialog";

type Proc = {
  pid: number; parent_pid: number | null; name: string; user: string | null; cpu_percent: number; mem_bytes: number;
  started_at: string | null; command_line: string;
};

type Sort = "cpu" | "mem" | "name" | "pid";

export default function ProcessesPanel({ ws }: { ws: Workspace }) {
  const canChange = ws.write.includes("processes");
  const q = useGhostRead<{ processes: Proc[] }>(ws.id, "processes.list", undefined, { refetchInterval: 10_000 });
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState<Sort>("cpu");
  const [change, setChange] = useState<ChangeRequest | null>(null);
  const rows = useMemo(() => {
    const f = filter.toLowerCase();
    const list = (q.data?.processes ?? []).filter((p) => !f || p.name.toLowerCase().includes(f) || String(p.pid) === f || (p.user ?? "").toLowerCase().includes(f) || p.command_line.toLowerCase().includes(f));
    const by: Record<Sort, (a: Proc, b: Proc) => number> = {
      cpu: (a, b) => b.cpu_percent - a.cpu_percent || b.mem_bytes - a.mem_bytes,
      mem: (a, b) => b.mem_bytes - a.mem_bytes,
      name: (a, b) => a.name.localeCompare(b.name),
      pid: (a, b) => a.pid - b.pid,
    };
    return list.sort(by[sort]);
  }, [q.data, filter, sort]);

  const end = (p: Proc) =>
    setChange({
      title: `End ${p.name} (process ${p.pid})?`,
      danger: true,
      impact: <>The process stops at once and unsaved work in it is lost{p.user ? `. It runs as ${p.user}` : ""}. Windows' critical processes and the agent are refused.</>,
      check: <>Process {p.pid} is {p.name}, started {fmtDateTime(p.started_at)}.</>,
      operation: "processes.kill",
      params: { pid: p.pid },
      expect: { name: p.name, started_at: p.started_at },
      confirmLabel: "End process",
      done: `${p.name} was ended`,
    });

  const head = (key: Sort, label: string, help?: string) => (
    <th className="px-3 py-2 whitespace-nowrap">
      <button type="button" onClick={() => setSort(key)} className={cx("inline-flex items-center gap-1", sort === key && "text-ink-900")}>
        {label}{sort === key && key !== "name" && key !== "pid" && <ArrowDown className="size-3" />}
      </button>
      {help && <HelpTip className="ml-1">{help}</HelpTip>}
    </th>
  );

  return (
    <div>
      <div className="mb-3.5 flex flex-wrap items-start justify-between gap-3">
        <h2 className="flex items-center gap-2 text-xl font-semibold">Processes{!canChange && <ReadOnlyBadge />}</h2>
        <Button icon={RefreshCcw} loading={q.isFetching} onClick={() => void q.refetch()}>Refresh</Button>
      </div>
      <Card pad={false} className="overflow-hidden">
        <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
          <SearchInput value={filter} onChange={setFilter} placeholder="Name, PID, user, or command line" />
          <span className="ml-auto text-[12.5px] text-ink-500">{rows.length} processes</span>
        </div>
        {q.isLoading ? <Loading label="Reading processes on the device" /> : q.error ? <ErrorNote error={q.error} className="m-3" /> : rows.length === 0 ? (
          <EmptyState title="No processes match" />
        ) : (
          <div className="max-h-[640px] overflow-auto">
            <table className="w-full text-[13px]">
              <thead className="sticky top-0 bg-ink-50 text-left text-xs font-semibold text-ink-600">
                <tr>
                  {head("name", "Name")}{head("pid", "PID", "The process ID. The number after the arrow is the process that started it.")}<th className="px-3 py-2">User</th>
                  {head("cpu", "CPU", "A share of the whole machine, not of one core.")}{head("mem", "Memory")}
                  <th className="hidden px-3 py-2 2xl:table-cell">Started</th><th />
                </tr>
              </thead>
              <tbody>
                {rows.map((p) => (
                  <tr key={p.pid} className="border-t border-ink-100 hover:bg-ink-50">
                    <td className="px-3 py-1.5">
                      <div className="font-medium">{p.name}</div>
                      {/* The command line goes under the name, so the End button stays in view. */}
                      {p.command_line && <div className="max-w-56 truncate font-mono text-xs text-ink-500 xl:max-w-72" title={p.command_line}>{p.command_line}</div>}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-xs whitespace-nowrap">{p.pid}{p.parent_pid != null && <span className="text-ink-500"> ← {p.parent_pid}</span>}</td>
                    <td className="max-w-40 truncate px-3 py-1.5 text-ink-600">{p.user ?? "—"}</td>
                    <td className="px-3 py-1.5 tabular-nums">{p.cpu_percent.toFixed(1)}%</td>
                    <td className="px-3 py-1.5 whitespace-nowrap tabular-nums">{fmtBytes(p.mem_bytes)}</td>
                    <td className="hidden px-3 py-1.5 whitespace-nowrap text-ink-600 2xl:table-cell">{fmtDateTime(p.started_at)}</td>
                    <td className="px-3 py-1.5 text-right">{canChange && <Button size="sm" onClick={() => end(p)}>End</Button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <ChangeDialog workspace={ws} request={change} onClose={() => setChange(null)} />
    </div>
  );
}
