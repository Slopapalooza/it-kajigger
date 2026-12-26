// Changes and results: every change made in the workspace, with what became of it.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCcw } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, EmptyState, ErrorNote, Loading, useFeedback } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { statusLabel, statusTone, type CallResult, type Operation, type Workspace } from "./api";
import { RegistryChangeActions, stateText, useRegistryUndo } from "./RegistryPanel";

export function useOperations(wsId: number) {
  return useQuery({
    queryKey: ["ghost-operations", wsId],
    queryFn: () => api.get<List<Operation>>(`/rmm/ghost/${wsId}/operations`),
    refetchInterval: 10_000,
  });
}

function detail(op: Operation): string | null {
  if (op.status === "stale" && op.operation.startsWith("registry.")) return `Found: ${stateText(op.result?.actual)}.`;
  if (op.status === "stale" && op.operation === "files.remove_profile" && op.result?.actual?.exists !== false) return "The profile was used or changed after the list was read. Nothing was removed.";
  if (op.status === "stale") {
    const a = op.result?.actual;
    if (a && typeof a === "object") {
      const parts = Object.entries(a as Record<string, unknown>).filter(([, v]) => v !== null && v !== undefined).map(([k, v]) => `${k.replace(/_/g, " ")} ${String(v)}`);
      return parts.length ? `Now: ${parts.join(", ")}.` : null;
    }
  }
  if (op.status === "outcome_unknown") return "The connection dropped during the change. It was not run again.";
  return op.error;
}

export default function ChangesPanel({ ws }: { ws: Workspace }) {
  const q = useOperations(ws.id);
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const [checking, setChecking] = useState<string | null>(null);
  const registry = useRegistryUndo(ws);
  const check = async (op: Operation) => {
    setChecking(op.op_id);
    try {
      const res = await api.post<CallResult>(`/rmm/ghost/${ws.id}/operations/${op.op_id}/check`);
      toast(res.status === "not_found" ? "The device never received this change, so nothing was done." : `The device says: ${statusLabel[res.status] ?? res.status}`, "info");
      void qc.invalidateQueries({ queryKey: ["ghost-operations", ws.id] });
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setChecking(null);
    }
  };
  const items = q.data?.items ?? [];
  return (
    <div>
      <div className="mb-3.5 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-xl font-semibold">Changes and results</h2>
        </div>
        <Button icon={RefreshCcw} loading={q.isFetching} onClick={() => void q.refetch()}>Refresh</Button>
      </div>
      <Card pad={false} className="overflow-x-auto">
        {q.isLoading ? <Loading /> : q.error ? <ErrorNote error={q.error} className="m-3" /> : items.length === 0 ? (
          <EmptyState title="No changes yet">Reads are not listed here; every change you make in a panel is.</EmptyState>
        ) : (
          <table className="w-full text-[13px]">
            <thead className="bg-ink-50 text-left text-xs font-semibold text-ink-600">
              <tr><th className="px-3 py-2">Time</th><th className="px-3 py-2">Change</th><th className="px-3 py-2">Result</th><th className="hidden px-3 py-2 lg:table-cell">ID</th><th /></tr>
            </thead>
            <tbody>
              {items.map((op) => {
                const open = op.status === "pending" || op.status === "running" || op.status === "outcome_unknown";
                const note = detail(op);
                return (
                  <tr key={op.op_id} className="border-t border-ink-100 align-top">
                    <td className="px-3 py-2 whitespace-nowrap text-ink-700">{fmtDateTime(op.created_at)}</td>
                    <td className="px-3 py-2">{op.summary}</td>
                    <td className="px-3 py-2">
                      <Badge tone={statusTone[op.status] ?? "gray"} dot>{statusLabel[op.status] ?? op.status}</Badge>
                      {note && <div className="mt-1 text-xs text-ink-600">{note}</div>}
                    </td>
                    <td className="hidden px-3 py-2 font-mono text-xs text-ink-500 lg:table-cell">{op.op_id.slice(0, 11)}</td>
                    <td className="px-3 py-2 text-right">
                      {open && <Button size="sm" loading={checking === op.op_id} onClick={() => void check(op)}>Check now</Button>}
                      {op.operation.startsWith("registry.") && <RegistryChangeActions ws={ws} op={op} tools={registry} />}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
