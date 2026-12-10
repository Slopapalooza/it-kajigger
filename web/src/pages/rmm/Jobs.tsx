// Jobs: everything sent to devices, with live status. Click a row for the output.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ListChecks } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { isJobActive, JobDrawer, type Job } from "@/components/jobs";
import type { ListState } from "@/components/table";
import { PageHeader, Select, useDebounced } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, type List } from "@/lib/api";
import { useInvalidate, useScope } from "@/lib/scope";
import { jobKinds, JobsTable } from "./JobsTable";
import { putParam, usePatchParams } from "./lists";
import { Chips } from "./parts";

const SOURCES: [string, string][] = [["manual", "Manual"], ["policy", "Policy"], ["schedule", "Scheduled task"], ["condition", "Condition"], ["system", "System"]];
const PAGE = 50;

export default function Jobs() {
  const scope = useScope();
  const invalidate = useInvalidate();
  const [sp] = useSearchParams();
  const patch = usePatchParams();
  const status = sp.get("status") ?? "";
  const kind = sp.get("kind") ?? "";
  const source = sp.get("source") ?? "";
  const set = (key: string, value: string) => patch((p) => putParam(p, key, value));
  const [jobId, setJobId] = useState<number | null>(null);

  // A hand-rolled list (instead of useList) so the refresh interval can follow the data: fast while any job is active.
  const [q, setQ] = useState("");
  const dq = useDebounced(q);
  const [page, setPage] = useState(0);
  useEffect(() => setPage(0), [dq, status, kind, source, scope.clientId]);
  const query = { ...scope.query, status, kind, source, q: dq, limit: PAGE, offset: page * PAGE };
  const res = useQuery({
    queryKey: ["list", "/rmm/jobs", query],
    queryFn: ({ signal }) => api.get<List<Job>>("/rmm/jobs", query, signal),
    placeholderData: keepPreviousData,
    refetchInterval: (qr) => (qr.state.data?.items.some((j) => isJobActive(j.status)) ? 2500 : 15_000),
  });
  const list: ListState<Job> = {
    rows: res.data?.items ?? [], total: res.data?.total ?? 0, loading: res.isLoading, fetching: res.isFetching, error: res.error,
    q, setQ, sort: "", setSort: () => {}, page, setPage, pageSize: PAGE, refetch: () => void res.refetch(),
  };
  const anyActive = list.rows.some((j) => isJobActive(j.status));

  return (
    <>
      <PageHeader
        icon={ListChecks}
        title="Jobs"
        subtitle={<><ScopeNote />{anyActive && <span className="inline-flex items-center gap-1.5"><span className="size-1.5 animate-pulse rounded-full bg-sky-500" />Updating live</span>}</>}
      />
      <JobsTable
        list={list}
        showDevice
        showClient={!scope.clientId}
        onOpen={setJobId}
        filtered={!!status || !!kind || !!source}
        toolbar={
          <>
            <Chips
              value={status}
              onChange={(v) => set("status", v)}
              options={[{ id: "", label: "All" }, { id: "active", label: "Active" }, { id: "success", label: "Succeeded" }, { id: "failed,timeout", label: "Failed" }, { id: "canceled,expired", label: "Canceled" }]}
            />
            <Select className="w-44" aria-label="Kind" value={kind} onChange={(e) => set("kind", e.target.value)}>
              <option value="">Any kind</option>
              {jobKinds.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </Select>
            <Select className="w-40" aria-label="Source" value={source} onChange={(e) => set("source", e.target.value)}>
              <option value="">Any source</option>
              {SOURCES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </Select>
          </>
        }
      />
      <JobDrawer jobId={jobId} onClose={() => { setJobId(null); invalidate("list"); }} />
    </>
  );
}
