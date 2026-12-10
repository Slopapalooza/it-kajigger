// Activity: the event feed for all clients or one client.
import { Activity as ActivityIcon } from "lucide-react";
import { useSearchParams } from "react-router";
import { useList } from "@/components/table";
import { PageHeader } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { useScope } from "@/lib/scope";
import { ActivityFilters, ActivityTable } from "./ActivityTable";
import { putParam, usePatchParams } from "./lists";
import type { Activity } from "./types";

export default function ActivityPage() {
  const scope = useScope();
  const [sp] = useSearchParams();
  const patch = usePatchParams();
  const severity = sp.get("severity") ?? "";
  const kind = sp.get("kind") ?? "";
  const set = (key: string, value: string) => patch((p) => putParam(p, key, value));
  const list = useList<Activity>("/activities", { ...scope.query, severity, kind }, { pageSize: 50, refetchInterval: 30_000 });
  return (
    <>
      <PageHeader icon={ActivityIcon} title="Activity" subtitle={<ScopeNote />} />
      <ActivityTable
        list={list}
        showDevice
        showClient={!scope.clientId}
        filtered={!!severity || !!kind}
        toolbar={<ActivityFilters severity={severity} kind={kind} onSeverity={(v) => set("severity", v)} onKind={(v) => set("kind", v)} />}
      />
    </>
  );
}
