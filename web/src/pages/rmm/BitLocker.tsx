// BitLocker: the stored recovery keys, and the Windows drives BitLocker can be turned on for or resumed on.
import { useQuery } from "@tanstack/react-query";
import { Lock } from "lucide-react";
import { PageHeader } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api } from "@/lib/api";
import { plural } from "@/lib/format";
import { useScope } from "@/lib/scope";
import BitLockerReady, { DEFAULT_ROLE, readyFor, type BitLockerSummary } from "./BitLockerReady";
import { useParam } from "./lists";
import { TabBar } from "./parts";
import RecoveryKeys from "./RecoveryKeys";

export default function BitLockerPage() {
  const scope = useScope();
  const [tab, setTab] = useParam("tab", "keys");
  // The tab counts the ready drives of the role the list shows (workstations unless the address says otherwise).
  const [role] = useParam("role", DEFAULT_ROLE);
  const summary = useQuery({
    queryKey: ["rmm-bitlocker-summary", scope.clientId ?? 0],
    queryFn: ({ signal }) => api.get<BitLockerSummary>("/rmm/bitlocker/summary", scope.query, signal),
    refetchInterval: 60_000,
  });
  const s = summary.data;
  const windows = s ? s.ready + s.suspended + s.blocked + s.protected + s.in_progress + s.pending_restart : 0;
  return (
    <>
      <PageHeader
        icon={Lock}
        title="BitLocker"
        subtitle={
          <>
            <ScopeNote />
            {s && windows > 0 && <span className="tabular-nums">BitLocker protects {s.protected} of {plural(windows, "Windows drive")}</span>}
          </>
        }
      />
      <TabBar
        value={tab === "ready" ? "ready" : "keys"}
        onChange={setTab}
        tabs={[{ id: "keys", label: "Recovery keys" }, { id: "ready", label: "BitLocker ready", count: s ? readyFor(s, role) : undefined }]}
      />
      {tab === "ready" ? <BitLockerReady /> : <RecoveryKeys />}
    </>
  );
}
