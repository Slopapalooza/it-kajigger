// BitLocker keys: find a stored BitLocker recovery key by the Key ID on the recovery screen, by device, or by serial number.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { KeyRound, Search } from "lucide-react";
import { useState } from "react";
import { EmptyState, ErrorNote, Input, Loading, PageHeader, Spinner, useDebounced } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api } from "@/lib/api";
import { plural } from "@/lib/format";
import { useCan, useScope } from "@/lib/scope";
import { RecoveryKeyTable, type RecoveryKey } from "./keyParts";
import { Chips } from "./parts";

export default function RecoveryKeysPage() {
  const scope = useScope();
  const canWrite = useCan("recovery_keys.reveal");
  const [q, setQ] = useState("");
  const [show, setShow] = useState("all");
  const search = useDebounced(q.trim(), 250);
  const filter = show === "active" ? { active: 1 } : show === "retired" ? { active: 0 } : show === "orphaned" ? { orphaned: 1 } : {};
  const { data, error, isLoading, isFetching } = useQuery({
    queryKey: ["rmm-recovery-keys", scope.clientId ?? 0, search, show],
    queryFn: ({ signal }) => api.get<{ items: RecoveryKey[]; total: number }>("/rmm/recovery-keys", { ...scope.query, ...filter, q: search || undefined, limit: 200 }, signal),
    placeholderData: keepPreviousData,
  });
  const keys = data?.items ?? [];
  return (
    <>
      <PageHeader
        icon={KeyRound}
        title="BitLocker keys"
        subtitle={
          <>
            <ScopeNote />
            {data && <span className="tabular-nums">{plural(data.total, "key")}{data.total > keys.length ? `, showing ${keys.length}` : ""}</span>}
            {canWrite && <span>Opening a key is recorded in the audit log.</span>}
          </>
        }
      />
      {/* Search and filters sit in the table's card, as on the other lists. */}
      <div className="overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card">
        <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
          <div className="relative w-full max-w-md">
            <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-ink-400" />
            <Input className="pl-8" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Key ID from the recovery screen, device name, or serial…" autoFocus />
          </div>
          <Chips value={show} onChange={setShow} options={[{ id: "all", label: "All" }, { id: "active", label: "In use" }, { id: "retired", label: "No longer in use" }, { id: "orphaned", label: "Device removed" }]} />
          {isFetching && !isLoading && <Spinner className="ml-auto size-4" />}
        </div>
      {error ? <div className="p-4"><ErrorNote error={error} /></div> : isLoading ? <Loading /> : (
        <RecoveryKeyTable
          keys={keys}
          canWrite={canWrite}
          showDevice
          bare
          empty={
            <EmptyState icon={KeyRound} title={search ? "No stored key matches" : "No recovery keys stored yet"}>
              {search
                ? "The first eight characters of the Key ID are enough. If the device never reported its key, it is not here."
                : "Keys arrive with each device's inventory once BitLocker is on and the policy stores recovery keys."}
            </EmptyState>
          }
        />
      )}
      </div>
    </>
  );
}
