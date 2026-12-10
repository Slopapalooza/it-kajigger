// Remote sessions: the history of ITKJ Remote sessions for all clients or one client. `?device_id=` narrows it to one device.
import { ScreenShare, Settings2 } from "lucide-react";
import { Link } from "react-router";
import { Button, PageHeader, Select } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { useIsAdmin, useScope } from "@/lib/scope";
import { useUrlList } from "./lists";
import { FilterChip } from "./parts";
import { isSessionOpen, OPEN_STATUSES, REMOTE_SETTINGS_PATH, SESSION_STATUSES, sessionStatusLabel, type RemoteSession } from "./remote";
import { RemoteSessionsTable } from "./RemoteSessionsTable";

const FILTER_KEYS = ["status", "device_id"] as const;

export default function RemoteSessions() {
  const scope = useScope();
  const isAdmin = useIsAdmin();
  const list = useUrlList<RemoteSession>("/rmm/remote/sessions", scope.query, { keys: FILTER_KEYS, refetchInterval: 10_000 });
  const f = list.filters;
  const anyOpen = list.rows.some((s) => isSessionOpen(s.status));
  const deviceLabel = f.device_id ? list.rows.find((s) => String(s.device_id) === f.device_id)?.device_name ?? `#${f.device_id}` : "";
  return (
    <>
      <PageHeader
        icon={ScreenShare}
        title="Remote sessions"
        subtitle={<><ScopeNote />{anyOpen && <span className="inline-flex items-center gap-1.5"><span className="size-1.5 animate-pulse rounded-full bg-emerald-500" />Sessions in progress</span>}</>}
        actions={isAdmin && <Link to={REMOTE_SETTINGS_PATH}><Button icon={Settings2}>Remote access settings</Button></Link>}
      />
      <RemoteSessionsTable
        list={list}
        showDevice
        showClient={!scope.clientId}
        filtered={!!f.status || !!f.device_id}
        toolbar={
          <>
            <Select className="w-56" aria-label="Status" value={f.status ?? ""} onChange={(e) => list.setFilter("status", e.target.value)}>
              <option value="">Any status</option>
              <option value={OPEN_STATUSES}>In progress</option>
              {SESSION_STATUSES.map((s) => <option key={s} value={s}>{sessionStatusLabel[s]}</option>)}
            </Select>
            {f.device_id && <FilterChip label={`Device: ${deviceLabel}`} onRemove={() => list.setFilter("device_id", null)} />}
          </>
        }
      />
    </>
  );
}
