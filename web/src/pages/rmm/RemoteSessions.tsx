// Remote sessions: the history of ITKJ Remote sessions for all clients or one client. `?device_id=` narrows it to one device.
import { ScreenShare, Settings2, UserPlus } from "lucide-react";
import { Link } from "react-router";
import { Button, PageHeader, Select } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { useCan, useIsAdmin, useScope } from "@/lib/scope";
import { GUEST_LINKS_PATH } from "./guest";
import { useUrlList } from "./lists";
import { FilterChip } from "./parts";
import { isSessionLive, OPEN_STATUSES, REMOTE_SETTINGS_PATH, SESSION_STATUSES, sessionStatusLabel, type RemoteSession } from "./remote";
import { RemoteSessionsTable } from "./RemoteSessionsTable";

const FILTER_KEYS = ["status", "device_id", "guest"] as const;

export default function RemoteSessions() {
  const scope = useScope();
  const isAdmin = useIsAdmin();
  const canGuest = useCan("remote.guest");
  const list = useUrlList<RemoteSession>("/rmm/remote/sessions", scope.query, { keys: FILTER_KEYS, refetchInterval: 10_000 });
  const f = list.filters;
  const anyOpen = list.rows.some((s) => isSessionLive(s));
  const deviceLabel = f.device_id ? list.rows.find((s) => String(s.device_id) === f.device_id)?.device_name ?? `#${f.device_id}` : "";
  return (
    <>
      <PageHeader
        icon={ScreenShare}
        title="Remote sessions"
        subtitle={<><ScopeNote />{anyOpen && <span className="inline-flex items-center gap-1.5"><span className="size-1.5 animate-pulse rounded-full bg-emerald-500" />Sessions in progress</span>}</>}
        actions={
          <>
            {canGuest && <Link to={scope.to(GUEST_LINKS_PATH)}><Button icon={UserPlus}>Guest links</Button></Link>}
            {isAdmin && <Link to={REMOTE_SETTINGS_PATH}><Button icon={Settings2}>Remote access settings</Button></Link>}
          </>
        }
      />
      <RemoteSessionsTable
        list={list}
        showDevice
        showClient={!scope.clientId}
        filtered={!!f.status || !!f.device_id || !!f.guest}
        toolbar={
          <>
            <Select className="w-56" aria-label="Status" value={f.status ?? ""} onChange={(e) => list.setFilter("status", e.target.value)}>
              <option value="">Any status</option>
              <option value={OPEN_STATUSES}>In progress</option>
              {SESSION_STATUSES.map((s) => <option key={s} value={s}>{sessionStatusLabel[s]}</option>)}
            </Select>
            <Select className="w-44" aria-label="Who" value={f.guest ?? ""} onChange={(e) => list.setFilter("guest", e.target.value)}>
              <option value="">Technicians and guests</option>
              <option value="false">Technicians</option>
              <option value="true">Guests</option>
            </Select>
            {f.device_id && <FilterChip label={`Device: ${deviceLabel}`} onRemove={() => list.setFilter("device_id", null)} />}
          </>
        }
      />
    </>
  );
}
