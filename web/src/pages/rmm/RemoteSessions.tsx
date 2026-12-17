// Remote sessions: the history of ITKJ Remote sessions for all clients or one client. `?device_id=` narrows it to one device.
import { Headset, ScreenShare, Settings2, UserPlus } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Button, PageHeader, Select } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { useCan, useIsAdmin, useScope } from "@/lib/scope";
import { GUEST_LINKS_PATH } from "./guest";
import { useUrlList } from "./lists";
import { FilterChip } from "./parts";
import { isSessionLive, OPEN_STATUSES, REMOTE_SETTINGS_PATH, SESSION_STATUSES, sessionStatusLabel, type RemoteSession } from "./remote";
import { RemoteSessionsTable } from "./RemoteSessionsTable";
import { SupportCodeDialog } from "./SupportCodeDialog";
import { SupportQueue } from "./SupportQueue";

const FILTER_KEYS = ["status", "device_id", "guest", "support"] as const;

export default function RemoteSessions() {
  const scope = useScope();
  const isAdmin = useIsAdmin();
  const canGuest = useCan("remote.guest");
  const canSupport = useCan("remote.support");
  const [codeOpen, setCodeOpen] = useState(false);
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
            {canSupport && <Button icon={Headset} onClick={() => setCodeOpen(true)}>Support code</Button>}
            {canGuest && <Link to={scope.to(GUEST_LINKS_PATH)}><Button icon={UserPlus}>Guest links</Button></Link>}
            {isAdmin && <Link to={REMOTE_SETTINGS_PATH}><Button icon={Settings2}>Remote access settings</Button></Link>}
          </>
        }
      />
      {canSupport && <SupportQueue />}
      {codeOpen && <SupportCodeDialog target={{ clientId: scope.clientId }} onClose={() => setCodeOpen(false)} />}
      <RemoteSessionsTable
        list={list}
        showDevice
        showClient={!scope.clientId}
        filtered={!!f.status || !!f.device_id || !!f.guest || !!f.support}
        toolbar={
          <>
            <Select className="w-56" aria-label="Status" value={f.status ?? ""} onChange={(e) => list.setFilter("status", e.target.value)}>
              <option value="">Any status</option>
              <option value={OPEN_STATUSES}>In progress</option>
              {SESSION_STATUSES.map((s) => <option key={s} value={s}>{sessionStatusLabel[s]}</option>)}
            </Select>
            <Select className="w-44" aria-label="Who" value={f.guest ?? ""} onChange={(e) => list.setFilter("guest", e.target.value)}>
              <option value="">Everyone</option>
              <option value="false">Technicians only</option>
              <option value="true">Guests only</option>
            </Select>
            <Select className="w-48" aria-label="Computer" value={f.support ?? ""} onChange={(e) => list.setFilter("support", e.target.value)}>
              <option value="">Devices and support</option>
              <option value="false">Devices only</option>
              <option value="true">Remote support only</option>
            </Select>
            {f.device_id && <FilterChip label={`Device: ${deviceLabel}`} onRemove={() => list.setFilter("device_id", null)} />}
          </>
        }
      />
    </>
  );
}
