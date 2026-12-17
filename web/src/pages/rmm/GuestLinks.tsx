// Guest links: every link that lets someone outside the company see or control a device, for all clients or one client
// (`?device_id=` narrows it to one device), with what each guest is doing now. Also the device page's card.
import { useQueryClient } from "@tanstack/react-query";
import { CalendarClock, CircleStop, MoreHorizontal, ScreenShare, Settings2, UserPlus, XCircle } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { DataTable, type Column } from "@/components/table";
import { Badge, Button, Card, EmptyState, Field, Menu, Modal, PageHeader, Select, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { errorMessage } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useCan, useIsAdmin, useScope } from "@/lib/scope";
import {
  extendGuestLink, EXPIRY_CHOICES, GUEST_STATES, guestStateLabel, guestStateTone, guestWho, minutesLabel, PAUSED_TEXT, secondsLeft,
  useGuestLinks, withdrawGuestLink, type GuestLink,
} from "./guest";
import { useUrlList } from "./lists";
import { ClientLink, clientColumn, dash, DeviceWithClient, FilterChip } from "./parts";
import { clockTime, endRemoteSession, REMOTE_SETTINGS_PATH, sessionStatusLabel, shortDateTime, useRemoteSettings } from "./remote";

const FILTER_KEYS = ["state", "device_id"] as const;

export default function GuestLinks() {
  const scope = useScope();
  const isAdmin = useIsAdmin();
  const list = useUrlList<GuestLink>("/rmm/remote/guest-links", scope.query, { keys: FILTER_KEYS, refetchInterval: 10_000 });
  const f = list.filters;
  const settings = useRemoteSettings();
  const guest = settings.data?.guest;
  const deviceLabel = f.device_id ? list.rows.find((l) => String(l.device_id) === f.device_id)?.device_name ?? `#${f.device_id}` : "";
  const actions = useLinkActions(list.refetch);
  const columns: Column<GuestLink>[] = [
    {
      key: "guest_name", header: "Guest",
      cell: (l) => (
        <div className="max-w-64 min-w-0">
          <div className="truncate font-medium text-ink-900">{guestWho(l)}</div>
          <Tooltip content={l.reason}><div className="truncate text-[12px] text-ink-500">{l.reason}</div></Tooltip>
        </div>
      ),
    },
    { key: "device_name", header: "Device", cell: (l) => <DeviceWithClient id={l.device_id} name={l.device_name} clientId={l.client_id} clientName={scope.clientId ? null : l.client_name} /> },
    ...(!scope.clientId ? [{ key: "client_name", header: "Client", className: clientColumn, cell: (l: GuestLink) => <ClientLink id={l.client_id} name={l.client_name} /> } satisfies Column<GuestLink>] : []),
    { key: "state", header: "Status", cell: (l) => <LinkStatus link={l} /> },
    { key: "access", header: "Access", className: "hidden min-[1536px]:table-cell", cell: (l) => <span className="whitespace-nowrap text-ink-700">{accessText(l)}</span> },
    { key: "created_by_name", header: "Made by", className: "hidden min-[1600px]:table-cell", cell: (l) => <Tooltip content={fmtDateTime(l.created_at)}><span className="whitespace-nowrap">{l.created_by_name}</span></Tooltip> },
    { key: "expires_at", header: "Expires", cell: (l) => <Tooltip content={fmtDateTime(l.expires_at)}><span className="whitespace-nowrap tabular-nums text-ink-700">{shortDateTime(l.expires_at)}</span></Tooltip> },
    {
      key: "opened", header: "Opened", className: "hidden min-[1536px]:table-cell",
      cell: (l) => (l.opened_count ? <Tooltip content={`Last from ${l.last_opened_ip ?? "an unknown address"}, ${fmtDateTime(l.last_opened_at)}`}><span className="tabular-nums">{l.opened_count}×</span></Tooltip> : dash),
    },
    { key: "actions", header: "", className: "w-px pl-0 text-right", cell: (l) => <LinkButtons link={l} actions={actions} /> },
  ];
  return (
    <>
      <PageHeader
        icon={UserPlus}
        title="Guest links"
        subtitle={<><ScopeNote /><span>Links that let someone outside the company see or control one device until they expire. Make one from a device's page.</span></>}
        actions={isAdmin && <Link to={REMOTE_SETTINGS_PATH}><Button icon={Settings2}>Remote access settings</Button></Link>}
      />
      {guest && !guest.ready && (
        <p className="mb-3 rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-[13px] text-sky-900">
          {guest.not_ready_reason} {isAdmin && <Link to={REMOTE_SETTINGS_PATH} className="font-semibold underline">Open the remote access settings</Link>}
        </p>
      )}
      <DataTable
        columns={columns}
        list={list}
        searchPlaceholder="Search guests, reasons, devices…"
        toolbar={
          <>
            <Select className="w-44" aria-label="Status" value={f.state ?? ""} onChange={(e) => list.setFilter("state", e.target.value)}>
              <option value="">Any status</option>
              <option value="live">Session in progress</option>
              {GUEST_STATES.map((s) => <option key={s} value={s}>{guestStateLabel[s]}</option>)}
            </Select>
            {f.device_id && <FilterChip label={`Device: ${deviceLabel}`} onRemove={() => list.setFilter("device_id", null)} />}
          </>
        }
        empty={
          <EmptyState icon={UserPlus} title={list.q || f.state || f.device_id ? "No guest links match" : "No guest links yet"}>
            {list.q || f.state || f.device_id ? null : "Make one with Invite a guest on a device's page."}
          </EmptyState>
        }
      />
      {actions.dialog}
    </>
  );
}

function accessText(l: GuestLink): string {
  const what = l.control ? "Control" : "View only";
  return `${what}, ${l.access === "unattended" ? "without asking" : "asks first"}`;
}

/** The link's state, and its session when one is going. */
export function LinkStatus({ link: l }: { link: GuestLink }) {
  const s = l.live_session;
  if (s) {
    const left = secondsLeft(s.ends_at);
    const label = s.reconnecting ? "Reconnecting" : s.status === "connected" ? "Connected" : sessionStatusLabel[s.status] ?? s.status;
    return (
      <Tooltip content={`${label}${s.peer_ip ? ` from ${s.peer_ip}` : ""}${left !== null ? `. Ends in ${leftText(left)}, at ${fmtDateTime(s.ends_at)}.` : "."}`}>
        <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
          <Badge tone={s.status === "connected" && !s.reconnecting ? "green" : "blue"} dot>{label}</Badge>
          {left !== null && <span className="text-[12px] whitespace-nowrap tabular-nums text-ink-500">{leftText(left)} left</span>}
        </span>
      </Tooltip>
    );
  }
  const badge = <Badge tone={guestStateTone[l.state]} dot>{guestStateLabel[l.state]}</Badge>;
  const why = l.state === "paused" ? PAUSED_TEXT : l.state === "withdrawn" ? `Withdrawn by ${l.withdrawn_by_name ?? "someone"}${l.withdrawn_reason ? `: ${l.withdrawn_reason}` : ""}.` : null;
  return why ? <Tooltip content={<span className="block max-w-80 py-0.5 leading-snug">{why}</span>}><span>{badge}</span></Tooltip> : badge;
}

type LinkActions = { withdraw: (l: GuestLink) => Promise<void>; extend: (l: GuestLink) => void; endSession: (l: GuestLink) => Promise<void>; dialog: ReactNode };

/** "2 h 34 min", or "12 min" under an hour. */
function leftText(seconds: number): string {
  const m = Math.ceil(seconds / 60);
  return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} min`;
}

/** End, while the guest's session is going; Extend and Withdraw in the row's menu. */
function LinkButtons({ link: l, actions }: { link: GuestLink; actions: LinkActions }) {
  const canGuest = useCan("remote.guest");
  if (!canGuest) return null;
  const items: MenuItem[] = [
    ...(l.state === "active" || l.state === "paused" || l.state === "expired" ? [{ label: "Extend…", icon: CalendarClock, onSelect: () => actions.extend(l) }] : []),
    ...(l.state !== "withdrawn" && (l.state !== "expired" || l.live_session) ? [{ label: "Withdraw…", icon: XCircle, danger: true, onSelect: () => void actions.withdraw(l) }] : []),
  ];
  return (
    <div className="flex items-center justify-end gap-1.5">
      {l.live_session && <Button size="sm" icon={CircleStop} onClick={() => void actions.endSession(l)}>End</Button>}
      {items.length > 0 && <Menu trigger={<Button size="sm" variant="ghost" icon={MoreHorizontal} aria-label={`More for ${l.guest_name}'s link`} />} items={items} />}
    </div>
  );
}

function useLinkActions(onDone: () => void): LinkActions {
  const { toast, confirm } = useFeedback();
  const qc = useQueryClient();
  const settings = useRemoteSettings();
  const [extending, setExtending] = useState<GuestLink | null>(null);
  const [minutes, setMinutes] = useState(1440);
  const done = () => {
    void qc.invalidateQueries({ queryKey: ["rmm-guest-links"] });
    void qc.invalidateQueries({ queryKey: ["list"] });
    onDone();
  };
  const withdraw = async (l: GuestLink) => {
    if (!(await confirm({
      title: `Withdraw the link for ${guestWho(l)}?`,
      message: l.live_session ? "The link stops working, and the guest's session ends within a few seconds." : "The link stops working. This cannot be undone: make a new link if the guest needs access again.",
      confirmLabel: "Withdraw", danger: true,
    }))) return;
    try {
      await withdrawGuestLink(l.id);
      toast("Guest link withdrawn");
      done();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const endSession = async (l: GuestLink) => {
    if (!l.live_session) return;
    if (!(await confirm({
      title: `End ${l.guest_name}'s session?`,
      message: l.state === "active" ? "The guest is disconnected within a few seconds. The link keeps working: withdraw it to stop new sessions." : "The guest is disconnected within a few seconds.",
      confirmLabel: "End session", danger: true,
    }))) return;
    try {
      await endRemoteSession(l.live_session.id);
      toast("Guest session ended. The connection closes within a few seconds.");
      done();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const maxMinutes = (settings.data?.guest?.max_link_days ?? 7) * 1440;
  const dialog = extending && (
    <Modal
      open
      onClose={() => setExtending(null)}
      size="sm"
      title={`Extend the link for ${extending.guest_name}`}
      footer={
        <>
          <Button onClick={() => setExtending(null)}>Cancel</Button>
          <Button
            variant="primary"
            onClick={async () => {
              try {
                await extendGuestLink(extending.id, minutes);
                toast("Guest link extended");
                setExtending(null);
                done();
              } catch (e) {
                toast(errorMessage(e), "error");
              }
            }}
          >
            Extend
          </Button>
        </>
      }
    >
      <Field label="The link works for, from now">
        <Select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
          {EXPIRY_CHOICES.filter((m) => m <= maxMinutes).map((m) => <option key={m} value={m}>{minutesLabel(m)}</option>)}
        </Select>
      </Field>
      <p className="mt-2 text-[13px] text-ink-500">It now expires {fmtDateTime(extending.expires_at)}. The guest keeps the same link.</p>
    </Modal>
  );
  return { withdraw, extend: (l) => { setMinutes(1440); setExtending(l); }, endSession, dialog };
}

/** The device page's card: this device's links that still matter, with what the guest is doing now. */
export function GuestLinksCard({ deviceId, clientId, onInvite }: { deviceId: number; clientId: number | null; onInvite?: () => void }) {
  const scope = useScope();
  const canGuest = useCan("remote.guest");
  const { data, refetch } = useGuestLinks({ device_id: deviceId, limit: 20 }, canGuest);
  const actions = useLinkActions(() => void refetch());
  const rows = (data?.items ?? []).filter((l) => l.live_session || l.state === "active" || l.state === "paused");
  if (!canGuest || rows.length === 0) return null;
  return (
    <Card
      title="Guest links"
      pad={false}
      actions={<Link to={scope.forClient(clientId, `/guest-links?device_id=${deviceId}`)} className="text-[13px] font-medium text-brand-700 hover:underline">View all</Link>}
    >
      <ul className="divide-y divide-ink-100">
        {rows.map((l) => (
          <li key={l.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className="truncate font-medium text-ink-900">{guestWho(l)}</span>
                <LinkStatus link={l} />
              </div>
              <div className="truncate text-[12px] text-ink-500">
                {accessText(l)} · expires {shortDateTime(l.expires_at)} · by {l.created_by_name}
              </div>
            </div>
            <LinkButtons link={l} actions={actions} />
          </li>
        ))}
      </ul>
      {onInvite && (
        <div className="border-t border-ink-100 px-4 py-2">
          <Button size="sm" variant="ghost" icon={UserPlus} onClick={onInvite}>Invite another guest</Button>
        </div>
      )}
      {actions.dialog}
    </Card>
  );
}

/** A line for the device page's header area while a guest is connected: who, until when, and End. */
export function GuestLiveBanner({ deviceId }: { deviceId: number }) {
  const canSee = useCan(["remote.control", "remote.guest"]);
  const canEnd = useCan("remote.control");
  const { data, refetch } = useGuestLinks({ device_id: deviceId, state: "live", limit: 5 }, canSee);
  const actions = useLinkActions(() => void refetch());
  const live = (data?.items ?? []).filter((l) => l.live_session);
  if (!live.length) return null;
  return (
    <div className="mb-3 space-y-1.5 rounded-lg border border-violet-200 bg-violet-50 px-3 py-2 text-[13px] text-violet-900">
      {live.map((l) => {
        const s = l.live_session!;
        const doing = s.reconnecting ? "is reconnecting" : s.status === "connected" ? "is connected" : "is starting a session";
        return (
          <div key={l.id} className="flex flex-wrap items-center gap-2">
            <ScreenShare className="size-4 shrink-0" />
            <span className="min-w-0 flex-1">
              Guest {guestWho(l)} {doing}
              {s.ends_at ? <>, until <Tooltip content={fmtDateTime(s.ends_at)}><span>{clockTime(s.ends_at)}</span></Tooltip></> : null} (invited by {l.created_by_name}).
            </span>
            {canEnd && <Button size="sm" icon={CircleStop} onClick={() => void actions.endSession(l)}>End</Button>}
          </div>
        );
      })}
      {actions.dialog}
    </div>
  );
}
