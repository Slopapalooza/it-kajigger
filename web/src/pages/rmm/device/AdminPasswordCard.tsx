// The device's local administrator password, rotated by an admin_password part of a configuration (agent protocol
// 16.21; docs/api/rmm.md "Local administrator passwords"). Shows the account and when it was rotated; Reveal is
// audited and hides after a minute, as for credentials; Rotate now asks the connected agent for a new one.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Eye, KeySquare, RotateCw, Trash2 } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, ErrorNote, Tooltip, useFeedback, type Tone } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtDate, fmtDateTime, timeAgo } from "@/lib/format";
import type { AdminPasswordItem, AdminPasswords } from "@/lib/configurations";
import { useCan, useCanEdit, useScope, useUser } from "@/lib/scope";
import { ConfigStateBadge, RotationLine } from "@/pages/automation/configurations/parts";
import { AuditNote, RevealTimer, SecretField, useReveal } from "@/pages/psa/SecretField";
import { useDevice } from "./context";

export const ADMIN_PASSWORD_STATE: Record<AdminPasswordItem["state"], { label: string; tone: Tone; help: string }> = {
  current: { label: "Current", tone: "green", help: "The password the device uses." },
  unknown: { label: "May be current", tone: "yellow", help: "The device could not tell whether it set this one, so this or the current one works. The next rotation settles it." },
  pending: { label: "Being set", tone: "blue", help: "Stored here; the device has not confirmed it set it yet." },
  replaced: { label: "Replaced", tone: "gray", help: "An older password, kept in case the device is restored from an older image or snapshot." },
};

function PasswordRow({ deviceId, item, canReveal, canDelete, onDeleted }: {
  deviceId: number; item: AdminPasswordItem; canReveal: boolean; canDelete: boolean; onDeleted: () => void;
}) {
  const { secret, left, busy, error, reveal, hide } = useReveal<{ password: string }>(`/rmm/devices/${deviceId}/admin-passwords/${item.id}/reveal`);
  const { confirm, toast } = useFeedback();
  const s = ADMIN_PASSWORD_STATE[item.state];
  const remove = async () => {
    if (!(await confirm({
      title: "Delete this stored password?", confirmLabel: "Delete", danger: true,
      message: "It can no longer be revealed. Delete it only when you are sure the device does not use it, for example after restoring it from an image.",
    }))) return;
    try {
      await api.del(`/rmm/devices/${deviceId}/admin-passwords/${item.id}`);
      toast("Stored password deleted");
      onDeleted();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <li className="space-y-2 py-2.5 first:pt-0 last:pb-0">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[13px]">
        <Tooltip content={s.help}><span><Badge tone={s.tone} dot>{s.label}</Badge></span></Tooltip>
        <span className="text-ink-600">
          {item.set_at ? <>Set <Tooltip content={fmtDateTime(item.set_at)}><span>{timeAgo(item.set_at)}</span></Tooltip></> : <>Stored {timeAgo(item.escrowed_at)}</>}
          {item.state === "replaced" && item.delete_after && <> · kept until {fmtDate(item.delete_after)}</>}
          {!item.rotated && item.state !== "replaced" && <> · no longer rotated</>}
        </span>
        <span className="ml-auto flex items-center gap-1">
          {canReveal && !secret && <Button size="sm" icon={Eye} loading={busy} onClick={() => void reveal()}>Reveal</Button>}
          {canDelete && (item.state === "replaced" || !item.rotated) && <Button size="sm" variant="ghost" icon={Trash2} onClick={() => void remove()}>Delete</Button>}
        </span>
      </div>
      {secret && (
        <div className="space-y-2">
          <SecretField label={`Password of ${item.account_name}`} value={secret.password} startVisible />
          <RevealTimer left={left} onHide={hide} />
        </div>
      )}
      {error != null && <ErrorNote error={error} />}
    </li>
  );
}

export function AdminPasswordCard() {
  const { device } = useDevice();
  const scope = useScope();
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const user = useUser();
  const canReveal = useCan("credentials.reveal");
  const canRotate = useCanEdit("devices.manage");
  const [older, setOlder] = useState(false);
  const [rotating, setRotating] = useState(false);
  // For a minute after Rotate now the card asks more often, so the new password shows once the device stored it.
  const [watching, setWatching] = useState(false);
  // Servers that report the summary say whether there is anything to show; older ones are asked.
  const summary = device.admin_password;
  const key = ["rmm-device-admin-passwords", device.id];
  const { data, error } = useQuery({
    queryKey: key,
    queryFn: () => api.get<AdminPasswords>(`/rmm/devices/${device.id}/admin-passwords`),
    enabled: !summary || summary.managed || summary.has_password,
    refetchInterval: watching ? 5_000 : 60_000,
  });
  if (error) return <Card title="Local admin password"><ErrorNote error={error} /></Card>;
  if (!data || (!data.items.length && !data.parts.length)) return null;

  const refresh = () => void qc.invalidateQueries({ queryKey: key });
  const live = data.items.filter((i) => i.state !== "replaced");
  const old = data.items.filter((i) => i.state === "replaced");
  const managed = data.parts.some((p) => p.rotated);
  const rotate = async () => {
    setRotating(true);
    try {
      await api.post(`/rmm/devices/${device.id}/admin-passwords/rotate`);
      toast("Asked the device for a new password. It is stored here before the device changes to it.");
      setWatching(true);
      setTimeout(() => setWatching(false), 60_000);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setRotating(false);
    }
  };
  return (
    <Card title="Local admin password" help="A unique password for a local administrator account, rotated by a configuration and stored here before the device changes to it."
      actions={canRotate && managed && (
        <Tooltip content={data.connected ? "The device sets a new password now. Asked at most once every 5 minutes." : "The device is offline."}>
          <span><Button size="sm" icon={RotateCw} loading={rotating} disabled={!data.connected} onClick={() => void rotate()}>Rotate now</Button></span>
        </Tooltip>
      )}>
      <div className="space-y-3">
        {data.parts.map((p) => (
          <div key={p.part_id} className="flex items-start gap-2.5">
            <KeySquare className="mt-0.5 size-4 shrink-0 text-ink-400" aria-hidden />
            <div className="min-w-0 flex-1">
              {p.rotation ? <RotationLine r={p.rotation} /> : <p className="text-[12.5px] text-ink-600">Not reported yet</p>}
              <p className="text-[12px] text-ink-500">
                From <Link to={scope.to(`/configurations/${p.configuration_id}`)} className="text-brand-700 hover:underline">{p.configuration_name}</Link>
                {!p.rotated && " · no longer rotated"}
              </p>
              {p.state !== "applied" && <div className="mt-1 flex flex-wrap items-center gap-2"><ConfigStateBadge state={p.state} />{p.detail && <span className="text-[12.5px] text-ink-600">{p.detail}</span>}</div>}
            </div>
          </div>
        ))}
        {live.some((i) => i.state === "unknown") && (
          <p className="rounded-lg bg-amber-50 px-3 py-2 text-[12.5px] text-amber-900">
            The device could not confirm its last change, so one of these two works: try the newer one first. The next rotation settles it.
          </p>
        )}
        {live.length > 0 ? (
          <ul className="divide-y divide-ink-100">
            {live.map((i) => <PasswordRow key={i.id} deviceId={device.id} item={i} canReveal={canReveal} canDelete={user.role === "admin"} onDeleted={refresh} />)}
          </ul>
        ) : <p className="text-[13px] text-ink-500">No password stored yet: the device stores one with its first rotation, once it is online.</p>}
        {old.length > 0 && (
          <div>
            <button type="button" className="text-[12.5px] font-medium text-ink-600 hover:text-ink-900" onClick={() => setOlder((o) => !o)}>
              {older ? "Hide" : "Show"} older passwords ({old.length})
            </button>
            {older && (
              <ul className="mt-2 divide-y divide-ink-100">
                {old.map((i) => <PasswordRow key={i.id} deviceId={device.id} item={i} canReveal={canReveal} canDelete={user.role === "admin"} onDeleted={refresh} />)}
              </ul>
            )}
          </div>
        )}
        {canReveal ? <AuditNote>Every reveal is recorded in the audit log and the device's activity, with your name and the time.</AuditNote>
          : <p className="text-[12px] text-ink-500">Revealing it needs the permission to reveal credentials.</p>}
      </div>
    </Card>
  );
}
