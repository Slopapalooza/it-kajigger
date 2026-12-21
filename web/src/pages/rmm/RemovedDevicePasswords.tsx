// BitLocker page, Recovery keys tab, "Device removed": local administrator passwords kept after their device record
// was deleted (docs/api/rmm.md "Local administrator passwords", GET /rmm/admin-passwords?orphaned=1). Reveal is
// audited and hides after a minute, as on the device page; only admins can delete one.
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { Eye, Trash2 } from "lucide-react";
import { Badge, Button, cx, ErrorNote, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import type { AdminPasswordRow } from "@/lib/configurations";
import { fmtDate, fmtDateTime, plural, timeAgo } from "@/lib/format";
import { useCan, useScope, useUser } from "@/lib/scope";
import { AuditNote, RevealTimer, SecretField, useReveal } from "../psa/SecretField";
import { ADMIN_PASSWORD_STATE } from "./device/AdminPasswordCard";

const COLUMNS = 5;

function PasswordRow({ item, canReveal, canDelete, onDeleted }: { item: AdminPasswordRow; canReveal: boolean; canDelete: boolean; onDeleted: () => void }) {
  const { secret, left, busy, error, reveal, hide } = useReveal<{ password: string }>(`/rmm/admin-passwords/${item.id}/reveal`);
  const { confirm, toast } = useFeedback();
  const s = ADMIN_PASSWORD_STATE[item.state];
  const remove = async () => {
    if (!(await confirm({
      title: "Delete this stored password?", confirmLabel: "Delete", danger: true,
      message: `The device record of ${item.device_name} is gone, so this is the only copy. Once deleted it can never be revealed again.`,
    }))) return;
    try {
      await api.del(`/rmm/admin-passwords/${item.id}`);
      toast("Stored password deleted");
      onDeleted();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const open = !!secret || error != null;
  return (
    <>
      <tr className={cx("border-b border-ink-100", open ? "border-b-0" : "last:border-0")}>
        <td className="px-3 py-2">
          <span className="text-ink-800">{item.device_name} <Badge tone="gray">Device removed</Badge></span>
          <div className="text-[12px] text-ink-500">{[item.client_name, item.serial && `Serial ${item.serial}`].filter(Boolean).join(" · ")}</div>
        </td>
        <td className="px-3 py-2">
          <span className="font-medium text-ink-900">{item.account_name}</span>
          {item.builtin && <span className="ml-1.5 text-ink-500">built-in</span>}
          {item.configuration_name && <div className="text-[12px] text-ink-500">From {item.configuration_name}</div>}
        </td>
        <td className="px-3 py-2"><Tooltip content={s.help}><span><Badge tone={s.tone} dot>{s.label}</Badge></span></Tooltip></td>
        <td className="hidden px-3 py-2 whitespace-nowrap text-ink-600 lg:table-cell">
          {item.set_at ? <>Set <Tooltip content={fmtDateTime(item.set_at)}><span>{timeAgo(item.set_at)}</span></Tooltip></> : <>Stored {timeAgo(item.escrowed_at)}</>}
          {item.state === "replaced" && item.delete_after && <div className="text-[12px] text-ink-500">Kept until {fmtDate(item.delete_after)}</div>}
        </td>
        <td className="px-3 py-2 text-right whitespace-nowrap">
          {canReveal && !secret && <Button size="sm" icon={Eye} loading={busy} onClick={() => void reveal()}>Reveal</Button>}
          {canDelete && <Button size="sm" variant="ghost" icon={Trash2} onClick={() => void remove()} aria-label={`Delete the stored password of ${item.device_name}`}>Delete</Button>}
        </td>
      </tr>
      {open && (
        <tr className="border-b border-ink-100 last:border-0">
          <td colSpan={COLUMNS} className="px-3 pb-3">
            {secret && (
              <div className="max-w-xl space-y-2">
                <SecretField label={`Password of ${item.account_name} on ${item.device_name}`} value={secret.password} startVisible />
                <RevealTimer left={left} onHide={hide} />
              </div>
            )}
            {error != null && <ErrorNote error={error} />}
          </td>
        </tr>
      )}
    </>
  );
}

/** Stored local administrator passwords of deleted device records; nothing when there are none. `q` is the keys search. */
export function RemovedDevicePasswords({ q }: { q: string }) {
  const scope = useScope();
  const qc = useQueryClient();
  const canReveal = useCan("credentials.reveal");
  const canDelete = useUser().role === "admin";
  const key = ["rmm-admin-passwords-orphaned", scope.clientId ?? 0, q];
  const { data, error } = useQuery({
    queryKey: key,
    queryFn: ({ signal }) => api.get<{ items: AdminPasswordRow[]; total: number }>("/rmm/admin-passwords", { ...scope.query, orphaned: 1, q: q || undefined, limit: 200 }, signal),
    placeholderData: keepPreviousData,
  });
  if (error) return <div className="mt-4"><ErrorNote error={error} /></div>;
  const items = data?.items ?? [];
  if (!items.length) return null;
  return (
    <section className="mt-4 overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card" aria-labelledby="removed-device-passwords">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-ink-100 px-3 py-2.5">
        <h2 id="removed-device-passwords" className="text-[14px] font-semibold text-ink-900">Local admin passwords of removed devices</h2>
        <span className="text-[12.5px] text-ink-500 tabular-nums">{plural(data!.total, "password")}{data!.total > items.length ? `, showing ${items.length}` : ""}</span>
        <span className="ml-auto text-[12.5px] text-ink-500">Kept after a device record is deleted, in case the computer comes back.</span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left text-[13.5px]">
          <thead>
            <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
              <th className="px-3 py-2">Device</th>
              <th className="px-3 py-2">Account</th>
              <th className="px-3 py-2">Status</th>
              <th className="hidden px-3 py-2 lg:table-cell">Changed</th>
              <th className="px-3 py-2" />
            </tr>
          </thead>
          <tbody>
            {items.map((i) => <PasswordRow key={i.id} item={i} canReveal={canReveal} canDelete={canDelete} onDeleted={() => void qc.invalidateQueries({ queryKey: ["rmm-admin-passwords-orphaned"] })} />)}
          </tbody>
        </table>
      </div>
      <div className="border-t border-ink-100 px-3 py-2">
        {canReveal ? <AuditNote>Every reveal is recorded in the audit log and the client's activity, with your name and the time.</AuditNote>
          : <p className="text-[12px] text-ink-500">Revealing one needs the permission to reveal credentials.</p>}
      </div>
    </section>
  );
}
