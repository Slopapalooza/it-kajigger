// BitLocker recovery keys: the table and the audited "show key" dialog, shared by the device page and the fleet-wide search.
import { Eye, KeyRound, ShieldAlert } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Badge, Button, cx, EmptyState, ErrorNote, Modal, Spinner } from "@/components/ui";
import { api } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { CopyButton } from "../psa/common";
import { DeviceLink } from "./parts";

export type RecoveryKey = {
  id: number; device_id: number | null; client_id: number | null; device_name: string; serial: string | null; mount_point: string;
  volume_label: string | null; volume_type: string | null; protector_id: string; active: boolean; first_seen_at: string; last_seen_at: string;
  client_name: string | null; device_exists: boolean; device_online: boolean | null;
};

type Revealed = { id: number; protector_id: string; mount_point: string; device_name: string; recovery_password: string };

/** The key ID as the recovery screen shows it, with the part people read out (the first eight characters) emphasized. */
/**
 * A BitLocker Key ID with its first eight characters (what the recovery screen asks you to match) in bold.
 * `short` shows only those eight below 1280px, with the full ID in the tooltip, so the keys table fits.
 */
export function KeyId({ id, short }: { id: string; short?: boolean }) {
  return (
    <span className="font-mono text-[12.5px] whitespace-nowrap text-ink-600" title={short ? id : undefined}>
      <span className="font-semibold text-ink-900">{id.slice(0, 8)}</span>
      <span className={short ? "max-xl:hidden" : undefined}>{id.slice(8)}</span>
      {short && id.length > 8 && <span className="xl:hidden">…</span>}
    </span>
  );
}

export function RevealKeyDialog({ keyRow, onClose }: { keyRow: RecoveryKey | null; onClose: () => void }) {
  // Asking for the key is what gets recorded, so it happens once per opening. It is not a query: a refresh of the
  // device page (which invalidates every "rmm-" query) must not ask again, and the key stays out of the query cache.
  const keyId = keyRow?.id ?? null;
  const asked = useRef<number | null>(null);
  const [answer, setAnswer] = useState<{ id: number; data?: Revealed; error?: unknown } | null>(null);
  useEffect(() => {
    if (keyId === null) {
      asked.current = null;
      setAnswer(null);
      return;
    }
    if (asked.current === keyId) return;
    asked.current = keyId;
    setAnswer({ id: keyId });
    api.post<Revealed>(`/rmm/recovery-keys/${keyId}/reveal`, {}).then(
      (data) => { if (asked.current === keyId) setAnswer({ id: keyId, data }); },
      (error: unknown) => { if (asked.current === keyId) setAnswer({ id: keyId, error }); },
    );
  }, [keyId]);
  const reveal = answer?.id === keyId ? answer : null;
  const [shown, setShown] = useState(false);
  useEffect(() => setShown(false), [keyId]);
  const password = reveal?.data?.recovery_password ?? "";
  return (
    <Modal
      open={!!keyRow}
      onClose={onClose}
      title="BitLocker recovery key"
      description={keyRow ? `${keyRow.mount_point} on ${keyRow.device_name}` : undefined}
      footer={<Button variant="primary" onClick={onClose}>Done</Button>}
    >
      {keyRow && (
        <div className="space-y-4">
          <div>
            <div className="mb-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Key ID</div>
            <KeyId id={keyRow.protector_id} />
            <p className="mt-1 text-[12.5px] text-ink-500">Check that this matches the Key ID on the recovery screen before reading the key out.</p>
          </div>
          <div>
            <div className="mb-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Recovery key</div>
            {reveal?.error ? <ErrorNote error={reveal.error} /> : !reveal?.data ? (
              <div className="flex items-center gap-2 text-ink-500"><Spinner className="size-4" />Opening the key…</div>
            ) : (
              <div className="rounded-lg border border-ink-200 bg-ink-50/60 p-3">
                <div className={cx("grid grid-cols-4 gap-x-3 gap-y-1.5 font-mono text-[15px] tracking-wide text-ink-900 tabular-nums", !shown && "blur-sm select-none")} aria-hidden={!shown}>
                  {password.split("-").map((group, i) => <span key={i}>{group}</span>)}
                </div>
                <div className="mt-3 flex items-center gap-2">
                  <Button size="sm" icon={Eye} onClick={() => setShown((v) => !v)}>{shown ? "Hide" : "Show"}</Button>
                  <CopyButton text={password} label="Copy key" />
                </div>
              </div>
            )}
          </div>
          <p className="flex items-start gap-2 text-[12.5px] text-ink-500">
            <ShieldAlert className="mt-0.5 size-3.5 shrink-0 text-amber-600" />
            Opening this key was recorded in the audit log and on the device's activity.
          </p>
        </div>
      )}
    </Modal>
  );
}

/** `bare` leaves out the table's own border, for a table placed inside a card that already has one. */
export function RecoveryKeyTable({ keys, canWrite, showDevice, empty, bare }: { keys: RecoveryKey[]; canWrite: boolean; showDevice?: boolean; empty?: ReactNode; bare?: boolean }) {
  const [open, setOpen] = useState<RecoveryKey | null>(null);
  if (keys.length === 0) return <>{empty ?? <EmptyState icon={KeyRound} title="No recovery keys stored" />}</>;
  // With the device column (the all-keys page) the table must fit beside the sidebar at 1024px: Last seen moves to
  // 1280px and wider, and Key IDs show their first eight characters there.
  const lastSeen = showDevice ? "xl:table-cell" : "lg:table-cell";
  return (
    <>
      <div className={bare ? "overflow-x-auto" : "overflow-x-auto rounded-lg border border-ink-200 bg-white"}>
        <table className="w-full text-left text-[13.5px]">
          <thead>
            <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
              {showDevice && <th className="px-3 py-2">Device</th>}
              <th className="px-3 py-2">Volume</th>
              <th className="px-3 py-2">Key ID</th>
              <th className="px-3 py-2">Status</th>
              <th className={cx("hidden px-3 py-2", showDevice ? "min-[1600px]:table-cell" : "lg:table-cell")}>Stored</th>
              <th className={cx("hidden px-3 py-2", lastSeen)}>Last seen</th>
              <th className="px-3 py-2" />
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => (
              <tr key={k.id} className="border-b border-ink-100 last:border-0">
                {showDevice && (
                  <td className="px-3 py-2">
                    {k.device_exists
                      ? <DeviceLink id={k.device_id} clientId={k.client_id} name={k.device_name} online={!!k.device_online} tab="encryption" />
                      : <span className="text-ink-800">{k.device_name} <Badge tone="gray">Device removed</Badge></span>}
                    <div className="text-[12px] text-ink-500">{[k.client_name, k.serial && `Serial ${k.serial}`].filter(Boolean).join(" · ")}</div>
                  </td>
                )}
                <td className="px-3 py-2 whitespace-nowrap">
                  <span className="font-medium text-ink-900">{k.mount_point}</span>
                  {k.volume_label && <span className="ml-1.5 text-ink-500">{k.volume_label}</span>}
                </td>
                <td className="px-3 py-2"><KeyId id={k.protector_id} short={showDevice} /></td>
                <td className="px-3 py-2">
                  {k.active ? <Badge tone="green" dot>In use</Badge> : <Badge tone="gray">No longer in use</Badge>}
                </td>
                <td className={cx("hidden px-3 py-2 whitespace-nowrap text-ink-600", showDevice ? "min-[1600px]:table-cell" : "lg:table-cell")}>{fmtDateTime(k.first_seen_at)}</td>
                <td className={cx("hidden px-3 py-2 whitespace-nowrap text-ink-600", lastSeen)}>{fmtDateTime(k.last_seen_at)}</td>
                <td className="px-3 py-2 text-right whitespace-nowrap">
                  {canWrite && <Button size="sm" icon={KeyRound} onClick={() => setOpen(k)}>Show key</Button>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <RevealKeyDialog keyRow={open} onClose={() => setOpen(null)} />
    </>
  );
}
