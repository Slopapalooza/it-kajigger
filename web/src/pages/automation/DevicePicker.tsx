// Searchable device picker over /rmm/devices. Respects the client scope unless told otherwise.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Monitor, Server } from "lucide-react";
import { useEffect, useState } from "react";
import { OnlineDot } from "@/components/bits";
import { SearchInput } from "@/components/table";
import { Button, Checkbox, cx, ErrorNote, Loading, Modal, useDebounced } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useScope } from "@/lib/scope";

export type PickedDevice = { id: number; hostname: string; display_name: string | null; client_id: number; client_name: string; online: boolean; role: string; os_name: string | null };

export const deviceLabel = (d: { hostname: string; display_name?: string | null }) => d.display_name || d.hostname;

/**
 * Modal that picks one device (`multiple` false: clicking a row confirms) or several (checkboxes and a confirm button).
 * Selections survive searching, so a technician can search twice and keep both results.
 */
export function DevicePickerDialog({ open, onClose, onPick, multiple = false, title, description, confirmLabel = "Continue", initial, allClients, clientId }: {
  open: boolean; onClose: () => void; onPick: (devices: PickedDevice[]) => void; multiple?: boolean; title?: string; description?: string;
  confirmLabel?: string; initial?: PickedDevice[]; /** Ignore the client scope and list every client's devices. */ allClients?: boolean;
  /** List only this client's devices, whatever the page's scope. */ clientId?: number;
}) {
  const scope = useScope();
  const [q, setQ] = useState("");
  const [onlineOnly, setOnlineOnly] = useState(false);
  const [picked, setPicked] = useState<Map<number, PickedDevice>>(new Map());
  const dq = useDebounced(q);
  const query = { ...(clientId ? { client_id: clientId } : allClients ? {} : scope.query), q: dq, online: onlineOnly ? "true" : undefined, sort: "hostname", limit: 200 };
  const { data, error, isLoading } = useQuery({
    queryKey: ["list", "/rmm/devices", "picker", query],
    queryFn: () => api.get<List<PickedDevice>>("/rmm/devices", query),
    enabled: open,
    placeholderData: keepPreviousData,
  });

  useEffect(() => {
    if (!open) return;
    setQ("");
    setOnlineOnly(false);
    setPicked(new Map((initial ?? []).map((d) => [d.id, d])));
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const toggle = (d: PickedDevice) => {
    if (!multiple) {
      onPick([d]);
      return;
    }
    const next = new Map(picked);
    if (next.has(d.id)) next.delete(d.id);
    else next.set(d.id, d);
    setPicked(next);
  };
  const rows = data?.items ?? [];
  const allShown = rows.length > 0 && rows.every((d) => picked.has(d.id));
  const toggleAll = (on: boolean) => {
    const next = new Map(picked);
    for (const d of rows) {
      if (on) next.set(d.id, d);
      else next.delete(d.id);
    }
    setPicked(next);
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={title ?? (multiple ? "Choose devices" : "Choose a device")}
      description={description ?? (scope.client && !allClients ? `Devices of ${scope.client.name}` : "Devices of all clients")}
      footer={multiple ? (
        <>
          <span className="mr-auto text-[13px] text-ink-600">{picked.size ? `${plural(picked.size, "device")} selected` : "Nothing selected"}</span>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={picked.size === 0} onClick={() => onPick([...picked.values()])}>{confirmLabel}</Button>
        </>
      ) : <Button onClick={onClose}>Cancel</Button>}
    >
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <SearchInput value={q} onChange={setQ} placeholder="Search by name, user, or IP…" className="w-80" />
        <Checkbox checked={onlineOnly} onChange={setOnlineOnly} label="Online only" />
      </div>
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : rows.length === 0 ? (
        <p className="py-10 text-center text-[13px] text-ink-500">{dq || onlineOnly ? "No devices match." : "There are no approved devices here yet."}</p>
      ) : (
        <div className="overflow-hidden rounded-lg border border-ink-200">
          {multiple && (
            <div className="flex items-center gap-3 border-b border-ink-100 bg-ink-50/60 px-3 py-1.5 text-[12px] text-ink-600">
              <Checkbox checked={allShown} onChange={toggleAll} label={`Select all ${rows.length} shown`} />
            </div>
          )}
          <ul className="max-h-[46vh] divide-y divide-ink-100 overflow-y-auto">
            {rows.map((d) => {
              const on = picked.has(d.id);
              const Icon = d.role === "server" ? Server : Monitor;
              return (
                <li key={d.id}>
                  <button
                    type="button"
                    onClick={() => toggle(d)}
                    aria-pressed={multiple ? on : undefined}
                    className={cx("flex w-full items-center gap-3 px-3 py-2 text-left hover:bg-ink-50", on && "bg-brand-50/60 hover:bg-brand-50")}
                  >
                    {multiple && (
                      <span className={cx("flex size-4 shrink-0 items-center justify-center rounded border", on ? "border-brand-600 bg-brand-600 text-white" : "border-ink-300 bg-white")}>
                        {on && <svg viewBox="0 0 12 12" className="size-3"><path d="M2.5 6.5l2.5 2.5 4.5-5.5" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" /></svg>}
                      </span>
                    )}
                    <OnlineDot online={d.online} />
                    <Icon className="size-4 shrink-0 text-ink-400" />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium text-ink-900">{deviceLabel(d)}</span>
                      <span className="block truncate text-[12px] text-ink-500">{d.client_name}{d.os_name ? ` · ${d.os_name}` : ""}</span>
                    </span>
                    {!d.online && <span className="text-[12px] text-ink-400">Offline</span>}
                  </button>
                </li>
              );
            })}
          </ul>
          {(data?.total ?? 0) > rows.length && (
            <p className="border-t border-ink-100 bg-ink-50/60 px-3 py-1.5 text-[12px] text-ink-500">Showing the first {rows.length} of {data!.total}. Search to narrow the list.</p>
          )}
        </div>
      )}
    </Modal>
  );
}
