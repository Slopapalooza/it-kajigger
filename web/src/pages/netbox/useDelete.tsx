// Delete with confirmation. When NetBox refuses because other records depend on the object, the reason is shown in
// a dialog of its own instead of a passing toast.
import { ShieldAlert } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Button, Modal, useFeedback } from "@/components/ui";
import { api, ApiError, errorMessage } from "@/lib/api";
import { useNetBoxScope } from "@/lib/scope";
import { lowerLabel, objectsPath, useNbRefresh, type NbRecord, type RegistryEntry } from "./registry";

type Blocked = { name: string; detail: string };

/** Splits NetBox's "Unable to delete object. 2 dependent objects were found: A (1), B (2)" into a lead and the list. */
function splitDetail(detail: string): { lead: string; items: string[] } {
  const i = detail.indexOf(": ");
  if (i < 0 || !/dependent/i.test(detail.slice(0, i))) return { lead: detail, items: [] };
  const items = detail.slice(i + 2).split(/,\s+(?=[^,]*\(\d+\))/).map((s) => s.trim()).filter(Boolean);
  return { lead: detail.slice(0, i) + ":", items };
}

export function useDeleteObject(entry: RegistryEntry | undefined, onDeleted?: (record: NbRecord) => void): { remove: (record: NbRecord) => Promise<void>; dialog: ReactNode } {
  const { clientId } = useNetBoxScope();
  const { toast, confirm } = useFeedback();
  const refresh = useNbRefresh();
  const [blocked, setBlocked] = useState<Blocked | null>(null);

  const remove = async (record: NbRecord) => {
    if (!entry) return;
    const name = String(record.display ?? record.name ?? `#${record.id}`);
    const noun = lowerLabel(entry.label_singular);
    const ok = await confirm({
      title: `Delete ${noun} ${name}?`,
      message: "The record is deleted in NetBox. This cannot be undone.",
      confirmLabel: "Delete",
      danger: true,
    });
    if (!ok) return;
    try {
      await api.del(`${objectsPath(clientId, entry.endpoint)}/${record.id}`);
      toast(`${entry.label_singular} deleted`);
      refresh({ endpoint: entry.endpoint, id: record.id });
      onDeleted?.(record);
    } catch (e) {
      if (e instanceof ApiError && e.code === "netbox_conflict") setBlocked({ name, detail: e.message });
      else toast(errorMessage(e), "error");
    }
  };

  const parts = blocked ? splitDetail(blocked.detail) : null;
  const dialog = (
    <Modal
      open={!!blocked}
      onClose={() => setBlocked(null)}
      size="md"
      title={`${blocked?.name ?? "This record"} cannot be deleted`}
      footer={<Button variant="primary" onClick={() => setBlocked(null)}>OK</Button>}
    >
      <div className="flex gap-3">
        <span className="flex size-9 shrink-0 items-center justify-center rounded-full bg-amber-50 text-amber-600"><ShieldAlert className="size-5" /></span>
        <div className="min-w-0 text-sm text-ink-700">
          <p>NetBox refused the delete because other records still depend on this one. Remove or reassign them first.</p>
          <div className="mt-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            <p className="font-medium">{parts?.lead}</p>
            {parts && parts.items.length > 0 && (
              <ul className="mt-1.5 max-h-56 list-disc space-y-0.5 overflow-y-auto pl-5">
                {parts.items.map((it, i) => <li key={i}>{it}</li>)}
              </ul>
            )}
          </div>
        </div>
      </div>
    </Modal>
  );
  return { remove, dialog };
}
