// Record pickers used across the service desk and documentation forms.
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { priorityTone, StatusBadge, ticketStatusTone } from "@/components/bits";
import type { FieldDef } from "@/components/form";
import { SearchInput } from "@/components/table";
import { cx, Select, Spinner, useDebounced } from "@/components/ui";
import { api, type List, type Query } from "@/lib/api";
import type { Row } from "./common";

/** Options for a picker. Shares the "lookup" cache key prefix with LookupSelect so saves refresh both. */
export function useOptions<T = Row>(path: string, query: Query = {}, enabled = true) {
  return useQuery({
    queryKey: ["lookup", path, query],
    queryFn: () => api.get<List<T>>(path, { limit: 500, ...query }),
    staleTime: 30_000,
    enabled,
  });
}

type PickerProps = {
  value: number | null | undefined;
  onChange: (id: number | null) => void;
  placeholder?: string;
  required?: boolean;
  disabled?: boolean;
  className?: string;
};

function RemoteSelect({ path, query, label, enabled = true, value, onChange, placeholder = "None", required, disabled, className }: PickerProps & {
  path: string; query?: Query; label: (row: Row) => string; enabled?: boolean;
}) {
  const { data, isLoading } = useOptions(path, query, enabled);
  const items = enabled ? (data?.items ?? []) : [];
  return (
    <Select className={className} value={value ?? ""} required={required} disabled={disabled || !enabled} onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}>
      <option value="">{isLoading && enabled ? "Loading…" : placeholder}</option>
      {items.map((o) => <option key={o.id} value={o.id}>{label(o)}</option>)}
    </Select>
  );
}

export type Technician = { id: number; name: string; email: string; role: string; disabled: boolean };

export function useTechnicians() {
  const { data } = useOptions<Technician>("/users");
  return (data?.items ?? []).filter((u) => !u.disabled).sort((a, b) => a.name.localeCompare(b.name));
}

/** Assignee picker: active technicians. */
export function UserSelect({ value, onChange, placeholder = "Unassigned", disabled, className }: PickerProps) {
  const users = useTechnicians();
  return (
    <Select className={className} value={value ?? ""} disabled={disabled} onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}>
      <option value="">{placeholder}</option>
      {users.map((u) => <option key={u.id} value={u.id}>{u.name}</option>)}
    </Select>
  );
}

export function ClientSelect(props: PickerProps) {
  return <RemoteSelect path="/clients/" query={{ sort: "name" }} label={(c) => c.name} placeholder="Choose a client" {...props} />;
}

/** Contacts of one client. Disabled until a client is known. */
export function ContactSelect({ clientId, ...props }: PickerProps & { clientId: number | null | undefined }) {
  return (
    <RemoteSelect
      path="/contacts" query={{ client_id: clientId ?? undefined, sort: "name" }} enabled={!!clientId}
      label={(c) => (c.title ? `${c.name} (${c.title})` : c.name)} placeholder={clientId ? "No contact" : "Choose a client first"} {...props}
    />
  );
}

export const deviceLabel = (d: Row) => (d.display_name ? `${d.display_name} (${d.hostname})` : d.hostname);

/** Managed devices of one client. Disabled until a client is known. */
export function DeviceSelect({ clientId, ...props }: PickerProps & { clientId: number | null | undefined }) {
  return (
    <RemoteSelect
      path="/rmm/devices" query={{ client_id: clientId ?? undefined, sort: "hostname" }} enabled={!!clientId}
      label={deviceLabel} placeholder={clientId ? "No device" : "Choose a client first"} {...props}
    />
  );
}

/** Vendors of one client plus the shared (MSP-wide) vendors. */
export function VendorSelect({ clientId, ...props }: PickerProps & { clientId: number | null | undefined }) {
  return (
    <RemoteSelect
      path="/vendors" query={clientId ? { client_id: clientId, include_global: 1, sort: "name" } : { global: 1, sort: "name" }}
      label={(v) => (v.client_id ? v.name : `${v.name} (shared)`)} placeholder="None" {...props}
    />
  );
}

// ---------------------------------------------------------------- field definitions for RecordForm

/** Contact lookup that follows the form's client. Hidden until a client is chosen. */
export function contactField(name = "contact_id", label = "Contact"): FieldDef {
  return {
    name, label, type: "custom", when: (v) => !!v.client_id,
    render: (value, set, values) => <ContactSelect clientId={values.client_id} value={value} onChange={set} />,
  };
}

export function deviceField(name = "device_id", label = "Device"): FieldDef {
  return {
    name, label, type: "custom", when: (v) => !!v.client_id,
    render: (value, set, values) => <DeviceSelect clientId={values.client_id} value={value} onChange={set} />,
  };
}

export function vendorField(name = "vendor_id", label = "Vendor", extra: Partial<FieldDef> = {}): FieldDef {
  return {
    name, label, type: "custom", when: (v) => !!v.client_id,
    render: (value, set, values) => <VendorSelect clientId={values.client_id} value={value} onChange={set} />,
    ...extra,
  };
}

// ---------------------------------------------------------------- ticket picker (merge)

export type TicketHit = { id: number; number: number; subject: string; status: string; priority: string; contact_name: string | null; requester_name: string | null; updated_at: string };

/** Search-as-you-type list of tickets for one client. Closed tickets and `excludeId` are left out. */
export function TicketPicker({ clientId, excludeId, value, onChange }: {
  clientId: number | null; excludeId?: number; value: number | null; onChange: (t: TicketHit | null) => void;
}) {
  const [q, setQ] = useState("");
  const dq = useDebounced(q);
  const { data, isLoading, error } = useQuery({
    queryKey: ["ticket-picker", clientId, dq],
    queryFn: () => api.get<List<TicketHit>>("/tickets", { client_id: clientId ?? undefined, q: dq, status: "new,open,on_hold,resolved", sort: "-updated_at", limit: 30 }),
  });
  const items = (data?.items ?? []).filter((t) => t.id !== excludeId);
  return (
    <div>
      {/* Enter picks the ticket whose number was typed, or the only match. */}
      <div onKeyDown={(e) => {
        if (e.key !== "Enter") return;
        const n = Number(q.trim().replace(/^#/, ""));
        const hit = items.find((t) => t.number === n) ?? (items.length === 1 ? items[0] : undefined);
        if (hit) { e.preventDefault(); onChange(hit); }
      }}>
        <SearchInput value={q} onChange={setQ} placeholder="Search by subject, number, or requester…" className="w-full" />
      </div>
      <div className="mt-2 max-h-72 overflow-y-auto rounded-lg border border-ink-200">
        {isLoading ? (
          <div className="flex justify-center py-8"><Spinner /></div>
        ) : error ? (
          <p className="px-3 py-6 text-center text-[13px] text-red-700">Could not load tickets.</p>
        ) : items.length === 0 ? (
          <p className="px-3 py-6 text-center text-[13px] text-ink-500">{dq ? "No tickets match." : "This client has no other tickets that can take a merge."}</p>
        ) : (
          <ul className="divide-y divide-ink-100">
            {items.map((t) => (
              <li key={t.id}>
                <button
                  type="button"
                  onClick={() => onChange(value === t.id ? null : t)}
                  aria-pressed={value === t.id}
                  className={cx("flex w-full items-center gap-3 px-3 py-2 text-left hover:bg-ink-50", value === t.id && "bg-brand-50 hover:bg-brand-50")}
                >
                  <span className={cx("flex size-4 shrink-0 items-center justify-center rounded-full border", value === t.id ? "border-brand-600" : "border-ink-300")}>
                    {value === t.id && <span className="size-2 rounded-full bg-brand-600" />}
                  </span>
                  <span className="w-12 shrink-0 text-[13px] text-ink-500 tabular-nums">#{t.number}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-sm text-ink-900">{t.subject}</span>
                    {(t.contact_name || t.requester_name) && <span className="block truncate text-[12px] text-ink-500">{t.contact_name ?? t.requester_name}</span>}
                  </span>
                  <StatusBadge value={t.priority} tones={priorityTone} dot={false} />
                  <StatusBadge value={t.status} tones={ticketStatusTone} />
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
