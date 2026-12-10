// "New ticket" dialog. Opened from the ticket board, the top bar (?new=1), a device (?device_id=), or a contact (?contact_id=).
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router";
import { blankValue, CustomFieldInputs, customFieldPayload } from "@/components/CustomFieldsCard";
import { MarkdownEditor } from "@/components/markdown";
import { Button, Checkbox, ErrorNote, Field, Input, Modal, Select, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useInvalidate, useMode, useScope } from "@/lib/scope";
import { useCustomFieldDefs } from "@/pages/automation/CustomFields";
import { fromLocalInput } from "./common";
import { ClientSelect, ContactSelect, DeviceSelect, UserSelect } from "./pickers";
import { CategoryInput } from "./ticket/categories";
import { BILLABLE_HELP, CATEGORY_HELP, DUE_HELP } from "./ticket/Sidebar";
import { PRIORITIES, priorityLabel, type TicketDetail, type TicketPriority } from "./ticket/types";

export type NewTicketPrefill = { device_id?: number; contact_id?: number; project_id?: number };

type Draft = {
  client_id: number | null; contact_id: number | null; device_id: number | null; assigned_to: number | null;
  subject: string; details: string; priority: TicketPriority; category: string; billable: boolean; due: string;
  /** Custom field values by key; fields not touched yet are absent. */
  cf: Record<string, unknown>;
};

const blank = (clientId?: number): Draft => ({
  client_id: clientId ?? null, contact_id: null, device_id: null, assigned_to: null,
  subject: "", details: "", priority: "medium", category: "", billable: false, due: "", cf: {},
});

export function NewTicketDialog({ open, onClose, prefill }: { open: boolean; onClose: () => void; prefill?: NewTicketPrefill }) {
  const scope = useScope();
  const { single } = useMode(); // nothing is billed in single company mode
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const qc = useQueryClient();
  const [d, setD] = useState<Draft>(blank(scope.clientId));
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setD((cur) => ({ ...cur, [k]: v }));
  const defs = useCustomFieldDefs("ticket");
  const customFields = (defs.data?.items ?? []).filter((f) => f.technicians === "edit");
  const cfValues = { ...Object.fromEntries(customFields.map((f) => [f.key, blankValue(f)])), ...d.cf };

  // Reset on open, then resolve the client of a prefilled device or contact so the pickers can load.
  useEffect(() => {
    if (!open) return;
    setError(null);
    setD({ ...blank(scope.clientId), device_id: prefill?.device_id ?? null, contact_id: prefill?.contact_id ?? null });
    let stale = false;
    const lookup = prefill?.device_id ? `/rmm/devices/${prefill.device_id}` : prefill?.contact_id ? `/contacts/${prefill.contact_id}` : null;
    if (lookup) {
      api.get<{ client_id: number | null }>(lookup)
        .then((rec) => {
          if (stale) return;
          if (scope.clientId && rec.client_id !== scope.clientId) setD((cur) => ({ ...cur, device_id: null, contact_id: null }));
          else if (rec.client_id) setD((cur) => ({ ...cur, client_id: rec.client_id }));
        })
        .catch(() => {
          if (!stale) setD((cur) => ({ ...cur, device_id: null, contact_id: null }));
        });
    }
    return () => { stale = true; };
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!d.client_id) return setError(new Error("Choose the client this ticket is for."));
    if (!d.subject.trim()) return setError(new Error("Enter a subject."));
    const due = d.due ? fromLocalInput(d.due) : null;
    if (d.due && !due) return setError(new Error("The due date is not valid."));
    setBusy(true);
    setError(null);
    try {
      const t = await api.post<TicketDetail>("/tickets", {
        client_id: d.client_id, contact_id: d.contact_id, device_id: d.device_id, assigned_to: d.assigned_to,
        subject: d.subject.trim(), details: d.details, priority: d.priority, category: d.category.trim() || null,
        billable: d.billable, due_at: due, ...(prefill?.project_id ? { project_id: prefill.project_id } : {}),
        custom_fields: customFieldPayload(customFields, cfValues, true),
      });
      qc.setQueryData(["ticket", String(t.id)], t);
      toast(`Ticket #${t.number} created`);
      invalidate("list", "tickets-summary", "nav-counts", "client-overview", "dashboard");
      onClose();
      navigate(scope.to(`/tickets/${t.id}`));
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title="New ticket"
      description={scope.client ? `For ${scope.client.name}` : undefined}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="new-ticket-form" loading={busy}>Create ticket</Button>
        </>
      }
    >
      <form id="new-ticket-form" onSubmit={submit} className="space-y-3.5">
        <div className="grid gap-x-4 gap-y-3.5 sm:grid-cols-2">
          {!scope.clientId && (
            <Field label="Client" required>
              <ClientSelect value={d.client_id} required onChange={(id) => setD((cur) => ({ ...cur, client_id: id, contact_id: null, device_id: null }))} />
            </Field>
          )}
          <Field label="Contact" className={scope.clientId ? "sm:col-span-2" : undefined}>
            <ContactSelect clientId={d.client_id} value={d.contact_id} onChange={(id) => set("contact_id", id)} />
          </Field>
          <Field label="Subject" required className="sm:col-span-2">
            <Input value={d.subject} required maxLength={300} autoFocus onChange={(e) => set("subject", e.target.value)} placeholder="Short summary of the issue" />
          </Field>
          <div className="sm:col-span-2">
            <span className="mb-1 block text-[13px] font-medium text-ink-700">Details</span>
            <MarkdownEditor value={d.details} onChange={(v) => set("details", v)} rows={7} placeholder="What happened, what was tried, and anything needed to reproduce it." />
          </div>
          <Field label="Priority">
            <Select value={d.priority} onChange={(e) => set("priority", e.target.value as TicketPriority)}>
              {PRIORITIES.map((p) => <option key={p} value={p}>{priorityLabel[p]}</option>)}
            </Select>
          </Field>
          <Field label="Category" help={CATEGORY_HELP}>
            <CategoryInput id="ticket-categories" value={d.category} onChange={(v) => set("category", v)} />
          </Field>
          <Field label="Assignee">
            <UserSelect value={d.assigned_to} onChange={(id) => set("assigned_to", id)} />
          </Field>
          <Field label="Device">
            <DeviceSelect clientId={d.client_id} value={d.device_id} onChange={(id) => set("device_id", id)} />
          </Field>
          <Field label="Due" help={DUE_HELP}>
            <Input type="datetime-local" value={d.due} onChange={(e) => set("due", e.target.value)} />
          </Field>
          <div className="flex items-end pb-2">
            {!single && <Checkbox checked={d.billable} onChange={(v) => set("billable", v)} label="Billable" help={BILLABLE_HELP} />}
          </div>
          {customFields.length > 0 && (
            <div className="mt-1 -mb-1 border-b border-ink-100 pb-1 text-[11px] font-semibold tracking-wider text-ink-400 uppercase sm:col-span-2">Custom fields</div>
          )}
          <CustomFieldInputs fields={customFields} values={cfValues} onChange={(k, v) => setD((cur) => ({ ...cur, cf: { ...cur.cf, [k]: v } }))} />
        </div>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}
