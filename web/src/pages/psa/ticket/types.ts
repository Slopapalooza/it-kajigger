// Ticket shapes from docs/api/psa.md and the small rules the ticket pages share.

export type TicketStatus = "new" | "open" | "on_hold" | "resolved" | "closed";
export type TicketPriority = "low" | "medium" | "high" | "critical";

export type Ticket = {
  id: number; number: number; subject: string; details: string;
  status: TicketStatus; priority: TicketPriority; source: string;
  category: string | null; requester_name: string | null; requester_email: string | null;
  client_id: number | null; contact_id: number | null; device_id: number | null; assigned_to: number | null; created_by: number | null; alert_id: number | null;
  billable: boolean;
  due_at: string | null; first_response_at: string | null; resolved_at: string | null; closed_at: string | null;
  created_at: string; updated_at: string;
  client_name: string | null; contact_name: string | null; assigned_name: string | null; created_by_name: string | null; device_name: string | null;
  reply_count: number; minutes_total: number; last_reply_at: string | null;
  /** Minutes not yet on an invoice (see docs/api/billing.md). */
  minutes_unbilled?: number;
  sla_policy_id: number | null; sla_policy_name?: string | null; response_due_at: string | null; resolve_due_at: string | null;
  sla_paused_at: string | null; sla_response_breached: boolean; sla_resolve_breached: boolean;
};

export type Reply = {
  id: number; ticket_id: number; kind: "public" | "internal" | "system";
  author_user_id: number | null; author_contact_id: number | null; author_name: string | null;
  body: string; minutes_worked: number; created_at: string;
  /** The invoice that billed this reply's time, when it has been billed. */
  invoice_id?: number | null;
  /** How the reply arrived: web (this UI), email, portal, or api. */
  via?: "web" | "email" | "portal" | "api";
};

/** Ticket email about this ticket (the outgoing queue). */
export type TicketEmail = {
  id: number; reply_id: number | null; kind: string; to_addrs: string[]; cc_addrs: string[];
  status: "queued" | "sent" | "failed"; last_error: string | null; attempts: number; created_at: string; sent_at: string | null;
};

export const emailKindLabel: Record<string, string> = {
  requester_created: "Acknowledgement to the requester", requester_reply: "Reply to the requester", requester_resolved: "Resolved notice to the requester",
  tech_assigned: "Assignment notice", tech_client_reply: "Client reply notice", tech_new_ticket: "New ticket notice",
};

export type FileRecord = {
  id: number; client_id: number | null; folder_id: number | null; entity_type: string | null; entity_id: number | null;
  name: string; mime: string; size: number; sha256: string; description: string | null;
  uploaded_by: number | null; created_at: string; client_name: string | null; folder_name: string | null; uploaded_by_name: string | null;
  /** A ticket attachment only technicians see: the client portal neither lists nor serves it. */
  internal?: boolean;
};

export type TicketDetail = Ticket & { replies: Reply[]; attachments: FileRecord[]; watchers: string[]; emails?: TicketEmail[] };

export type TicketSummary = { by_status: Record<TicketStatus, number>; open: number; mine_open: number; unassigned_open: number; overdue: number; sla_breached?: number };

export const STATUSES: TicketStatus[] = ["new", "open", "on_hold", "resolved", "closed"];
export const PRIORITIES: TicketPriority[] = ["low", "medium", "high", "critical"];
export const CATEGORIES = ["Access and accounts", "Email", "Hardware", "Network", "Onboarding", "Printing", "Security", "Software", "Other"];

export const statusLabel: Record<string, string> = { new: "New", open: "Open", on_hold: "On hold", resolved: "Resolved", closed: "Closed" };
export const priorityLabel: Record<string, string> = { low: "Low", medium: "Medium", high: "High", critical: "Critical" };

export const isOpen = (t: Pick<Ticket, "status">) => t.status !== "resolved" && t.status !== "closed";
export const isOverdue = (t: Pick<Ticket, "status" | "due_at">) => isOpen(t) && !!t.due_at && new Date(t.due_at).getTime() < Date.now();

export const fileUrl = (id: number, download = false) => `/api/v1/files/${id}/download${download ? "?download=1" : ""}`;

const INLINE_IMAGE = new Set(["image/png", "image/jpeg", "image/gif", "image/webp"]);
/** True when the server will send the file inline as an image (see "Download" in the API reference). */
export const isImage = (f: Pick<FileRecord, "mime" | "name">) => INLINE_IMAGE.has((f.mime ?? "").split(";")[0]!.trim()) && !/\.(svg|html?|xml|js)$/i.test(f.name);
