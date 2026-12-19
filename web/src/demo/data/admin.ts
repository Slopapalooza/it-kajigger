// Administration: API keys, the audit log, code signing, email templates, alert notification channels, single sign-on
// (not set up), ticket email, data retention, and the company logo (none uploaded). The audit log and the ticket email
// logs are built from the other modules' tickets, devices, and alerts, so they tell the same story.

import { AGENT_VERSION, COMPANY, SERVER_VERSION, deviceByName, clientName, previousVersion, users, type DemoDevice } from "./base";
import { contacts, credentials, replies, ticketDetail, tickets, timeEntries, type Ticket } from "./psa";
import { alerts, ghostPolicyOf, policies } from "./rmm";
import { DemoError, daysAgo, get, iso, list, minutesAgo, notSaved, on, unavailable } from "../server";
import { DEMO_CERT } from "./billing";

type Row = Record<string, any>;

const PUBLIC_URL = "https://kajigger.brightline-it.example";
/** Settings > Company (misc.ts): the values of the company placeholders in every email. */
const COMPANY_VALUES: Record<string, string> = {
  company_name: COMPANY, company_phone: "(720) 555-0100", company_email: "help@brightline-it.example", company_website: "https://brightline-it.example",
};

/** Hex digits in the shape of a fingerprint (made up, of no real certificate or key), the same on every load. */
function fakeHex(seed: string, length: number) {
  let h = 2166136261;
  for (const ch of seed) h = Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0;
  let out = "";
  while (out.length < length) {
    h = (Math.imul(h, 1664525) + 1013904223) >>> 0;
    out += (h >>> 8).toString(16).padStart(6, "0");
  }
  return out.slice(0, length);
}

const after = (at: string, seconds: number) => new Date(Date.parse(at) + seconds * 1000).toISOString();
const ticketByNumber = (n: number) => tickets.find((t) => t.number === n);
const contactById = (id: number | null | undefined): Row | undefined => contacts.find((c) => c.id === id);
const deviceNamed = (name: string): DemoDevice | undefined => deviceByName(name);

// ---------------------------------------------------------------- API keys

const apiKeys = [
  { id: 4, name: "Documentation sync script", key_prefix: "kjk_Rt5vLp", user_id: 2, created_at: daysAgo(2), last_used_at: minutesAgo(35), expires_at: daysAgo(-180) },
  { id: 3, name: "Monthly client reports", key_prefix: "kjk_7Qm2Xa", user_id: 1, created_at: daysAgo(64), last_used_at: daysAgo(15.6), expires_at: null },
  { id: 1, name: "Patch report for the weekly review", key_prefix: "kjk_c9HwE3", user_id: 3, created_at: daysAgo(170), last_used_at: daysAgo(3.2), expires_at: daysAgo(-12) },
];

// ---------------------------------------------------------------- code signing

const CERT_SUBJECT = `CN=${COMPANY} Code Signing,O=${COMPANY}`;
const certificate = {
  subject: CERT_SUBJECT, issuer: CERT_SUBJECT, sha256: fakeHex("signing-cert-sha256", 64), sha1: fakeHex("signing-cert-sha1", 40),
  not_before: daysAgo(240), not_after: daysAgo(240 - 1826), self_issued: true, key: "RSA 3072", source: "generated", created_at: daysAgo(240),
};
const signing = {
  mode: "self_signed", certificate, timestamp: true,
  timestamp_urls: ["http://timestamp.digicert.com", "http://timestamp.sectigo.com", "http://timestamp.acs.microsoft.com"],
  trust_on_devices: true,
  publishers: [{
    match: "certificate", subject: CERT_SUBJECT, self_issued: true, current: true, builds: 8, subject_sha256: fakeHex("signing-subject", 64), sha256: certificate.sha256,
  }],
  ready: true, not_ready_reason: null,
  list: { signed: true, seq: 31, key_sha256: fakeHex("publisher-list-key", 64) },
  azure: { endpoint: "", account: "", profile: "", tenant_id: "", client_id: "", has_client_secret: false, certificate: null },
};

// ---------------------------------------------------------------- notification channels

const channels = [
  { id: 2, name: "After-hours paging", type: "webhook", config: {}, min_severity: "critical", enabled: false, has_secret: true, created_at: daysAgo(150) },
  { id: 3, name: "Help desk channel", type: "teams", config: {}, min_severity: "major", enabled: true, has_secret: true, created_at: daysAgo(120) },
  {
    id: 1, name: "On-call email", type: "email", min_severity: "major", enabled: true, has_secret: false, created_at: daysAgo(290),
    // Sends through the outgoing email settings (Microsoft 365 in the demo).
    config: { send_via: "outgoing", to: "oncall@brightline-it.example, alex.morgan@brightline-it.example" },
  },
];

// ---------------------------------------------------------------- ticket email

const NEW_TICKET_TO = "techs@brightline-it.example";
const emailSettings = {
  requester_created: true, requester_reply: true, requester_resolved: true, tech_assigned: true, tech_client_reply: true,
  new_ticket_to: [NEW_TICKET_TO], from_name: `${COMPANY} Support`, signature: `${COMPANY} Support\n(720) 555-0100 · help@brightline-it.example`,
  add_cc_watchers: true, create_contacts: true,
};
const mailbox = {
  id: 1, name: "Help desk", kind: "graph", address: "help@brightline-it.example", imap_host: null, imap_port: null, imap_security: "tls", imap_username: null,
  imap_folder: "INBOX", has_imap_password: false, graph_tenant_id: "5d2e7c40-91ab-4f3e-8c16-0a7b3d9e2f51", graph_client_id: "b81f4a6c-2d93-47e0-a5c8-6e1d0f3b7a29",
  has_graph_secret: true, graph_auth: "certificate",
  graph_certificate: { thumbprint: "616601396AF41E59891D8A10AD09ECF7F8D1E3BF", subject: "IT-Kajigger kajigger.brightline-it.example", not_before: "2026-09-14T15:00:00Z", expires_at: "2028-09-13T15:00:00Z", pem: DEMO_CERT },
  graph_next_certificate: null, send_via_graph: true, default_client_id: null, default_client_name: null, default_priority: "medium", default_category: null,
  enabled: true, last_checked_at: iso(-40), last_error: null, created_at: daysAgo(280), updated_at: daysAgo(30),
};

type Inbound = {
  id: number; mailbox_id: number; mailbox_name: string; message_id: string; from_addr: string; subject: string; outcome: string; note: string | null;
  ticket_id: number | null; ticket_number: number | null; reply_id: number | null; created_at: string;
};

/** What the help desk mailbox received: tickets opened by email, client replies, an out-of-office, and a backup report. */
function inboundLog(): Inbound[] {
  const rows: Omit<Inbound, "id" | "mailbox_id" | "mailbox_name" | "message_id">[] = [];
  const base = { note: null, ticket_id: null, ticket_number: null, reply_id: null };
  for (const t of tickets) {
    if (t.source !== "email" || !t.requester_email) continue;
    rows.push({ ...base, from_addr: t.requester_email, subject: t.subject, outcome: "new_ticket", ticket_id: t.id, ticket_number: t.number, created_at: t.created_at });
  }
  for (const r of replies) {
    if (r.via !== "email" || !r.author_contact_id) continue;
    const t = tickets.find((x) => x.id === r.ticket_id);
    const from = contactById(r.author_contact_id)?.email as string | undefined;
    if (!t || !from) continue;
    rows.push({ ...base, from_addr: from, subject: `Re: [#${t.number}] ${t.subject}`, outcome: "reply", ticket_id: t.id, ticket_number: t.number, reply_id: r.id, created_at: r.created_at });
  }
  // The requester of #1007 was out of the office when the first answer reached her.
  const claims = ticketByNumber(1007);
  const answer = claims && replies.find((r) => r.ticket_id === claims.id && r.kind === "public" && r.author_user_id);
  const requester = contactById(claims?.contact_id);
  if (claims && answer && requester) {
    rows.push({
      ...base, from_addr: requester.email, subject: `Automatic reply: Re: [#${claims.number}] ${claims.subject}`, outcome: "ignored",
      note: "automatic reply, bounce, or list mail", created_at: after(answer.created_at, 50),
    });
  }
  // Today's report of the failed offsite backup (rmm.ts, backup monitor 3), which arrives by email.
  rows.push({
    ...base, from_addr: "backup-reports@bluewater-logistics.example", subject: "[Failed] FS01 offsite (BWL-FS01)", outcome: "backup",
    note: "Backup monitor Offsite copy of BWL-FS01: failed", created_at: minutesAgo(429),
  });
  rows.sort((a, b) => a.created_at.localeCompare(b.created_at));
  return rows
    .map((r, i) => ({ ...r, id: 2300 + i, mailbox_id: mailbox.id, mailbox_name: mailbox.name, message_id: `<${fakeHex(`inbound-${i}`, 24)}@${r.from_addr.split("@")[1]}>` }))
    .reverse();
}

type Outbox = {
  id: number; ticket_id: number; ticket_number: number; reply_id: number | null; kind: string; to_addrs: string[]; cc_addrs: string[]; subject: string;
  status: string; attempts: number; last_error: string | null; created_at: string; sent_at: string | null; next_attempt_at: string | null;
};

/** Ticket email sent in the last three days: the replies each ticket's email log shows (psa.ts), and the notices around them. */
function outbox(): Outbox[] {
  const rows: Outbox[] = [];
  const since = new Date(Date.now() - 3 * 86400_000).toISOString();
  for (const t of tickets) {
    for (const e of ticketDetail(t).emails) {
      if (e.created_at < since) continue;
      rows.push({
        id: e.id, ticket_id: t.id, ticket_number: t.number, reply_id: e.reply_id ?? null, kind: e.kind, to_addrs: e.to_addrs ?? [], cc_addrs: e.cc_addrs ?? [],
        subject: `Re: [#${t.number}] ${t.subject}`, status: e.status, attempts: e.attempts ?? 1, last_error: e.last_error ?? null,
        created_at: e.created_at, sent_at: e.sent_at ?? null, next_attempt_at: null,
      });
    }
  }
  let id = 1000;
  const add = (t: Ticket, kind: string, to: string[], at: string, subject: string, extra: Partial<Outbox> = {}) => {
    rows.push({
      id: ++id, ticket_id: t.id, ticket_number: t.number, reply_id: null, kind, to_addrs: to, cc_addrs: [], subject: `${subject} [#${t.number}] ${t.subject}`.trim(),
      status: "sent", attempts: 1, last_error: null, created_at: at, sent_at: after(at, 3), next_attempt_at: null, ...extra,
    });
  };
  const assigneeEmail = (t: Ticket) => users.find((u) => u.id === t.assigned_to)?.email ?? NEW_TICKET_TO;
  for (const t of tickets) {
    if (t.created_at >= since && (t.source === "email" || t.source === "portal") && t.requester_email) {
      // The label printer requester's mailbox was full, so her acknowledgment bounced.
      const full = t.number === 1017 ? { status: "failed", sent_at: null, last_error: `552 5.2.2 ${t.requester_email}: mailbox full` } : {};
      add(t, "requester_created", [t.requester_email], after(t.created_at, 2), "", full);
      add(t, "tech_new_ticket", [NEW_TICKET_TO], after(t.created_at, 2), "New ticket");
    }
    // Resolved without a reply that says so: the requester hears about it.
    if (t.resolved_at && t.resolved_at >= since && t.requester_email) {
      const saidSo = replies.some((r) => r.ticket_id === t.id && r.kind === "public" && r.author_user_id && Math.abs(Date.parse(r.created_at) - Date.parse(t.resolved_at!)) < 120_000);
      if (!saidSo) add(t, "requester_resolved", [t.requester_email], after(t.resolved_at, 1), "Resolved:");
    }
  }
  for (const r of replies) {
    const t = tickets.find((x) => x.id === r.ticket_id);
    if (!t || !r.author_contact_id || r.created_at < since || (r.via !== "email" && r.via !== "portal")) continue;
    add(t, "tech_client_reply", [assigneeEmail(t)], after(r.created_at, 5), "Client replied:");
  }
  // Alex handed the threat ticket to Priya (the audit log has the change).
  const threat = ticketByNumber(1016);
  if (threat && threat.assigned_to && threat.assigned_to !== 1) add(threat, "tech_assigned", [assigneeEmail(threat)], minutesAgo(118), "Assigned to you:");
  return rows.sort((a, b) => b.created_at.localeCompare(a.created_at) || b.id - a.id);
}

// ---------------------------------------------------------------- email templates

type Placeholder = { name: string; description: string; sample: string };
type Template = {
  key: string; name: string; group: string; description: string; subject: string; body: string; placeholders: Placeholder[]; required: string[];
  reply_marker: boolean; ticket_tag: boolean;
  /** Demo only: the administrator's edited version, when there is one. */
  edited?: { subject: string; body: string; at: string; by: string };
};
const ph = (name: string, description: string, sample: string): Placeholder => ({ name, description, sample });
const MAX_SUBJECT = 300;
const MAX_BODY = 20000;
const REPLY_MARKER = "##- Reply above this line -##";

const companyPlaceholders = [
  ph("company_name", "Your company name (Administration › Settings › Company)", COMPANY_VALUES.company_name),
  ph("company_phone", "Your support phone number", COMPANY_VALUES.company_phone),
  ph("company_email", "Your support email address", COMPANY_VALUES.company_email),
  ph("company_website", "Your website", COMPANY_VALUES.company_website),
];

const statusLabel: Record<string, string> = { new: "New", open: "Open", on_hold: "On hold", resolved: "Resolved", closed: "Closed" };
const longDate = (days: number) => new Date(Date.now() + days * 86400_000).toLocaleDateString("en-US", { month: "long", day: "numeric", year: "numeric" });

let templateCache: Template[] | null = null;
/** The server's templates (server/internal/mail/templates.go), with sample values from the demo's own tickets and clients. */
function templates(): Template[] {
  if (templateCache) return templateCache;
  // Samples come from the reception scanner ticket at Summit Ridge.
  const t = ticketByNumber(1009) ?? tickets[0]!;
  const requester = contactById(t.contact_id);
  const requesterName = (requester?.name as string | undefined) ?? t.requester_name ?? "Tom Ross";
  const requesterEmail = (requester?.email as string | undefined) ?? t.requester_email ?? "tom.ross@summitridge-cpa.example";
  const techReply = replies.find((r) => r.ticket_id === t.id && r.kind === "public" && r.author_user_id);
  const clientReply = replies.find((r) => r.ticket_id === t.id && r.author_contact_id);
  const due = new Date(Date.parse(t.created_at) + 4 * 3600_000).toLocaleString("en-US", {
    weekday: "short", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: "America/Denver", timeZoneName: "short",
  });
  // The alert sample is the open low disk alert on Summit Ridge's file server (rmm.ts).
  const fs = deviceNamed("SRA-FS01");
  const fsAlert = fs && alerts.find((a) => a.device_id === fs.id && a.kind === "disk_free" && a.status !== "resolved");
  const severity = fsAlert?.severity ?? "major";
  const signature = ph("signature", "Ticket email signature (Administration › Ticket email)", emailSettings.signature);
  const link = ph("ticket_link", "Link to the ticket in IT-Kajigger (technicians only)", `${PUBLIC_URL}/tickets/${t.id}`);
  const details = ph("details", "Ticket description (shortened to 4,000 characters)", t.details.slice(0, 4000));
  const requesterNamePh = ph("requester_name", "Requester's full name", requesterName);
  const withTicket = (...extra: Placeholder[]) => [
    ph("ticket_number", "Ticket number", String(t.number)),
    ph("ticket_tag", `Ticket number in brackets, which threads replies: [#${t.number}]`, `[#${t.number}]`),
    ph("ticket_subject", "Ticket subject", t.subject),
    ph("client_name", "Client name", t.client_name),
    ph("status", "Ticket status", statusLabel[t.status] ?? t.status),
    ph("priority", "Ticket priority", t.priority.charAt(0).toUpperCase() + t.priority.slice(1)),
    ...extra,
  ];
  const portal = (link: string) => [
    ph("first_name", "Contact's first name", "Megan"),
    ph("contact_name", "Contact's full name", "Megan Foster"),
    ph("client_name", "Client name", clientName(3) ?? "Bluewater Logistics"),
    ph("portal_title", 'Portal title (Administration › Client portal), else "our support portal"', `${COMPANY} support`),
    ph("link", "One-time sign-in link", link),
  ];
  const ackBody = "Hello{{#requester_first_name}} {{requester_first_name}}{{/requester_first_name}},\n\n" +
    "We received your request and opened ticket #{{ticket_number}}: {{ticket_subject}}.\n" +
    "Reply to this email to add details. Please keep {{ticket_tag}} in the subject.{{#signature}}\n\n{{signature}}{{/signature}}";
  templateCache = [
    {
      key: "ticket_created", name: "New ticket acknowledgment", group: "Tickets to clients",
      description: "Sent to the requester when a ticket is opened, unless it came from an alert.",
      subject: "{{ticket_tag}} {{ticket_subject}}", body: ackBody,
      placeholders: withTicket(ph("requester_first_name", "Requester's first name (empty when unknown)", requesterName.split(" ")[0]!), requesterNamePh, signature),
      required: [], reply_marker: true, ticket_tag: true,
      // Alex added the help desk hours.
      edited: {
        subject: "{{ticket_tag}} {{ticket_subject}}",
        body: ackBody.replace("{{#signature}}", "\n\nOur help desk is staffed Monday to Friday, 7 am to 6 pm Mountain Time. For anything urgent after hours, call {{company_phone}}.{{#signature}}"),
        at: daysAgo(40), by: "Alex Morgan",
      },
    },
    {
      key: "ticket_reply", name: "Technician reply", group: "Tickets to clients",
      description: "A technician's public reply, sent to the requester with watchers copied.",
      subject: "Re: {{ticket_tag}} {{ticket_subject}}",
      body: "{{reply}}\n\n{{author}}{{#resolved}}\n\nThis ticket is now resolved. If something still is not right, reply to this email and it opens again.{{/resolved}}" +
        "{{#signature}}\n\n{{signature}}{{/signature}}\n\nTicket #{{ticket_number}}: {{ticket_subject}}\nStatus: {{status}}",
      placeholders: withTicket(
        ph("reply", "The reply text", techReply?.body ?? "Could you send a photo of the copier's address book entry for your name?"),
        ph("author", "Name of the technician who replied", techReply?.author_name ?? "Priya Shah"),
        ph("resolved", "Set when the reply also resolved the ticket (and resolved emails are on)", "yes"),
        requesterNamePh, signature,
      ),
      required: [], reply_marker: true, ticket_tag: true,
    },
    {
      key: "ticket_resolved", name: "Ticket resolved", group: "Tickets to clients",
      description: "Sent to the requester when a ticket is resolved without a reply that says so.",
      subject: "Resolved: {{ticket_tag}} {{ticket_subject}}",
      body: "Ticket #{{ticket_number}}: {{ticket_subject}} is resolved.\n" +
        "If something still is not right, reply to this email and the ticket opens again.{{#signature}}\n\n{{signature}}{{/signature}}",
      placeholders: withTicket(requesterNamePh, signature), required: [], reply_marker: true, ticket_tag: true,
    },
    {
      key: "ticket_new_tech", name: "New ticket", group: "Tickets to technicians",
      description: "Sent to the new-ticket list for tickets that come in by email, the portal, or the tray icon.",
      subject: "New ticket {{ticket_tag}} {{ticket_subject}}",
      body: "New ticket #{{ticket_number}} from {{requester}} ({{client_name}}), priority {{priority}}:\n\n{{ticket_subject}}\n\n{{details}}\n\nOpen it: {{ticket_link}}",
      placeholders: withTicket(ph("requester", "Requester's name and email address", `${requesterName} <${requesterEmail}>`), details, link),
      required: [], reply_marker: false, ticket_tag: true,
    },
    {
      key: "ticket_assigned", name: "Ticket assigned", group: "Tickets to technicians",
      description: "Sent to a technician when someone else assigns a ticket to them.",
      subject: "Assigned to you: {{ticket_tag}} {{ticket_subject}}",
      body: "{{assigned_by}} assigned ticket #{{ticket_number}} to you.\n\n{{ticket_subject}}\nClient: {{client_name}}\n" +
        "Priority: {{priority}}\nStatus: {{status}}\n\n{{details}}\n\nOpen it: {{ticket_link}}",
      placeholders: withTicket(ph("assigned_by", "Who assigned it", "Alex Morgan"), details, link), required: [], reply_marker: false, ticket_tag: true,
    },
    {
      key: "ticket_client_reply", name: "Client replied", group: "Tickets to technicians",
      description: "Sent to the assignee (or the new-ticket list) when the client replies by email or in the portal.",
      subject: "Client replied: {{ticket_tag}} {{ticket_subject}}",
      body: "{{from}} replied to ticket #{{ticket_number}} ({{ticket_subject}}):\n\n{{reply}}\n\nOpen it: {{ticket_link}}",
      placeholders: withTicket(
        ph("from", "Who replied", `${requesterName} <${requesterEmail}>`),
        ph("reply", "The reply text (shortened to 6,000 characters)", clientReply?.body ?? "Attached the settings export from the copier screen."), link,
      ),
      required: [], reply_marker: false, ticket_tag: true,
    },
    {
      key: "ticket_sla_breach", name: "SLA target missed", group: "Tickets to technicians",
      description: "Sent to the assignee (or the new-ticket list), copying the SLA's escalation list, when a target is missed.",
      subject: "SLA missed: {{ticket_tag}} {{ticket_subject}}",
      body: "{{target}} target missed on ticket #{{ticket_number}} ({{client_name}}, {{priority}} priority, {{status}}).\nIt was due {{due}}.\n\n{{ticket_subject}}\n\nOpen it: {{ticket_link}}",
      placeholders: withTicket(ph("target", "Which target was missed", "First response"), ph("due", "When it was due, in the company time zone", due), link),
      required: [], reply_marker: false, ticket_tag: true,
    },
    {
      key: "invoice", name: "Invoice", group: "Billing",
      description: "Sent with the view-and-pay link when an invoice is sent, to the client's billing email or billing contacts.",
      subject: "Invoice {{invoice_number}} from {{company_name}}",
      body: "Hello,\n\n{{company_name}} has sent you invoice {{invoice_number}} for {{amount_due}}, due {{due_date}}.\n\nView and pay it online:\n{{invoice_link}}\n\nThank you,\n{{company_name}}\n",
      placeholders: [
        ph("invoice_number", "Invoice number", "INV-1012"),
        ph("client_name", "Client name", clientName(3) ?? "Bluewater Logistics"),
        ph("amount_due", "Balance due, with currency", "USD 2,415.00"),
        ph("invoice_total", "Invoice total, with currency", "USD 2,415.00"),
        ph("due_date", "Due date", longDate(30)),
        ph("invoice_link", "Link to view and pay the invoice", `${PUBLIC_URL}/pay/Xq7Lm2Rt9VwB`),
      ],
      required: ["invoice_link"], reply_marker: false, ticket_tag: false,
    },
    {
      key: "quote", name: "Quote", group: "Billing",
      description: "Sent with the link to view, accept, or decline a quote, to its contact or the client's billing email.",
      subject: "Quote {{quote_number}} from {{company_name}}: {{quote_title}}",
      body: "Hello,\n\n{{company_name}} has sent you quote {{quote_number}}, {{quote_title}}, for {{quote_total}}." +
        "{{#valid_until}} It is valid until {{valid_until}}.{{/valid_until}}\n\nView it, and accept or decline it online:\n{{quote_link}}\n\nThank you,\n{{company_name}}\n",
      placeholders: [
        ph("quote_number", "Quote number", "Q-1002"),
        ph("quote_title", "Quote title", "Warehouse wireless upgrade"),
        ph("client_name", "Client name", clientName(3) ?? "Bluewater Logistics"),
        ph("quote_total", "Quote total, with currency", "USD 6,840.00"),
        ph("valid_until", "Expiration date (empty when the quote does not expire)", longDate(27)),
        ph("quote_link", "Link to view, accept, or decline the quote", `${PUBLIC_URL}/quote/Hn3Ks8Pd5ZyC`),
      ],
      required: ["quote_link"], reply_marker: false, ticket_tag: false,
    },
    {
      key: "portal_invite", name: "Portal invitation", group: "Client portal",
      description: "Sent when a technician invites a contact to the client portal. The link works once, for 48 hours.",
      subject: "Your access to {{portal_title}}",
      body: "Hello {{first_name}},\n\nYou can now open and follow support requests for {{client_name}} online.\n" +
        "Sign in with this link (it works once, for 48 hours):\n\n{{link}}\n\nAfter that, ask for a new link on the sign-in page or set a password.\n",
      placeholders: portal(`${PUBLIC_URL}/portal/login?token=kjp_sample`), required: ["link"], reply_marker: false, ticket_tag: false,
    },
    {
      key: "portal_signin", name: "Portal sign-in link", group: "Client portal",
      description: "Sent when a contact asks for a sign-in link on the portal sign-in page. The link works once, for 30 minutes.",
      subject: "Your sign-in link",
      body: "Hello {{first_name}},\n\nSign in to {{portal_title}} with this link. It works once, for 30 minutes:\n\n{{link}}\n\nIf you did not ask for it, ignore this email.\n",
      placeholders: portal(`${PUBLIC_URL}/portal/login?token=kjp_sample`), required: ["link"], reply_marker: false, ticket_tag: false,
    },
    {
      key: "alert", name: "Alert notification", group: "Alerts",
      description: "Sent by email notification channels (Administration › Alert notifications) for alerts at or above the channel's severity.",
      subject: "[{{severity_upper}}] {{title}}{{#device}} on {{device}}{{/device}}",
      body: "{{message}}\n\n{{link}}",
      placeholders: [
        ph("severity", "Severity: info, warning, or critical", severity),
        ph("severity_upper", "Severity in capitals", severity.toUpperCase()),
        ph("title", "Alert title", fsAlert?.title ?? "Low disk space"),
        ph("device", "Device name (empty for alerts that are not about a device)", fs?.hostname ?? "SRA-FS01"),
        ph("client_name", "Client name (empty when unknown)", clientName(fs?.client_id ?? 1) ?? ""),
        ph("message", "Alert details", fsAlert?.message ?? "Volume C: has 9.6 GB free (5%)"),
        ph("link", "Link to the device or alert in IT-Kajigger", `${PUBLIC_URL}/c/${fs?.client_id ?? 1}/devices/${fs?.id ?? 2}`),
      ],
      required: [], reply_marker: false, ticket_tag: false,
    },
  ];
  return templateCache;
}

function templateByKey(key: string): Template {
  const t = templates().find((x) => x.key === key);
  if (!t) throw new DemoError(404, "email template not found", "not_found");
  return t;
}

// The template syntax, as the server parses it: {{name}}, {{#name}}…{{/name}} (only when set), {{^name}}…{{/name}} (only when empty).
type TNode = { kind: "t" | "v" | "#" | "^"; text: string; inner: TNode[] };
const TAG = /\{\{\s*([#^/]?)\s*([a-z][a-z0-9_]*)\s*\}\}/g;

function parseTemplate(s: string): TNode[] {
  const stack: { name: string; kind: "#" | "^" | ""; nodes: TNode[] }[] = [{ name: "", kind: "", nodes: [] }];
  let pos = 0;
  for (const m of s.matchAll(TAG)) {
    const top = stack[stack.length - 1]!;
    const at = m.index ?? 0;
    if (at > pos) top.nodes.push({ kind: "t", text: s.slice(pos, at), inner: [] });
    const op = m[1] ?? "";
    const name = m[2] ?? "";
    if (op === "") top.nodes.push({ kind: "v", text: name, inner: [] });
    else if (op === "#" || op === "^") stack.push({ name, kind: op, nodes: [] });
    else {
      if (stack.length === 1) throw new Error(`{{/${name}}} has no matching {{#${name}}}`);
      if (top.name !== name) throw new Error(`{{/${name}}} closes {{${top.kind}${top.name}}}; close that one first`);
      stack.pop();
      stack[stack.length - 1]!.nodes.push({ kind: top.kind as "#" | "^", text: top.name, inner: top.nodes });
    }
    pos = at + m[0].length;
  }
  if (stack.length > 1) {
    const top = stack[stack.length - 1]!;
    throw new Error(`{{${top.kind}${top.name}}} is not closed with {{/${top.name}}}`);
  }
  if (pos < s.length) stack[0]!.nodes.push({ kind: "t", text: s.slice(pos), inner: [] });
  return stack[0]!.nodes;
}

function renderNodes(nodes: TNode[], vars: Record<string, string>): string {
  return nodes.map((n) => {
    if (n.kind === "t") return n.text;
    if (n.kind === "v") return vars[n.text] ?? "";
    const set = (vars[n.text] ?? "").trim() !== "";
    return set === (n.kind === "#") ? renderNodes(n.inner, vars) : "";
  }).join("");
}

function collectNames(nodes: TNode[], into: Set<string>) {
  for (const n of nodes) {
    if (n.kind !== "t") into.add(n.text);
    collectNames(n.inner, into);
  }
}

/** What the server refuses in an edited subject and body (mail.Template.Validate), or null. */
function templateProblem(t: Template, subject: string, body: string): string | null {
  if (!subject.trim()) return "the subject is empty";
  if (!body.trim()) return "the body is empty";
  if (subject.length > MAX_SUBJECT) return `the subject is longer than ${MAX_SUBJECT} characters`;
  if (body.length > MAX_BODY) return `the body is longer than ${MAX_BODY} characters`;
  if (/[\r\n]/.test(subject)) return "the subject must be one line";
  const known = new Set([...t.placeholders, ...companyPlaceholders].map((p) => p.name));
  const used = new Set<string>();
  for (const [part, s] of [["subject", subject], ["body", body]] as const) {
    let nodes: TNode[];
    try {
      nodes = parseTemplate(s);
    } catch (e) {
      return `in the ${part}: ${(e as Error).message}`;
    }
    for (const n of nodes) if (n.kind === "v") used.add(n.text);
    const names = new Set<string>();
    collectNames(nodes, names);
    const unknown = [...names].filter((n) => !known.has(n)).map((n) => `{{${n}}}`).sort();
    if (unknown.length) return `the ${part} uses ${unknown.join(", ")}, which this email does not have`;
  }
  const missing = t.required.find((r) => !used.has(r));
  return missing ? `keep {{${missing}}}, outside any {{#...}} section: the email is useless without it` : null;
}

/** Renders a subject and body with sample values, adding the reply line and the ticket tag the way the server does. */
function previewTemplate(t: Template, subject: string, body: string) {
  const vars: Record<string, string> = {};
  for (const p of [...t.placeholders, ...companyPlaceholders]) vars[p.name] = p.sample;
  for (const [k, v] of Object.entries(COMPANY_VALUES)) if (v) vars[k] = v;
  let s = renderNodes(parseTemplate(subject), vars).replace(/[\r\n]/g, " ").trim();
  let b = renderNodes(parseTemplate(body), vars);
  const tag = vars.ticket_tag ?? "";
  if (t.ticket_tag && tag && !s.includes(tag)) s = `${tag} ${s}`.trim();
  if (t.reply_marker) b = `${REPLY_MARKER}\n\n${b}`;
  // No logo is uploaded (Settings > Company), so email goes out as plain text only.
  return { subject: s, text: b, html: null };
}

const templateRow = (t: Template) => ({
  key: t.key, name: t.name, group: t.group, description: t.description, customized: !!t.edited, updated_at: t.edited?.at ?? null, updated_by: t.edited?.by ?? null,
});

function templateDetail(t: Template) {
  return {
    ...templateRow(t), subject: t.edited?.subject ?? t.subject, body: t.edited?.body ?? t.body, default_subject: t.subject, default_body: t.body,
    placeholders: t.placeholders, company_placeholders: companyPlaceholders, required: t.required, reply_marker: t.reply_marker, ticket_tag: t.ticket_tag,
    max_subject: MAX_SUBJECT, max_body: MAX_BODY,
  };
}

// ---------------------------------------------------------------- data retention

/** Megabytes as bytes, the way the server reports table sizes. */
const mb = (n: number) => Math.round(n * 1024 ** 2);
type Retention = { key: string; label: string; hint: string; unit: "days" | "hours"; default: number; min: number; max: number; forever: boolean; value: number; rows?: number; bytes?: number };
// The server's categories (server/internal/retention), with what this install stores now. Device metrics were raised
// to 30 days (the audit log has the change); the rest are at their defaults. Condition check jobs share the jobs table,
// so the server shows no size for them.
const retention: Retention[] = [
  { key: "metrics_days", label: "Device metrics", hint: "CPU, memory, disk, and network samples behind the device charts.", unit: "days", default: 14, min: 1, max: 365, forever: false, value: 30, rows: 951_000, bytes: mb(196) },
  { key: "activity_days", label: "Activity feed", hint: "Device and system events on the Activity pages.", unit: "days", default: 180, min: 7, max: 3650, forever: true, value: 180, rows: 41_800, bytes: mb(18.4) },
  { key: "jobs_days", label: "Jobs and their output", hint: "Scripts, installs, and other jobs run on devices, with what they printed.", unit: "days", default: 180, min: 7, max: 3650, forever: true, value: 180, rows: 9_640, bytes: mb(63.2) },
  { key: "condition_jobs_days", label: "Condition check jobs", hint: "Jobs that monitoring conditions run. They are frequent, so they are kept for a shorter time.", unit: "days", default: 7, min: 1, max: 365, forever: false, value: 7 },
  { key: "alerts_days", label: "Resolved alerts", hint: "Counted from when the alert was resolved. Open alerts are always kept.", unit: "days", default: 365, min: 30, max: 3650, forever: true, value: 365, rows: 1_240, bytes: mb(1.6) },
  { key: "backup_runs_days", label: "Backup results", hint: "Results of monitored backup jobs.", unit: "days", default: 400, min: 30, max: 3650, forever: true, value: 400, rows: 486, bytes: mb(0.7) },
  { key: "backup_unmatched_days", label: "Unmatched backup reports", hint: "Reports that no backup monitor claimed, counted from the last one received.", unit: "days", default: 30, min: 1, max: 365, forever: false, value: 30, rows: 2, bytes: 48 * 1024 },
  { key: "preview_hours", label: "Desktop previews", hint: "Screenshots that devices send when their policy turns previews on. Older ones are neither kept nor shown.", unit: "hours", default: 24, min: 1, max: 720, forever: false, value: 24, rows: 126, bytes: mb(22.5) },
  { key: "mail_log_days", label: "Ticket email log", hint: "Received and sent ticket email records (not the ticket replies). Delivery status on old tickets goes with them.", unit: "days", default: 0, min: 90, max: 3650, forever: true, value: 0, rows: 6_930, bytes: mb(9.1) },
  { key: "audit_days", label: "Audit log", hint: "Who changed what. Keep it at least a year; many compliance frameworks expect longer.", unit: "days", default: 0, min: 365, max: 3650, forever: true, value: 0, rows: 23_400, bytes: mb(11.3) },
];

// ---------------------------------------------------------------- audit log

/** Where each technician's requests come from: the office network, and Priya through the VPN from home. */
const TECH_IP: Record<number, string> = { 1: "10.0.10.21", 2: "10.0.80.14", 3: "10.0.10.27", 4: "10.0.10.45" };

type AuditEntry = { ts: string; user: number | null; userName?: string; action: string; type: string; id: string | number | null; client: number | null; summary: string; ip?: string | null };

/** The audit log, from the other modules' records. Built on each request, so alerts acknowledged during the visit show. */
function auditLog() {
  const out: AuditEntry[] = [];
  const add = (ts: string, user: number | null, action: string, type: string, id: string | number | null, client: number | null, summary: string, extra: Partial<AuditEntry> = {}) =>
    out.push({ ts, user, action, type, id, client, summary, ...extra });
  const onDevice = (ts: string, user: number, action: string, name: string, summary: (d: DemoDevice) => string) => {
    const d = deviceNamed(name);
    if (d) add(ts, user, action, "device", d.id, d.client_id, summary(d));
  };
  const onTicket = (ts: string | null | undefined, user: number, action: string, n: number) => {
    const t = ticketByNumber(n);
    if (t) add(ts ?? t.updated_at, user, action, "ticket", t.id, t.client_id, `#${t.number} ${t.subject}`);
  };
  // The Ghost Shell workspaces ghost.ts seeds, as the server records opening them.
  const ghostOpen = (ts: string, user: number, name: string, ticket: number | null) => {
    onDevice(ts, user, "ghost_open", name, (d) => {
      const p = ghostPolicyOf(d).policy;
      const panels = (l: string[]) => (l.length ? l.join(", ") : "nothing");
      return `Opened Ghost Shell on ${d.hostname}${ticket ? ` for ticket #${ticket}` : ""} (read ${panels(p.read)}; change ${panels(p.write)}; terminal ${p.terminal === "system" ? "as SYSTEM" : "off"})`;
    });
  };

  for (const u of users) add(u.last_login_at, u.id, "login", "user", u.id, null, "Signed in");
  ghostOpen(minutesAgo(36), 4, "BWL-APP01", null);
  ghostOpen(minutesAgo(420), 3, "SRA-FS01", 1010);
  ghostOpen(minutesAgo(1620), 2, "HVD-WS-101", 1012);
  ghostOpen(minutesAgo(3000), 3, "SRA-DC01", null);
  onDevice(minutesAgo(112), 2, "run", "SRA-LT-201", (d) => `Ran Antivirus full scan on ${d.hostname}`);
  onDevice(minutesAgo(210), 3, "run", "SRA-FS01", (d) => `Ran Check disk health on ${d.hostname}`);
  onDevice(daysAgo(12), 4, "stop_monitoring", "BWL-FS01", (d) =>
    `${d.hostname}: Stopped monitoring volume E:: USB backup disk. The backup job removes the oldest copies when it fills, so it always looks full.`);
  onTicket(minutesAgo(70), 1, "update", 1015);
  onTicket(minutesAgo(118), 1, "update", 1016);
  onTicket(ticketByNumber(1008)?.resolved_at, 2, "update", 1008);
  onTicket(ticketByNumber(1011)?.created_at, 4, "create", 1011);
  onTicket(ticketByNumber(1004)?.on_hold_at, 4, "update", 1004);
  for (const a of alerts) {
    if (a.acknowledged_by && a.acknowledged_at) add(a.acknowledged_at, a.acknowledged_by, "ack", "alert", a.id, a.client_id, a.title);
  }
  add(minutesAgo(1380), 1, "approve", "patch", "4 patches", 3, "approve 4 patch record(s)");
  const scanAccount = credentials.find((c) => c.client_id === 1 && c.name === "Copier scan service account");
  if (scanAccount) add(minutesAgo(2104), 2, "view_secret", "credential", scanAccount.id, 1, `Revealed secrets of ${scanAccount.name}`);
  const fsTicket = ticketByNumber(1010);
  const archived = fsTicket && timeEntries.find((e) => e.ticket_id === fsTicket.id && !e.reply_id && e.user_id === 3);
  if (archived) add(after(archived.started_at, archived.minutes * 60), 3, "create", "time_entry", archived.id, 1, "Logged time");

  // This morning's server update (core.ts, Server updates), started by Alex; the server records the rest itself.
  const run = "6c1f0e2d-4b3a-4c5d-9e6f-000000000001";
  const started = daysAgo(0.12);
  add(started, 1, "start", "server_update", run, null, `Started updating IT-Kajigger from ${previousVersion(SERVER_VERSION)} to ${SERVER_VERSION}`);
  add(after(started, 9), 1, "start", "maintenance", run, null, `Maintenance mode on while IT-Kajigger is updated to ${SERVER_VERSION}`, { ip: null });
  add(after(started, 44), null, "end", "maintenance", run, null, `Maintenance mode off: the update to ${SERVER_VERSION} succeeded`, { userName: "System" });
  add(after(started, 45), null, "succeeded", "server_update", run, null, `Updated IT-Kajigger from ${previousVersion(SERVER_VERSION)} to ${SERVER_VERSION}`, { userName: "System" });

  add(daysAgo(9.05), 1, "create", "agent_rollout", 7, null, `Started the rollout of agent ${AGENT_VERSION} (pilot)`);
  add(daysAgo(8.6), 1, "promote", "agent_rollout", 7, null, `Promoted the rollout of agent ${AGENT_VERSION}`);
  const baseline = policies().find((p) => p.id === 1);
  if (baseline) add(baseline.updated_at, 1, "update", "policy", baseline.id, null, baseline.name);
  add(daysAgo(6), 1, "update", "setting", "ticket_email", null, "Updated ticket email settings");
  add(daysAgo(8), 1, "update", "notification_channel", 3, null, "Updated notification channel");
  add(daysAgo(16), 1, "update", "setting", "retention", null, "Changed data retention: Device metrics 14 days to 30 days");
  for (const k of apiKeys) add(k.created_at, k.user_id, "create", "api_key", k.id, null, k.name);
  for (const t of templates()) if (t.edited) add(t.edited.at, 1, "update", "email_template", t.key, null, `Edited the ${t.name} email template`);
  add(certificate.created_at, 1, "create", "signing_certificate", certificate.sha256, null,
    `Created the self-signed code-signing certificate ${certificate.subject}, valid until ${certificate.not_after.slice(0, 10)}`);
  add(mailbox.created_at, 1, "create", "mailbox", mailbox.id, null, "Added a ticket mailbox");

  out.sort((a, b) => a.ts.localeCompare(b.ts));
  return out.map((e, i) => ({
    id: 18_400 + i, ts: e.ts, user_id: e.user, user_name: e.userName ?? users.find((u) => u.id === e.user)?.name ?? null,
    client_id: e.client, client_name: clientName(e.client), action: e.action, entity_type: e.type, entity_id: e.id == null ? null : String(e.id),
    summary: e.summary, ip: e.ip !== undefined ? e.ip : e.user ? TECH_IP[e.user] ?? null : null, meta: null,
  }));
}

// ---------------------------------------------------------------- routes

export function register() {
  get("/api-keys", () => {
    const items = apiKeys.map(({ user_id, ...k }) => ({ ...k, user_name: users.find((u) => u.id === user_id)?.name ?? null }));
    return { items, total: items.length };
  });

  get("/audit", (c) => {
    // The server always lists the newest entries first, whatever the table asks for.
    const query = new URLSearchParams(c.query);
    query.delete("sort");
    return list(auditLog(), { ...c, query }, { search: ["summary", "user_name", "entity_type", "action"], filters: ["entity_type", "user_id"], defaultSort: "-ts" });
  });

  get("/rmm/signing", () => signing);
  on("POST", "/rmm/signing/azure/test", () => { throw unavailable("Test signing with Azure"); });

  get("/email-templates", () => {
    const items = templates().map(templateRow);
    return { items, total: items.length };
  });
  get("/email-templates/:key", (c) => templateDetail(templateByKey(c.params.key!)));
  on("POST", "/email-templates/:key/preview", (c) => {
    const t = templateByKey(c.params.key!);
    const subject = String(c.body?.subject ?? "").trim();
    const body = String(c.body?.body ?? "").replace(/\r\n/g, "\n");
    const problem = templateProblem(t, subject, body);
    if (problem) throw new DemoError(400, problem);
    return previewTemplate(t, subject, body);
  });

  get("/rmm/notification-channels", () => {
    const items = [...channels].sort((a, b) => a.name.localeCompare(b.name));
    return { items, total: items.length };
  });
  on("POST", "/rmm/notification-channels/:id/test", () => { throw unavailable("Sending test notifications"); });

  get("/sso/settings", () => ({
    config: { enabled: false, issuer: "", client_id: "", label: "", allowed_domains: [], auto_create: false, default_role_id: 0, password_login: "all", mfa_acr_values: [], username_as_email: false },
    has_client_secret: false, callback_url: `${PUBLIC_URL}/api/v1/auth/sso/callback`, start_url: `${PUBLIC_URL}/api/v1/auth/sso/start`,
  }));
  on("POST", "/sso/test", () => { throw unavailable("Testing an identity provider"); });

  get("/mailboxes/settings", () => ({ settings: { ...emailSettings, new_ticket_to: [...emailSettings.new_ticket_to] }, outgoing_configured: true, smtp_configured: true }));
  get("/mailboxes", () => {
    const week = new Date(Date.now() - 7 * 86400_000).toISOString();
    const items = [{ ...mailbox, messages_7d: inboundLog().filter((r) => r.created_at > week).length }];
    return { items, total: items.length };
  });
  get("/mailboxes/log", () => {
    const items = inboundLog();
    return { items, total: items.length };
  });
  get("/mailboxes/outbox", (c) => {
    const status = c.query.get("status");
    const items = outbox().filter((r) => !status || r.status === status);
    return { items, total: items.length };
  });
  on("POST", "/mailboxes/outbox/:id/retry", () => { throw unavailable("Sending email"); });
  on("POST", "/mailboxes/:id/test", () => { throw unavailable("Reading a mailbox"); });
  on("POST", "/mailboxes/:id/check", () => { throw unavailable("Reading a mailbox"); });
  on("POST", "/mailboxes/:id/certificate", () => { throw notSaved(); });
  on("DELETE", "/mailboxes/:id/certificate/next", () => { throw notSaved(); });

  get("/settings-retention", () => ({ categories: retention }));
  get("/branding", () => ({ logo: null, logo_url: null }));
}
