// Audit log: what technicians did, when, and from where. Follows the client scope.
import { ScrollText } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, EmptyState, PageHeader, Select, Tooltip, type Tone } from "@/components/ui";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { useIsAdmin, useScope } from "@/lib/scope";
import { ScopeNote } from "@/layout/AppShell";

type Entry = {
  id: number; ts: string; user_id: number | null; user_name: string | null; client_id: number | null; client_name: string | null;
  action: string; entity_type: string; entity_id: string | null; summary: string | null; ip: string | null;
};

/** Record types the server writes to the audit log, with the page that shows the record when there is one. */
const ENTITY_TYPES: { value: string; label: string; href?: (id: string, clientId: number | null) => string }[] = [
  { value: "user", label: "Technician" },
  { value: "client", label: "Client", href: (id) => `/c/${id}` },
  { value: "client_export", label: "Client export", href: (_, c) => `${c ? `/c/${c}` : ""}/client-export` },
  { value: "device", label: "Device", href: (id, c) => `${c ? `/c/${c}` : ""}/devices/${id}` },
  { value: "device group", label: "Device group" },
  { value: "job", label: "Job" },
  { value: "script", label: "Script", href: (id) => `/scripts/${id}` },
  { value: "scheduled task", label: "Scheduled task" },
  { value: "policy", label: "Policy", href: (id) => `/policies/${id}` },
  { value: "client_policies", label: "Client default policies", href: (id) => `/c/${id}/settings` },
  { value: "patch_rule", label: "Patch approval rule" },
  { value: "patch_override", label: "Patch override (before approval rules)" },
  { value: "enrollment_token", label: "Enrollment token" },
  { value: "agent_release", label: "Agent build" },
  { value: "notification_channel", label: "Notification channel" },
  { value: "api_key", label: "API key" },
  { value: "role", label: "Role" },
  { value: "setting", label: "Setting" },
  { value: "ticket", label: "Ticket", href: (id) => `/tickets/${id}` },
  { value: "project", label: "Project", href: (id) => `/projects/${id}` },
  { value: "invoice", label: "Invoice", href: (id) => `/invoices/${id}` },
  { value: "quote", label: "Quote", href: (id) => `/quotes/${id}` },
  { value: "credential", label: "Credential" },
  { value: "document", label: "Document" },
  { value: "contact", label: "Contact" },
  { value: "remote_session", label: "Remote session" },
  { value: "agent_rollout", label: "Agent rollout" },
  { value: "signing_certificate", label: "Signing certificate" },
  { value: "server_update", label: "Server update" },
  { value: "maintenance", label: "Maintenance mode" },
  { value: "sla_policy", label: "SLA policy" },
  { value: "business_calendar", label: "Business hours" },
  { value: "mailbox", label: "Ticket mailbox" },
  { value: "device_folder", label: "Device folder" },
  { value: "folder_template", label: "Default device folders" },
  { value: "email_template", label: "Email template" },
  { value: "custom_field", label: "Custom field" },
  { value: "backup_monitor", label: "Backup monitor" },
  { value: "recovery_key", label: "BitLocker recovery key" },
  { value: "agreement", label: "Agreement" },
  { value: "payment", label: "Payment" },
  { value: "purchase", label: "Purchase" },
  { value: "recurring_invoice", label: "Recurring invoice" },
  { value: "time_entry", label: "Time entry" },
  { value: "domain", label: "Domain" },
  { value: "certificate", label: "Certificate" },
  { value: "file", label: "File" },
  { value: "alert", label: "Alert" },
  { value: "jit_request", label: "Admin access request" },
  { value: "jit_lease", label: "Admin access lease" },
  { value: "jit_rule", label: "Admin access rule" },
  { value: "jit_settings", label: "Admin access settings" },
];
const typeInfo = (t: string) => ENTITY_TYPES.find((x) => x.value === t);
/** A record type the list above does not name: "jit_catalog_item" reads "Admin access catalog item". */
const typeLabel = (t: string) => typeInfo(t)?.label ?? sentence(t.replace(/^jit[._]/, "admin access "));
/** Actions whose key does not read well as a sentence. */
const ACTION_LABEL: Record<string, string> = {
  login: "Sign-in", login_held: "Sign-in held", logout: "Sign-out", ack: "Acknowledge", view_secret: "Reveal secret", update_agent: "Update agent",
  ghost_open: "Open Ghost Shell", ghost_terminal: "Ghost Shell terminal", ghost_renew: "Renew Ghost Shell", ghost_change: "Change in Ghost Shell",
  remote_request: "Remote: request", remote_launch: "Remote: launch", remote_connect: "Remote: connect", remote_disconnect: "Remote: disconnect",
  remote_end: "Remote: end", remote_refused: "Remote: refused", remote_transfer: "Remote: file transfer",
  bitlocker_enable: "Turn on BitLocker", bitlocker_resume: "Resume BitLocker", "desktop_preview.view": "View desktop preview", "desktop_preview.capture": "Capture desktop preview",
  accounting_link: "Link in accounting", maintenance: "Maintenance mode",
};
/** "stop_monitoring" reads "Stop monitoring", "jit.qr_approve" reads "Admin access: qr approve". */
const actionLabel = (a: string) => ACTION_LABEL[a] ?? (a.startsWith("jit.") ? `Admin access: ${sentence(a.slice(4)).toLowerCase()}` : sentence(a));
function sentence(s: string): string {
  const words = s.replace(/[._]+/g, " ").trim().toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

const ACTION_TONE: Record<string, Tone> = {
  create: "green", update: "blue", delete: "red", archive: "yellow", restore: "green", login: "gray", login_held: "yellow", run: "purple", revoke: "red", reveal: "yellow", view_secret: "yellow",
  approve: "green", reject: "red", isolate: "red", release: "green", stop_monitoring: "yellow", resume_monitoring: "green",
};

export default function Audit() {
  const scope = useScope();
  const admin = useIsAdmin();
  const [entityType, setEntityType] = useState("");
  const list = useList<Entry>("/audit", { ...scope.query, entity_type: entityType }, { pageSize: 50 });
  // Other areas of the product record their own types; offer any that show up in the log as filters too.
  const [seen, setSeen] = useState<string[]>([]);
  useEffect(() => {
    const extra = list.rows.map((r) => r.entity_type).filter((t) => t && !typeInfo(t));
    if (extra.some((t) => !seen.includes(t))) setSeen([...new Set([...seen, ...extra])].sort());
  }, [list.rows]); // eslint-disable-line react-hooks/exhaustive-deps

  const columns: Column<Entry>[] = [
    {
      key: "ts", header: "Time", className: "whitespace-nowrap",
      cell: (e) => <Tooltip content={timeAgo(e.ts)}><span className="text-ink-700 tabular-nums">{fmtDateTime(e.ts)}</span></Tooltip>,
    },
    { key: "user_name", header: "Technician", className: "whitespace-nowrap max-sm:hidden", cell: (e) => e.user_name ?? <span className="text-ink-400">System</span> },
    { key: "action", header: "Action", cell: (e) => <Badge tone={ACTION_TONE[e.action] ?? "gray"}>{actionLabel(e.action)}</Badge> },
    {
      key: "record", header: "Record", className: "max-sm:hidden",
      cell: (e) => {
        const info = typeInfo(e.entity_type);
        const label = info?.label ?? typeLabel(e.entity_type);
        const deleted = e.action === "delete";
        return (
          <span className="whitespace-nowrap">
            {info?.href && e.entity_id && !deleted
              ? <Link to={info.href(e.entity_id, e.client_id)} className="text-brand-700 hover:underline">{label}</Link>
              : <span className="text-ink-800">{label}</span>}
            {e.entity_id && <span className="ml-1 text-[12px] text-ink-400" title={e.entity_id}>#{e.entity_id.length > 12 ? `${e.entity_id.slice(0, 8)}…` : e.entity_id}</span>}
          </span>
        );
      },
    },
    { key: "summary", header: "Summary", className: "min-w-[220px] max-sm:min-w-0", cell: (e) => <span className="text-ink-700">{e.summary || <span className="text-ink-300">—</span>}</span> },
    ...(scope.clientId ? [] : [{
      key: "client_name", header: "Client", className: "hidden whitespace-nowrap xl:table-cell",
      cell: (e: Entry) => (e.client_id ? <Link to={`/c/${e.client_id}`} className="text-ink-700 hover:text-brand-700">{e.client_name ?? `#${e.client_id}`}</Link> : <span className="text-ink-300">—</span>),
    }]),
    ...(admin ? [{ key: "ip", header: "IP address", className: "hidden 2xl:table-cell", cell: (e: Entry) => (e.ip ? <code className="font-mono text-[12px] text-ink-600">{e.ip}</code> : <span className="text-ink-300">—</span>) }] : []),
  ];

  const filtered = !!list.q || !!entityType;
  return (
    <>
      <PageHeader
        icon={ScrollText}
        title="Audit log"
        subtitle={<><ScopeNote /><span>Entries cannot be edited or deleted. Settings › Data retention decides how long they are kept.{!admin && " You see entries about the records your role may view; administrators see every entry and the addresses technicians worked from."}</span></>}
      />
      <DataTable
        columns={columns}
        list={list}
        dense
        searchPlaceholder="Search the log…"
        toolbar={
          <Select className="w-56" aria-label="Record type" value={entityType} onChange={(e) => setEntityType(e.target.value)}>
            <option value="">All record types</option>
            {[...ENTITY_TYPES].sort((a, b) => a.label.localeCompare(b.label)).map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
            {seen.map((t) => <option key={t} value={t}>{typeLabel(t)}</option>)}
          </Select>
        }
        actions={<span className="text-[12.5px] text-ink-500">{list.total.toLocaleString()} {list.total === 1 ? "entry" : "entries"}</span>}
        empty={
          <EmptyState icon={ScrollText} title={filtered ? "No entries match" : "Nothing recorded yet"}>
            {filtered ? "Try a different search or record type." : scope.client ? "Changes to this client's records will be listed here." : "Changes technicians make will be listed here."}
          </EmptyState>
        }
      />
    </>
  );
}
