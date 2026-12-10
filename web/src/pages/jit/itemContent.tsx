// What a catalog item actually does, read-only: its type, adapter, every field of `allowed`, revision, and when it
// last changed. Rule reviewers approve this content (the review hash covers kind, adapter, allowed, client, and
// Technician Mode only; the title is display text and is not bound), so nothing in `allowed` is hidden, unknown keys
// included. Every value is React text through PlainText: never HTML.
import { AlertTriangle } from "lucide-react";
import type { ReactNode } from "react";
import { Badge } from "@/components/ui";
import { TYPE_LABELS, typeOf } from "./catalogParts";
import { PlainText, When } from "./shared";

export type ItemContentSource = {
  kind: string;
  adapter?: string | null;
  allowed?: Record<string, unknown> | null;
  client_id: number | null;
  client_name?: string | null;
  techmode_only: boolean;
  revision?: number | null;
  updated_at?: string | null;
  content_hash?: string | null;
  /** null when the revision recorded no approval hash. */
  changed_since_approval?: boolean | null;
};

/** Known `allowed` keys (docs/jit-admin.md section 6), in reading order. Anything else is listed after them by its key. */
const FIELDS: [key: string, label: string][] = [
  ["display_name", "Display name"],
  ["path", "Path"],
  ["sha256", "SHA-256"],
  ["arguments", "Arguments"],
  ["type", "Installer type"],
  ["properties", "MSI properties"],
  ["switches", "Installer switches"],
  ["timeout_s", "Time limit"],
  ["services", "Services"],
  ["printers", "Printers"],
  ["adapters", "Network adapters"],
  ["server_sets", "DNS server sets"],
];
const KNOWN = new Set(FIELDS.map(([k]) => k));

function Value({ field, value }: { field: string; value: unknown }): ReactNode {
  if (field === "arguments" && value === "") return <span className="text-ink-600">None (the program runs without arguments)</span>;
  if (field === "timeout_s" && typeof value === "number") return `${value} seconds`;
  if (field === "server_sets" && Array.isArray(value)) {
    return (
      <ul className="space-y-0.5">
        {value.map((s, i) => {
          const o = s && typeof s === "object" ? (s as Record<string, unknown>) : null;
          const servers = Array.isArray(o?.servers) ? (o!.servers as unknown[]) : null;
          if (!o || typeof o.name !== "string" || !servers) return <li key={i}><PlainText value={JSON.stringify(s)} mono /></li>;
          return (
            <li key={i}>
              <PlainText value={o.name} />:{" "}
              {servers.length ? servers.map((ip, j) => <span key={j}>{j > 0 && ", "}<PlainText value={String(ip)} mono /></span>) : <span className="text-ink-600">no servers (the adapter uses DHCP)</span>}
            </li>
          );
        })}
      </ul>
    );
  }
  if (typeof value === "string") return <PlainText value={value} mono path={field === "path"} command={field === "arguments"} empty={<span className="text-ink-500">(empty)</span>} />;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (value === null || value === undefined) return <span className="text-ink-500">(none)</span>;
  if (Array.isArray(value) && value.every((x) => typeof x === "string")) {
    if (!value.length) return <span className="text-ink-500">(none)</span>;
    return <ul className="space-y-0.5">{value.map((x, i) => <li key={i}><PlainText value={x} mono /></li>)}</ul>;
  }
  return <PlainText value={JSON.stringify(value, null, 2)} mono />;
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-x-3 gap-y-0.5 py-1 sm:grid-cols-[10rem_1fr]">
      <dt className="text-ink-500">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  );
}

export function ChangedSinceApproval() {
  return <Badge tone="red"><AlertTriangle className="size-3" aria-hidden />Changed after this revision was approved</Badge>;
}

/** The item's content as a definition list. */
export function ItemContent({ item }: { item: ItemContentSource }) {
  const allowed = item.allowed && typeof item.allowed === "object" ? item.allowed : {};
  const keys = [...FIELDS.filter(([k]) => k in allowed), ...Object.keys(allowed).filter((k) => !KNOWN.has(k)).sort().map((k) => [k, k] as [string, string])];
  const type = TYPE_LABELS[typeOf({ kind: item.kind, adapter: item.adapter })];
  return (
    <div className="text-[12.5px]">
      {item.changed_since_approval && <p className="mb-1.5"><ChangedSinceApproval /></p>}
      <dl className="divide-y divide-ink-100">
        <Row label="Type">
          {type ?? <PlainText value={item.kind} />}
          {item.kind !== "app" && <> · <PlainText value={item.adapter ?? "(no adapter)"} mono /></>}
        </Row>
        <Row label="Who can run it">{item.techmode_only ? "Technician Mode only" : "Users (by rule) and Technician Mode"}</Row>
        <Row label="Client">{item.client_id === null ? "Every client" : <PlainText value={item.client_name ?? `Client #${item.client_id}`} />}</Row>
        {keys.length === 0 && <Row label="Parameters"><span className="text-ink-600">None: the task takes no parameters.</span></Row>}
        {keys.map(([k, label]) => <Row key={k} label={label}><Value field={k} value={allowed[k]} /></Row>)}
        <Row label="Revision">
          {item.revision ?? "—"}
          {item.updated_at && <span className="text-ink-500"> · last changed <When ts={item.updated_at} /></span>}
        </Row>
        {item.content_hash && <Row label="Content hash"><PlainText value={item.content_hash} mono /></Row>}
      </dl>
    </div>
  );
}
