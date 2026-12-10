// Types, cached queries, paths, and label helpers shared by every NetBox page.
// The registry (which object types exist and how they are scoped) and the field metadata drive the whole UI.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useMemo } from "react";
import { api, ApiError, type List } from "@/lib/api";
import { useInvalidate } from "@/lib/scope";

// ---------------------------------------------------------------- types

export type NbScope = "tenant" | "tenant_filter" | "parent" | "global" | "special";

export type ParentRef = { filter?: string; field?: string; type: string };
export type GenericRef = { type_field: string; id_field: string; content_types?: string[] };

export type RegistryEntry = {
  key: string;
  endpoint: string;
  app: string;
  model: string;
  label: string;
  label_singular: string;
  group: string;
  icon: string;
  content_type: string;
  scope: NbScope;
  special?: "tenant_assignment" | "object_scoped";
  read_only: boolean;
  primary: boolean;
  columns: string[];
  parents?: ParentRef[];
  generic?: GenericRef;
  /** Whether this technician may open the type outside a client (limited technicians: the shared catalog only). */
  global_open?: boolean;
};

export type RegistryGroup = { name: string; items: RegistryEntry[] };

export type Registry = {
  groups: RegistryGroup[];
  all: RegistryEntry[];
  byEndpoint: Record<string, RegistryEntry>;
  byKey: Record<string, RegistryEntry>;
  byContentType: Record<string, RegistryEntry>;
};

export type Choice = { value: string | number; label: string };

export type MetaField = {
  name: string;
  label: string;
  type: "string" | "integer" | "boolean" | "decimal" | "float" | "date" | "datetime" | "slug" | "email" | "url" | "choice" | "object" | "list" | "field";
  required: boolean;
  read_only: boolean;
  many: boolean;
  choices: Choice[] | null;
  related: string | null;
  max_length?: number;
  min_value?: number;
  max_value?: number;
  help_text?: string;
};

export type Meta = { type: RegistryEntry; fields: MetaField[]; byName: Record<string, MetaField> };

export type NbRecord = Record<string, any> & { id: number };

export type NbConfig = { url: string; has_token: boolean; verify_tls: boolean; configured: boolean; public_url: string };

export type Summary = {
  configured: boolean;
  linked: boolean;
  tenant: { id: number; name: string; slug: string; url: string } | null;
  counts: Record<string, number | null>;
  tenant_missing?: boolean;
};

export type Tenant = NbRecord & {
  name: string;
  slug: string;
  description?: string;
  client_id: number | null;
  client_name: string | null;
  client_archived: boolean;
};

// ---------------------------------------------------------------- paths

/** API prefix for a scope: the client-scoped routes enforce the tenant, the global ones do not. */
export function nbBase(clientId?: number): string {
  return clientId ? `/clients/${clientId}/netbox` : "/netbox";
}

/** Collection path of an object type, e.g. "/clients/1/netbox/o/dcim/devices". */
export function objectsPath(clientId: number | undefined, endpoint: string): string {
  return `${nbBase(clientId)}/o/${endpoint}`;
}

/** In-app page path (without the scope prefix) of a type's list or of one record. */
export function pagePath(endpoint: string, id?: number | string): string {
  return `/netbox/${endpoint}${id === undefined ? "" : `/${id}`}`;
}

/** Address of a record in the NetBox web UI, or null when no address is known. */
export function netboxWebUrl(config: NbConfig | undefined, endpoint: string, id?: number | string): string | null {
  const root = (config?.public_url || config?.url || "").replace(/\/+$/, "");
  if (!root) return null;
  return `${root}/${endpoint}/${id === undefined ? "" : `${id}/`}`;
}

/** Reads `{endpoint, id}` out of a nested NetBox object by its API url ("…/api/dcim/sites/3/"). */
export function refOf(obj: unknown): { endpoint: string; id: number } | null {
  if (!obj || typeof obj !== "object") return null;
  const url = (obj as Record<string, unknown>).url;
  if (typeof url !== "string") return null;
  const m = /\/api\/([a-z0-9-]+)\/([a-z0-9-]+)\/(\d+)\/?$/.exec(url);
  return m ? { endpoint: `${m[1]}/${m[2]}`, id: Number(m[3]) } : null;
}

// ---------------------------------------------------------------- queries

const HOUR = 60 * 60_000;

export function useRegistry() {
  const res = useQuery({
    queryKey: ["netbox-registry"],
    queryFn: () => api.get<{ groups: RegistryGroup[] }>("/netbox/registry"),
    staleTime: HOUR,
    gcTime: HOUR,
  });
  const registry = useMemo<Registry | undefined>(() => {
    if (!res.data) return undefined;
    const all = res.data.groups.flatMap((g) => g.items);
    const index = (key: (e: RegistryEntry) => string) => Object.fromEntries(all.map((e) => [key(e), e]));
    return { groups: res.data.groups, all, byEndpoint: index((e) => e.endpoint), byKey: index((e) => e.key), byContentType: index((e) => e.content_type) };
  }, [res.data]);
  return { registry, isLoading: res.isLoading, error: res.error };
}

/** Field metadata of one type (labels, types, choices, relations). Cached for ten minutes like the server does. */
export function useMeta(endpoint: string | undefined, enabled = true) {
  const res = useQuery({
    queryKey: ["netbox-meta", endpoint],
    queryFn: () => api.get<{ type: RegistryEntry; fields: MetaField[] }>(`/netbox/meta/${endpoint}`),
    enabled: !!endpoint && enabled,
    staleTime: 10 * 60_000,
    gcTime: HOUR,
  });
  const meta = useMemo<Meta | undefined>(
    () => (res.data ? { ...res.data, byName: Object.fromEntries(res.data.fields.map((f) => [f.name, f])) } : undefined),
    [res.data],
  );
  return { meta, isLoading: res.isLoading, error: res.error };
}

export function useNbConfig() {
  return useQuery({ queryKey: ["netbox-config"], queryFn: () => api.get<NbConfig>("/netbox/config"), staleTime: 60_000 });
}

export function useSummary(clientId: number | undefined) {
  return useQuery({
    queryKey: ["netbox-summary", clientId],
    queryFn: () => api.get<Summary>(`/clients/${clientId}/netbox/summary`),
    enabled: !!clientId,
    staleTime: 30_000,
  });
}

export function useTenants(enabled = true) {
  return useQuery({
    queryKey: ["netbox-tenants"],
    queryFn: () => api.get<List<Tenant>>("/netbox/tenants"),
    enabled,
    staleTime: 60_000,
  });
}

export function useRecord(clientId: number | undefined, endpoint: string, id: number | undefined, enabled = true) {
  return useQuery({
    queryKey: ["netbox-object", clientId ?? 0, endpoint, id],
    queryFn: () => api.get<NbRecord>(`${objectsPath(clientId, endpoint)}/${id}`),
    enabled: enabled && id !== undefined && !Number.isNaN(id),
  });
}

const WRITE_KEYS = ["list", "netbox-object", "netbox-summary", "netbox-options", "netbox-available", "netbox-journal", "netbox-search"];

/**
 * Refreshes everything a NetBox write can change: lists, open records, counts, and picker options.
 * Pass the record that was just deleted so it is dropped instead of being requested again.
 */
export function useNbRefresh() {
  const qc = useQueryClient();
  return (deleted?: { endpoint: string; id: number }) => {
    const isDeleted = (key: readonly unknown[]) => !!deleted && key[0] === "netbox-object" && key[2] === deleted.endpoint && key[3] === deleted.id;
    void qc.invalidateQueries({
      predicate: (q) => !isDeleted(q.queryKey) && q.queryKey.some((part) => typeof part === "string" && WRITE_KEYS.some((k) => part.startsWith(k))),
    });
  };
}

/** Refreshes after the tenant mapping changed. */
export function useLinkRefresh() {
  const invalidate = useInvalidate();
  return () => invalidate("list", "client", "netbox-summary", "netbox-tenants", "netbox-object", "netbox-options", "netbox-search", "netbox-unlinked-clients");
}

export function errorCode(e: unknown): string | undefined {
  return e instanceof ApiError ? e.code : undefined;
}

// ---------------------------------------------------------------- permissions

/** Whether records of this type can be created, changed, or deleted from the given scope. */
export function writableIn(entry: RegistryEntry, clientId: number | undefined): boolean {
  return !entry.read_only && !(clientId && entry.scope === "global");
}

// ---------------------------------------------------------------- labels

/** "Virtual Machines" -> "Virtual machines"; acronyms and mixed-case words (VLANs, IPSec) are kept. */
export function sentenceCase(label: string): string {
  return label
    .split(" ")
    .map((w, i) => (i > 0 && /^[A-Z][a-z]+$/.test(w) ? w.toLowerCase() : w))
    .join(" ");
}

/** For use inside a sentence: "Virtual Machines" -> "virtual machines", "IP Addresses" -> "IP addresses". */
export function lowerLabel(label: string): string {
  return label
    .split(" ")
    .map((w) => (/^[A-Z][a-z]+$/.test(w) ? w.toLowerCase() : w))
    .join(" ");
}

/** "a" or "an" for a noun phrase. */
export function article(noun: string): string {
  return /^([aeio]|L2|IP|IK|ASN|FHRP|RIR)/i.test(noun) && !/^(uni|use|one)/i.test(noun) ? "an" : "a";
}

const WORDS: Record<string, string> = {
  ip: "IP", ips: "IPs", ip4: "IPv4", ip6: "IPv6", ipaddress: "IP address", ipaddresses: "IP addresses", vlan: "VLAN", vlans: "VLANs", vrf: "VRF", vrfs: "VRFs",
  asn: "ASN", asns: "ASNs", mac: "MAC", mtu: "MTU", dns: "DNS", nat: "NAT", oob: "OOB", id: "ID", vc: "VC", poe: "PoE", rf: "RF", wwn: "WWN",
  qinq: "Q-in-Q", svlan: "SVLAN", vdcs: "VDCs", ssid: "SSID", cid: "circuit ID", vid: "VLAN ID", rd: "route distinguisher", l2vpn: "L2VPN",
  ike: "IKE", ipsec: "IPSec", sa: "SA", pfs: "PFS", fhrp: "FHRP", rir: "RIR", vcpus: "vCPUs", xconnect: "cross-connect", psk: "PSK", url: "URL",
  virtualmachine: "virtual machine", devicetype: "device type", inventoryitem: "inventory item", powerfeed: "power feed", wirelesslan: "wireless LAN",
  vm: "VM", tx: "transmit", mgmt: "management", lag: "LAG", gps: "GPS", repr: "name", cf: "custom field", u: "U", vminterface: "VM interface",
};

function plural(word: string): string {
  if (/(s|x|ch|sh)$/i.test(word)) return word + "es";
  if (/[^aeiou]y$/i.test(word)) return word.slice(0, -1) + "ies";
  return word + "s";
}

/** "primary_ip4" -> "Primary IPv4", "virtualmachine_count" -> "Virtual machines". */
export function humanize(name: string): string {
  let parts = name.split(/[_\s]+/).filter(Boolean);
  let count = false;
  if (parts.length > 1 && parts[parts.length - 1] === "count") {
    parts = parts.slice(0, -1);
    count = true;
  }
  // A trailing single letter names a side or an end ("interface_a" -> "Interface A").
  let words = parts.map((p, i) => WORDS[p.toLowerCase()] ?? (i > 0 && i === parts.length - 1 && /^[a-z]$/i.test(p) ? p.toUpperCase() : p.toLowerCase()));
  if (count && words.length) words = [...words.slice(0, -1), plural(words[words.length - 1]!)];
  const s = words.join(" ");
  // "vCPUs" keeps its lowercase first letter.
  return s && /^[a-z][a-z]/.test(s) ? s[0]!.toUpperCase() + s.slice(1) : s;
}

/** Labels NetBox gets wrong or leaves technical. */
const LABEL_OVERRIDES: Record<string, string> = {
  u_height: "Height (U)", user_name: "User", object_repr: "Object", changed_object_type: "Object type", assigned_object_type: "Assigned object type",
};

/** A field's label: NetBox's own when it is a real label, a readable one when NetBox only echoed the field name. */
export function fieldLabel(field: MetaField | undefined, name: string): string {
  if (LABEL_OVERRIDES[name]) return LABEL_OVERRIDES[name]!;
  const label = field?.label?.trim();
  if (!label) return humanize(name);
  const naive = name.replace(/_/g, " ").toLowerCase();
  if (label.toLowerCase() === naive || /_count$/.test(name)) return humanize(name);
  return label;
}

/** Units the UI converts for display ("500000 Kbps" -> "500 Mbps"). NetBox states them at the end of the label. */
const CONVERTED_UNIT = /\s*\((MB|GB|KB|Kbps|Mbps)\)\s*$/;

/** Unit of each numeric field of a type, by field name. */
export function metaUnits(meta: Meta | undefined): Record<string, string> {
  const units: Record<string, string> = {};
  for (const f of meta?.fields ?? []) {
    const m = CONVERTED_UNIT.exec(f.label ?? "");
    if (m) units[f.name] = m[1]!;
    // NetBox stores memory and disk sizes in megabytes without saying so in the label.
    else if ((f.name === "memory" || f.name === "disk" || f.name === "size") && f.type === "integer" && !f.read_only) units[f.name] = "MB";
  }
  return units;
}

/** Label for showing a value (table header, detail row): the unit is dropped because the value is shown converted. */
export function displayLabel(field: MetaField | undefined, name: string): string {
  return fieldLabel(field, name).replace(CONVERTED_UNIT, "");
}

/** Header for a registry column path such as "site.name" or "primary_ip4.address". */
export function columnLabel(meta: Meta | undefined, path: string): string {
  const [first, ...rest] = path.split(".");
  if (rest.length && rest[0] !== "name" && rest[0] !== "display" && (first === "interface_a" || first === "interface_b")) {
    return `${humanize(rest[0]!)} ${first!.slice(-1).toUpperCase()}`;
  }
  if (first === "display") return "Name";
  return displayLabel(meta?.byName[first!], first!);
}
