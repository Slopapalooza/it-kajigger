// Which related-record tabs a detail page shows, by registry key. This map (and the status colors in cells.tsx) is
// the only per-type knowledge in the NetBox pages; types without an entry simply show their attributes.
import type { Query } from "@/lib/api";
import type { Values } from "./fields";
import type { NbRecord } from "./registry";

export type RelatedTab = {
  id: string;
  label: string;
  /** Type listed in the tab. */
  endpoint: string;
  /** List filter that ties the rows to the record being viewed. */
  query: (record: NbRecord) => Query;
  /** Form values for records added from the tab. */
  defaults?: (record: NbRecord) => Values;
  /** Columns left out because the page already shows them. */
  hide?: string[];
};

const self = (record: NbRecord) => ({ id: record.id, display: String(record.display ?? record.name ?? `#${record.id}`) });
/** A nested object of the record as a form value, or nothing when it is not set. */
const nested = (o: unknown) => (o && typeof o === "object" && typeof (o as NbRecord).id === "number" ? self(o as NbRecord) : null);

/** Tab filtered by a foreign key: `by("site")` lists rows with `site_id=<id>` and prefills `site` on new ones. */
function by(field: string, id: string, label: string, endpoint: string, opts: { prefill?: boolean; hide?: boolean } = {}): RelatedTab {
  return {
    id, label, endpoint,
    query: (r) => ({ [`${field}_id`]: r.id }),
    defaults: opts.prefill === false ? undefined : (r) => ({ [field]: self(r) }),
    hide: opts.hide === false ? [] : [field],
  };
}

/** Tab for a generic relation: filtered by `<filter>_id`, new rows point at the record through a content type and an id. */
function generic(filter: string, typeField: string, contentType: string, id: string, label: string, endpoint: string, hide: string[] = []): RelatedTab {
  return {
    id, label, endpoint, hide,
    query: (r) => ({ [`${filter}_id`]: r.id }),
    defaults: (r) => ({ [typeField]: { type: contentType, obj: self(r) } }),
  };
}

export const RELATED: Record<string, RelatedTab[]> = {
  "dcim.devices": [
    by("device", "interfaces", "Interfaces", "dcim/interfaces"),
    { id: "ips", label: "IP addresses", endpoint: "ipam/ip-addresses", query: (r) => ({ device_id: r.id }) },
    by("device", "inventory", "Inventory items", "dcim/inventory-items"),
    generic("device", "parent_object_type", "dcim.device", "services", "Services", "ipam/services", ["parent"]),
  ],
  "virtualization.virtual-machines": [
    by("virtual_machine", "interfaces", "Interfaces", "virtualization/interfaces"),
    by("virtual_machine", "disks", "Virtual disks", "virtualization/virtual-disks"),
    { id: "ips", label: "IP addresses", endpoint: "ipam/ip-addresses", query: (r) => ({ virtual_machine_id: r.id }) },
    generic("virtual_machine", "parent_object_type", "virtualization.virtualmachine", "services", "Services", "ipam/services", ["parent"]),
  ],
  "dcim.sites": [
    by("site", "locations", "Locations", "dcim/locations"),
    by("site", "racks", "Racks", "dcim/racks"),
    by("site", "devices", "Devices", "dcim/devices"),
    {
      id: "prefixes", label: "Prefixes", endpoint: "ipam/prefixes", hide: ["scope"],
      query: (r) => ({ site_id: r.id }),
      defaults: (r) => ({ scope_type: { type: "dcim.site", obj: self(r) } }),
    },
    by("site", "vlans", "VLANs", "ipam/vlans"),
  ],
  "dcim.locations": [
    {
      id: "racks", label: "Racks", endpoint: "dcim/racks", hide: ["location"],
      query: (r) => ({ location_id: r.id }),
      defaults: (r) => ({ location: self(r), site: nested(r.site) }),
    },
    {
      id: "devices", label: "Devices", endpoint: "dcim/devices",
      query: (r) => ({ location_id: r.id }),
      defaults: (r) => ({ location: self(r), site: nested(r.site) }),
    },
  ],
  "dcim.racks": [
    {
      id: "devices", label: "Devices", endpoint: "dcim/devices", hide: ["rack"],
      query: (r) => ({ rack_id: r.id }),
      defaults: (r) => ({ rack: self(r), site: nested(r.site), location: nested(r.location) }),
    },
  ],
  "ipam.prefixes": [
    { id: "ips", label: "IP addresses", endpoint: "ipam/ip-addresses", query: (r) => ({ parent: r.prefix }) },
    { id: "children", label: "Child prefixes", endpoint: "ipam/prefixes", query: (r) => ({ within: r.prefix }) },
  ],
  "ipam.vlans": [
    by("vlan", "prefixes", "Prefixes", "ipam/prefixes"),
  ],
  "ipam.vrfs": [
    by("vrf", "prefixes", "Prefixes", "ipam/prefixes"),
    by("vrf", "ips", "IP addresses", "ipam/ip-addresses"),
  ],
  "virtualization.clusters": [
    by("cluster", "vms", "Virtual machines", "virtualization/virtual-machines"),
    by("cluster", "devices", "Devices", "dcim/devices", { hide: false }),
  ],
  "circuits.circuits": [
    by("circuit", "terminations", "Terminations", "circuits/circuit-terminations"),
  ],
  "dcim.interfaces": [
    generic("interface", "assigned_object_type", "dcim.interface", "ips", "IP addresses", "ipam/ip-addresses", ["assigned_object"]),
  ],
  "virtualization.interfaces": [
    generic("vminterface", "assigned_object_type", "virtualization.vminterface", "ips", "IP addresses", "ipam/ip-addresses", ["assigned_object"]),
  ],
  "vpn.tunnels": [
    by("tunnel", "terminations", "Terminations", "vpn/tunnel-terminations"),
  ],
  "vpn.l2vpns": [
    by("l2vpn", "terminations", "Terminations", "vpn/l2vpn-terminations"),
  ],
};
