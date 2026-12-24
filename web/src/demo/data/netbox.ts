// NetBox: the integration settings, the object registry, and each client's NetBox records, answered the way the
// server's NetBox proxy answers them (records in NetBox's own JSON shape, nested brief objects, {value, label} choices).
// The content mirrors server/cmd/devseed: per tenant a main site with a rack (switch, firewall, hypervisor, NAS, UPS),
// two access points, VLANs and prefixes, IP addresses under .example.net, a WAN circuit, a cluster with VMs, wireless
// LANs, and for two tenants a branch site. Internet providers are fictional. Writes answer notSaved().

import { clients } from "./base";
import { DemoError, daysAgo, get, hoursAgo, notSaved, on, type Ctx } from "../server";

type R = Record<string, any>;

const NB = "https://netbox.brightline-it.example";
const NETBOX_VERSION = "4.7.6";

// ---------------------------------------------------------------- registry (mirrors server/internal/netbox/registry.go)

type Scope = "tenant" | "tenant_filter" | "parent" | "global" | "special";
type Entry = {
  key: string; endpoint: string; app: string; model: string; label: string; label_singular: string; group: string; icon: string;
  content_type: string; scope: Scope; special?: string; read_only: boolean; primary: boolean; columns: string[];
  parents?: { filter?: string; field?: string; type: string }[];
  generic?: { type_field: string; id_field: string; content_types?: string[] };
  global_open: boolean;
};
type Opts = { primary?: boolean; readOnly?: boolean; parents?: [string, string, string][]; generic?: [string, string, ...string[]]; special?: string };

function def(scope: Scope, endpoint: string, label: string, singular: string, icon: string, contentType: string, cols: string, o: Opts = {}): Entry {
  const [app, model] = endpoint.split("/") as [string, string];
  const e: Entry = {
    key: `${app}.${model}`, endpoint, app, model, label, label_singular: singular, group: "", icon, content_type: contentType, scope,
    read_only: !!o.readOnly, primary: !!o.primary, columns: cols.split(","), global_open: true,
  };
  if (o.special) e.special = o.special;
  if (o.parents) e.parents = o.parents.map(([filter, field, type]) => ({ ...(filter ? { filter } : {}), ...(field ? { field } : {}), type }));
  if (o.generic) {
    const [type_field, id_field, ...cts] = o.generic;
    e.generic = { type_field, id_field, ...(cts.length ? { content_types: cts } : {}) };
  }
  return e;
}
const component = (endpoint: string, label: string, singular: string, icon: string, ct: string, cols: string) =>
  def("tenant_filter", endpoint, label, singular, icon, ct, cols, { parents: [["device_id", "device", "dcim.devices"]] });
const P = { primary: true };

const groups: { name: string; items: Entry[] }[] = [
  { name: "Organization", items: [
    def("tenant", "dcim/sites", "Sites", "Site", "map-pin", "dcim.site", "name,status,facility,region.name,group.name,description", P),
    def("tenant", "dcim/locations", "Locations", "Location", "door-open", "dcim.location", "name,site.name,parent.name,status,facility,rack_count,device_count"),
    def("global", "dcim/regions", "Regions", "Region", "globe", "dcim.region", "name,parent.name,description,site_count"),
    def("global", "dcim/site-groups", "Site Groups", "Site Group", "folder-tree", "dcim.sitegroup", "name,parent.name,description,site_count"),
    def("global", "tenancy/tenant-groups", "Tenant Groups", "Tenant Group", "folders", "tenancy.tenantgroup", "name,parent.name,description,tenant_count"),
    def("global", "tenancy/contacts", "Contacts", "Contact", "contact", "tenancy.contact", "name,title,phone,email,description"),
    def("global", "tenancy/contact-groups", "Contact Groups", "Contact Group", "users", "tenancy.contactgroup", "name,parent.name,description,contact_count"),
    def("global", "tenancy/contact-roles", "Contact Roles", "Contact Role", "user-cog", "tenancy.contactrole", "name,description"),
    def("special", "tenancy/contact-assignments", "Contact Assignments", "Contact Assignment", "user-check", "tenancy.contactassignment", "contact.name,role.name,priority",
      { special: "tenant_assignment", generic: ["object_type", "object_id", "tenancy.tenant"] }),
  ] },
  { name: "Racks", items: [
    def("tenant", "dcim/racks", "Racks", "Rack", "server", "dcim.rack", "name,site.name,location.name,status,role.name,u_height,device_count", P),
    def("tenant", "dcim/rack-reservations", "Reservations", "Rack Reservation", "calendar-clock", "dcim.rackreservation", "rack.name,units,user.username,description"),
    def("global", "dcim/rack-groups", "Rack Groups", "Rack Group", "group", "dcim.rackgroup", "name,description,rack_count"),
    def("global", "dcim/rack-roles", "Rack Roles", "Rack Role", "tag", "dcim.rackrole", "name,color,description,rack_count"),
    def("global", "dcim/rack-types", "Rack Types", "Rack Type", "ruler", "dcim.racktype", "model,manufacturer.name,form_factor,u_height,width"),
  ] },
  { name: "Devices", items: [
    def("tenant", "dcim/devices", "Devices", "Device", "hard-drive", "dcim.device", "name,status,site.name,rack.name,role.name,device_type.model,primary_ip4.address,serial", P),
    def("parent", "dcim/modules", "Modules", "Module", "puzzle", "dcim.module", "device.name,module_bay.name,module_type.model,status,serial", { parents: [["device_id", "device", "dcim.devices"]] }),
    def("global", "dcim/device-roles", "Device Roles", "Device Role", "tag", "dcim.devicerole", "name,color,vm_role,description,device_count,virtualmachine_count"),
    def("global", "dcim/platforms", "Platforms", "Platform", "app-window", "dcim.platform", "name,manufacturer.name,description,device_count,virtualmachine_count"),
    def("tenant_filter", "dcim/virtual-chassis", "Virtual Chassis", "Virtual Chassis", "layers", "dcim.virtualchassis", "name,domain,master.name,member_count", { parents: [["", "master", "dcim.devices"]] }),
    def("tenant", "dcim/virtual-device-contexts", "Virtual Device Contexts", "Virtual Device Context", "layers-2", "dcim.virtualdevicecontext", "name,device.name,status,identifier,primary_ip4.address"),
    def("global", "dcim/device-types", "Device Types", "Device Type", "package", "dcim.devicetype", "model,manufacturer.name,part_number,u_height,device_count"),
    def("global", "dcim/module-types", "Module Types", "Module Type", "package-plus", "dcim.moduletype", "model,manufacturer.name,part_number,description"),
    def("global", "dcim/manufacturers", "Manufacturers", "Manufacturer", "factory", "dcim.manufacturer", "name,description,devicetype_count,platform_count"),
    component("dcim/interfaces", "Interfaces", "Interface", "ethernet-port", "dcim.interface", "device.name,name,type,enabled,mac_address,mode,description"),
    component("dcim/front-ports", "Front Ports", "Front Port", "panel-top", "dcim.frontport", "device.name,name,type,positions,description"),
    component("dcim/rear-ports", "Rear Ports", "Rear Port", "panel-bottom", "dcim.rearport", "device.name,name,type,positions,description"),
    component("dcim/console-ports", "Console Ports", "Console Port", "terminal", "dcim.consoleport", "device.name,name,type,speed,description"),
    component("dcim/console-server-ports", "Console Server Ports", "Console Server Port", "square-terminal", "dcim.consoleserverport", "device.name,name,type,speed,description"),
    component("dcim/power-ports", "Power Ports", "Power Port", "plug", "dcim.powerport", "device.name,name,type,maximum_draw,allocated_draw,description"),
    component("dcim/power-outlets", "Power Outlets", "Power Outlet", "plug-zap", "dcim.poweroutlet", "device.name,name,type,power_port.name,feed_leg,description"),
    component("dcim/module-bays", "Module Bays", "Module Bay", "square-dashed", "dcim.modulebay", "device.name,name,position,installed_module.display,description"),
    component("dcim/device-bays", "Device Bays", "Device Bay", "square-stack", "dcim.devicebay", "device.name,name,installed_device.name,description"),
    component("dcim/inventory-items", "Inventory Items", "Inventory Item", "clipboard-list", "dcim.inventoryitem", "device.name,name,role.name,manufacturer.name,part_id,serial"),
    def("global", "dcim/inventory-item-roles", "Inventory Item Roles", "Inventory Item Role", "tag", "dcim.inventoryitemrole", "name,color,description,inventoryitem_count"),
    def("parent", "dcim/mac-addresses", "MAC Addresses", "MAC Address", "fingerprint", "dcim.macaddress", "mac_address,assigned_object.display,description", {
      parents: [["device_id", "", "dcim.devices"], ["virtual_machine_id", "", "virtualization.virtual-machines"]],
      generic: ["assigned_object_type", "assigned_object_id", "dcim.interface", "virtualization.vminterface"],
    }),
  ] },
  { name: "Connections", items: [
    def("tenant", "dcim/cables", "Cables", "Cable", "cable", "dcim.cable", "display,label,status,type,color,length,length_unit"),
    def("tenant", "wireless/wireless-links", "Wireless Links", "Wireless Link", "radio-tower", "wireless.wirelesslink", "ssid,status,interface_a.device.name,interface_b.device.name,description"),
  ] },
  { name: "Wireless", items: [
    def("tenant", "wireless/wireless-lans", "Wireless LANs", "Wireless LAN", "wifi", "wireless.wirelesslan", "ssid,group.name,status,vlan.vid,auth_type,description", P),
    def("global", "wireless/wireless-lan-groups", "Wireless LAN Groups", "Wireless LAN Group", "folders", "wireless.wirelesslangroup", "name,parent.name,description,wirelesslan_count"),
  ] },
  { name: "IPAM", items: [
    def("tenant", "ipam/ip-addresses", "IP Addresses", "IP Address", "hash", "ipam.ipaddress", "address,status,role,vrf.name,dns_name,assigned_object.display,description", P),
    def("tenant", "ipam/ip-ranges", "IP Ranges", "IP Range", "arrow-left-right", "ipam.iprange", "start_address,end_address,status,role.name,vrf.name,size"),
    def("tenant", "ipam/prefixes", "Prefixes", "Prefix", "network", "ipam.prefix", "prefix,status,vrf.name,role.name,vlan.vid,scope.name,description", P),
    def("global", "ipam/roles", "Prefix & VLAN Roles", "Prefix & VLAN Role", "tag", "ipam.role", "name,weight,description,prefix_count,vlan_count"),
    def("tenant", "ipam/asn-ranges", "ASN Ranges", "ASN Range", "list-ordered", "ipam.asnrange", "name,rir.name,start,end,asn_count"),
    def("tenant", "ipam/asns", "ASNs", "ASN", "milestone", "ipam.asn", "asn,rir.name,description,site_count,provider_count"),
    def("tenant", "ipam/aggregates", "Aggregates", "Aggregate", "combine", "ipam.aggregate", "prefix,rir.name,date_added,description"),
    def("global", "ipam/rirs", "RIRs", "RIR", "landmark", "ipam.rir", "name,is_private,description,aggregate_count"),
    def("tenant", "ipam/vrfs", "VRFs", "VRF", "split", "ipam.vrf", "name,rd,enforce_unique,description,ipaddress_count,prefix_count"),
    def("tenant", "ipam/route-targets", "Route Targets", "Route Target", "crosshair", "ipam.routetarget", "name,description"),
    def("tenant", "ipam/vlans", "VLANs", "VLAN", "git-branch", "ipam.vlan", "vid,name,status,site.name,group.name,role.name,description", P),
    def("tenant", "ipam/vlan-groups", "VLAN Groups", "VLAN Group", "git-fork", "ipam.vlangroup", "name,scope.name,vid_ranges,description,vlan_count"),
    def("parent", "ipam/services", "Services", "Service", "concierge-bell", "ipam.service", "name,parent.name,protocol,ports,description", {
      parents: [["device_id", "", "dcim.devices"], ["virtual_machine_id", "", "virtualization.virtual-machines"]],
      generic: ["parent_object_type", "parent_object_id", "dcim.device", "virtualization.virtualmachine"],
    }),
    def("global", "ipam/service-templates", "Service Templates", "Service Template", "copy", "ipam.servicetemplate", "name,protocol,ports,description"),
    def("global", "ipam/fhrp-groups", "FHRP Groups", "FHRP Group", "repeat", "ipam.fhrpgroup", "group_id,name,protocol,auth_type,description"),
  ] },
  { name: "VPN", items: [
    def("tenant", "vpn/tunnels", "Tunnels", "Tunnel", "route", "vpn.tunnel", "name,status,group.name,encapsulation,ipsec_profile.name,tunnel_id"),
    def("global", "vpn/tunnel-groups", "Tunnel Groups", "Tunnel Group", "folders", "vpn.tunnelgroup", "name,description,tunnel_count"),
    def("parent", "vpn/tunnel-terminations", "Tunnel Terminations", "Tunnel Termination", "unplug", "vpn.tunneltermination", "tunnel.name,role,termination.display,outside_ip.address",
      { parents: [["tunnel_id", "tunnel", "vpn.tunnels"]] }),
    def("tenant", "vpn/l2vpns", "L2VPNs", "L2VPN", "waypoints", "vpn.l2vpn", "name,identifier,type,status,description"),
    def("parent", "vpn/l2vpn-terminations", "L2VPN Terminations", "L2VPN Termination", "unplug", "vpn.l2vpntermination", "l2vpn.name,assigned_object_type,assigned_object.display",
      { parents: [["l2vpn_id", "l2vpn", "vpn.l2vpns"]] }),
    def("global", "vpn/ike-proposals", "IKE Proposals", "IKE Proposal", "key-round", "vpn.ikeproposal", "name,authentication_method,encryption_algorithm,authentication_algorithm,group"),
    def("global", "vpn/ike-policies", "IKE Policies", "IKE Policy", "shield", "vpn.ikepolicy", "name,version,mode,description"),
    def("global", "vpn/ipsec-proposals", "IPSec Proposals", "IPSec Proposal", "key-round", "vpn.ipsecproposal", "name,encryption_algorithm,authentication_algorithm,sa_lifetime_seconds"),
    def("global", "vpn/ipsec-policies", "IPSec Policies", "IPSec Policy", "shield", "vpn.ipsecpolicy", "name,pfs_group,description"),
    def("global", "vpn/ipsec-profiles", "IPSec Profiles", "IPSec Profile", "shield-check", "vpn.ipsecprofile", "name,mode,ike_policy.name,ipsec_policy.name"),
  ] },
  { name: "Virtualization", items: [
    def("tenant", "virtualization/virtual-machines", "Virtual Machines", "Virtual Machine", "monitor", "virtualization.virtualmachine", "name,status,cluster.name,site.name,role.name,vcpus,memory,disk,primary_ip4.address", P),
    def("parent", "virtualization/interfaces", "VM Interfaces", "VM Interface", "ethernet-port", "virtualization.vminterface", "virtual_machine.name,name,enabled,mac_address,mtu,description",
      { parents: [["virtual_machine_id", "virtual_machine", "virtualization.virtual-machines"]] }),
    def("parent", "virtualization/virtual-disks", "Virtual Disks", "Virtual Disk", "database", "virtualization.virtualdisk", "virtual_machine.name,name,size,description",
      { parents: [["virtual_machine_id", "virtual_machine", "virtualization.virtual-machines"]] }),
    def("tenant", "virtualization/clusters", "Clusters", "Cluster", "boxes", "virtualization.cluster", "name,type.name,group.name,status,scope.name,device_count,virtualmachine_count", P),
    def("global", "virtualization/cluster-types", "Cluster Types", "Cluster Type", "tag", "virtualization.clustertype", "name,description,cluster_count"),
    def("global", "virtualization/cluster-groups", "Cluster Groups", "Cluster Group", "folders", "virtualization.clustergroup", "name,description,cluster_count"),
  ] },
  { name: "Circuits", items: [
    def("tenant", "circuits/circuits", "Circuits", "Circuit", "zap", "circuits.circuit", "cid,provider.name,type.name,status,commit_rate,description", P),
    def("global", "circuits/circuit-types", "Circuit Types", "Circuit Type", "tag", "circuits.circuittype", "name,color,description,circuit_count"),
    def("parent", "circuits/circuit-terminations", "Circuit Terminations", "Circuit Termination", "unplug", "circuits.circuittermination", "circuit.cid,term_side,termination.display,port_speed,xconnect_id",
      { parents: [["circuit_id", "circuit", "circuits.circuits"]] }),
    def("tenant", "circuits/virtual-circuits", "Virtual Circuits", "Virtual Circuit", "zap-off", "circuits.virtualcircuit", "cid,provider_network.name,type.name,status,description"),
    def("global", "circuits/providers", "Providers", "Provider", "building-2", "circuits.provider", "name,description,circuit_count"),
    def("global", "circuits/provider-accounts", "Provider Accounts", "Provider Account", "id-card", "circuits.provideraccount", "account,name,provider.name,description"),
    def("global", "circuits/provider-networks", "Provider Networks", "Provider Network", "cloud", "circuits.providernetwork", "name,provider.name,service_id,description"),
  ] },
  { name: "Power", items: [
    def("tenant", "dcim/power-feeds", "Power Feeds", "Power Feed", "battery-charging", "dcim.powerfeed", "name,power_panel.name,rack.name,status,type,voltage,amperage"),
    def("parent", "dcim/power-panels", "Power Panels", "Power Panel", "circuit-board", "dcim.powerpanel", "name,site.name,location.name,powerfeed_count", { parents: [["site_id", "site", "dcim.sites"]] }),
  ] },
  { name: "Other", items: [
    def("global", "extras/tags", "Tags", "Tag", "tags", "extras.tag", "name,color,description,tagged_items"),
    def("global", "extras/custom-fields", "Custom Fields", "Custom Field", "sliders-horizontal", "extras.customfield", "name,label,type,object_types,required", { readOnly: true }),
    def("special", "extras/journal-entries", "Journal Entries", "Journal Entry", "notebook-pen", "extras.journalentry", "created,kind,assigned_object.display,comments",
      { special: "object_scoped", generic: ["assigned_object_type", "assigned_object_id"] }),
    def("special", "core/object-changes", "Change Log", "Change", "history", "core.objectchange", "time,user_name,action,changed_object_type,object_repr",
      { special: "object_scoped", generic: ["changed_object_type", "changed_object_id"], readOnly: true }),
  ] },
];
for (const g of groups) for (const e of g.items) e.group = g.name;
const entries = groups.flatMap((g) => g.items);
const byEndpoint = new Map(entries.map((e) => [e.endpoint, e]));
const byContentType = new Map(entries.map((e) => [e.content_type, e]));

// ---------------------------------------------------------------- record store

/** Records by endpoint ("dcim/devices"), in NetBox's JSON shape. */
const store: Record<string, R[]> = {};
/** The tenant that owns a record (directly, or through its device, VM, or circuit). Global catalog records have none. */
const ownerOf = new WeakMap<R, number>();
const seq: Record<string, number> = {};

const ch = (value: string | number, label: string) => ({ value, label });
const ACTIVE = ch("active", "Active");

/** Adds a record. Common NetBox fields (id, url, display, tags, custom fields, timestamps) are filled in here. */
function add(endpoint: string, display: string, fields: R, tenant: number | null = null): R {
  const id = (seq[endpoint] = (seq[endpoint] ?? 0) + 1);
  const rec: R = {
    id, url: `${NB}/api/${endpoint}/${id}/`, display_url: `${NB}/${endpoint}/${id}/`, display, ...fields,
    tags: fields.tags ?? [], custom_fields: {}, created: daysAgo(260 - (id % 30) - (tenant ?? 0) * 20), last_updated: daysAgo((id * 7) % 45 + 1),
  };
  (store[endpoint] ??= []).push(rec);
  if (tenant) ownerOf.set(rec, tenant);
  return rec;
}

/** A nested ("brief") copy of a record, the way NetBox embeds related objects. */
function brief(r: R, ...keys: string[]): R {
  const b: R = { id: r.id, url: r.url, display: r.display };
  for (const k of keys) b[k] = r[k];
  return b;
}
const named = (r: R) => brief(r, "name", "slug", "description");

// ---------------------------------------------------------------- shared catalog (devseed catalog())

const mfr: Record<string, R> = {};
for (const name of ["Fortinet", "Ubiquiti", "Dell", "Synology", "APC"]) {
  mfr[name] = add("dcim/manufacturers", name, { name, slug: name.toLowerCase(), description: "", devicetype_count: 0, platform_count: 0, inventoryitem_count: 0 });
}

const deviceType: Record<string, R> = {};
for (const [key, m, model, part, height] of [
  ["firewall", "Fortinet", "FortiGate 60F", "FG-60F", 1], ["switch", "Ubiquiti", "USW-Pro-24-PoE", "USW-Pro-24-POE", 1], ["hypervisor", "Dell", "PowerEdge R650", "R650", 1],
  ["nas", "Synology", "RS1221+", "RS1221+", 2], ["ups", "APC", "Smart-UPS 1500VA RM 2U", "SMT1500RM2UC", 2], ["ap", "Ubiquiti", "U6-Pro", "U6-Pro", 0],
] as [string, string, string, string, number][]) {
  deviceType[key] = add("dcim/device-types", model, {
    manufacturer: named(mfr[m]!), model, slug: `${m}-${model}`.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/-$/, ""), part_number: part, u_height: height,
    is_full_depth: ["hypervisor", "nas", "ups"].includes(key), airflow: null, weight: null, description: "", device_count: 0,
  });
}

const role: Record<string, R> = {};
for (const [key, name, color] of [
  ["firewall", "Firewall", "f44336"], ["switch", "Switch", "2196f3"], ["hypervisor", "Hypervisor", "9c27b0"], ["nas", "NAS", "ff9800"],
  ["ups", "UPS", "795548"], ["ap", "Access Point", "4caf50"], ["server", "Server", "3f51b5"],
] as [string, string, string][]) {
  role[key] = add("dcim/device-roles", name, { name, slug: name.toLowerCase().replace(/ /g, "-"), color, vm_role: key === "server", description: "", device_count: 0, virtualmachine_count: 0 });
}

const platform: Record<string, R> = {};
for (const [key, name, m] of [
  ["fortios", "FortiOS", "Fortinet"], ["unifi", "UniFi", "Ubiquiti"], ["esxi", "VMware ESXi", ""], ["dsm", "Synology DSM", "Synology"], ["windows", "Windows Server 2022", ""],
] as [string, string, string][]) {
  platform[key] = add("dcim/platforms", name, {
    name, slug: name.toLowerCase().replace(/ /g, "-"), manufacturer: m ? named(mfr[m]!) : null, description: "", device_count: 0, virtualmachine_count: 0,
  });
}

const clusterType = add("virtualization/cluster-types", "VMware vSphere", { name: "VMware vSphere", slug: "vmware-vsphere", description: "", cluster_count: 0 });
const circuitType = add("circuits/circuit-types", "Internet", { name: "Internet", slug: "internet", color: "", description: "Business internet access", circuit_count: 0 });
const provider: Record<string, R> = {};
for (const name of ["Lumenway Fiber", "Cascade Metro Networks", "Front Range Broadband"]) {
  provider[name] = add("circuits/providers", name, { name, slug: name.toLowerCase().replace(/ /g, "-"), accounts: [], asns: [], description: "", comments: "", circuit_count: 0 });
}

// ---------------------------------------------------------------- tenants (devseed tenants; tenant id = client id)

type VmSpec = [name: string, description: string, vcpus: number, memoryMB: number, diskGB: number, host: number];
type TenantSpec = {
  clientId: number; code: string; octet: number; wan: string; site: string; address: string; branch?: string; branchAt?: string;
  provider: string; circuit: string; mbps: number; cluster: string; ssid: string; vms: VmSpec[];
};
const tenantSpecs: TenantSpec[] = [
  {
    clientId: 3, code: "BLUE", octet: 10, wan: "203.0.113", site: "Bluewater HQ", address: "4100 Harbor Industrial Pkwy, Savannah, GA 31408",
    branch: "Bluewater Warehouse", branchAt: "880 Port Terminal Rd, Savannah, GA 31415",
    provider: "Lumenway Fiber", circuit: "LWF-8155-204417", mbps: 500, cluster: "BLUE-HV-CLUSTER", ssid: "Bluewater",
    vms: [["BLUE-DC01", "Domain controller, DNS, DHCP", 2, 8192, 120, 10], ["BLUE-FS01", "File and print server", 4, 16384, 800, 11],
      ["BLUE-APP01", "Warehouse management application server", 8, 32768, 250, 12]],
  },
  {
    clientId: 2, code: "HARB", octet: 20, wan: "198.51.100", site: "Harborview Dental - Main Office", address: "215 Bayfront Ave, Suite 300, Tacoma, WA 98402",
    provider: "Cascade Metro Networks", circuit: "CMN-FBR-66120938", mbps: 300, cluster: "HARB-HV-CLUSTER", ssid: "Harborview",
    vms: [["HARB-DC01", "Domain controller, DNS, DHCP", 2, 8192, 120, 10], ["HARB-PMS01", "Practice management and imaging database", 4, 24576, 500, 11]],
  },
  {
    clientId: 1, code: "SUMM", octet: 30, wan: "192.0.2", site: "Summit Ridge - Downtown Office", address: "1700 Larimer St, Floor 12, Denver, CO 80202",
    branch: "Summit Ridge - Boulder Office", branchAt: "2040 Pearl St, Boulder, CO 80302",
    provider: "Front Range Broadband", circuit: "FRB-DEN-0071452", mbps: 1000, cluster: "SUMM-HV-CLUSTER", ssid: "SummitRidge",
    vms: [["SUMM-DC01", "Domain controller, DNS, DHCP", 2, 8192, 120, 10], ["SUMM-FS01", "Client document file server", 4, 16384, 1200, 11],
      ["SUMM-RDS01", "Remote Desktop host for tax and accounting software", 8, 49152, 300, 12]],
  },
];

const tenants: R[] = [];
const tenantById = new Map<number, R>();
function addTenant(id: number, name: string, slug: string, description: string) {
  const t: R = {
    id, url: `${NB}/api/tenancy/tenants/${id}/`, display_url: `${NB}/tenancy/tenants/${id}/`, display: name, name, slug, group: null, description,
    comments: "", tags: [], custom_fields: {}, created: daysAgo(400 - id * 30), last_updated: daysAgo(20 + id),
    circuit_count: 0, cluster_count: 0, device_count: 0, ipaddress_count: 0, prefix_count: 0, rack_count: 0, site_count: 0, virtualmachine_count: 0, vlan_count: 0, vrf_count: 0,
  };
  tenants.push(t);
  tenantById.set(id, t);
  return t;
}
for (const c of clients) addTenant(c.netbox_tenant_id, c.name, c.netbox_tenant_slug, "IT-Kajigger client");
// One tenant with no client, so the tenant mapping on the admin page has something to offer.
addTenant(4, "Brightline IT - Internal", "brightline-it-internal", "The MSP's own lab and office network");

type IfaceSpec = { name: string; type: string; ip?: string; primary?: boolean; mgmt?: boolean; desc?: string; uplink?: string };
type DeviceSpec = { name: string; kind: string; platform?: string; position?: number; serial: string; desc: string; ifaces: IfaceSpec[] };

const IFACE_TYPES: Record<string, string> = {
  "1000base-t": "1000BASE-T (1GE)", "10gbase-t": "10GBASE-T (10GE)", "10gbase-x-sfpp": "SFP+ (10GE)", "100base-tx": "100BASE-TX (10/100ME)",
  virtual: "Virtual", "ieee802.11ax": "IEEE 802.11ax",
};

function mainDevices(t: TenantSpec): DeviceSpec[] {
  const c = t.code;
  const ip = (vlan: number, host: number) => `10.${t.octet}.${vlan}.${host}/24`;
  const ports: IfaceSpec[] = Array.from({ length: 8 }, (_, i) => ({ name: `Port ${i + 1}`, type: "1000base-t" }));
  return [
    { name: `${c}-SW01`, kind: "switch", platform: "unifi", position: 20, serial: `USW24P${c}7C21`, desc: "Core access switch", ifaces: [
      { name: "vlan10", type: "virtual", ip: ip(10, 2), primary: true, mgmt: true, desc: "Management SVI" }, ...ports,
      { name: "SFP+ 1", type: "10gbase-x-sfpp" }, { name: "SFP+ 2", type: "10gbase-x-sfpp" },
    ] },
    { name: `${c}-FW01`, kind: "firewall", platform: "fortios", position: 22, serial: `FGT60F${c}3G18`, desc: "Edge firewall and VPN gateway", ifaces: [
      { name: "wan1", type: "1000base-t", ip: `${t.wan}.2/29`, desc: `Internet - ${t.provider}` },
      { name: "wan2", type: "1000base-t", desc: "Spare WAN" },
      { name: "internal1", type: "1000base-t", ip: ip(10, 1), primary: true, desc: `LAN trunk to ${c}-SW01`, uplink: "Port 1" },
      { name: "internal2", type: "1000base-t" },
    ] },
    { name: `${c}-HV01`, kind: "hypervisor", platform: "esxi", position: 10, serial: `DL${c}R650X1`, desc: "Virtualization host", ifaces: [
      { name: "vmnic0", type: "10gbase-t", desc: "VM and management uplink", uplink: "Port 2" },
      { name: "vmnic1", type: "10gbase-t", desc: "Redundant uplink", uplink: "Port 3" },
      { name: "vmk0", type: "virtual", ip: ip(10, 10), primary: true, mgmt: true, desc: "ESXi management" },
      { name: "iDRAC", type: "1000base-t", ip: ip(10, 11), mgmt: true, desc: "Out-of-band management", uplink: "Port 4" },
    ] },
    { name: `${c}-NAS01`, kind: "nas", platform: "dsm", position: 7, serial: `SYN${c}1221P4`, desc: "Backup repository", ifaces: [
      { name: "LAN 1", type: "1000base-t", ip: ip(20, 5), primary: true, uplink: "Port 5" }, { name: "LAN 2", type: "1000base-t" },
    ] },
    { name: `${c}-UPS01`, kind: "ups", position: 1, serial: `APC${c}15002U`, desc: "Rack UPS", ifaces: [
      { name: "NMC", type: "100base-tx", ip: ip(10, 20), primary: true, mgmt: true, desc: "Network management card", uplink: "Port 6" },
    ] },
    { name: `${c}-AP01`, kind: "ap", platform: "unifi", serial: `U6P${c}A001`, desc: "Access point - front office", ifaces: [
      { name: "eth0", type: "1000base-t", ip: ip(10, 31), primary: true, uplink: "Port 7" }, { name: "wlan0", type: "ieee802.11ax", desc: "5 GHz radio" },
    ] },
    { name: `${c}-AP02`, kind: "ap", platform: "unifi", serial: `U6P${c}A002`, desc: "Access point - back office", ifaces: [
      { name: "eth0", type: "1000base-t", ip: ip(10, 32), primary: true, uplink: "Port 8" }, { name: "wlan0", type: "ieee802.11ax", desc: "5 GHz radio" },
    ] },
  ];
}

const VLANS: [number, string, string][] = [
  [10, "Management", "Network equipment and out-of-band management"], [20, "Servers", "Servers and storage"], [30, "Workstations", "Staff workstations and printers"],
  [40, "VoIP", "Desk phones"], [50, "Guest", "Guest wireless, internet only"],
];

const slugify = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
const ipBrief = (r: R) => brief(r, "family", "address", "description");
const deviceBrief = (r: R) => brief(r, "name", "description");
const ifaceBrief = (r: R) => brief(r, "device", "name", "description", "cable", "_occupied");
let macSeq = 0x10;
const mac = (t: number) => `02:4B:4A:${t.toString(16).padStart(2, "0")}:${(macSeq >> 8).toString(16).padStart(2, "0")}:${(macSeq++ & 0xff).toString(16).padStart(2, "0")}`.toUpperCase();

function addSite(t: TenantSpec, tenant: R, name: string, address: string, description: string) {
  return add("dcim/sites", name, {
    name, slug: slugify(name), status: ACTIVE, region: null, group: null, tenant: named(tenant), facility: "", time_zone: null, description,
    physical_address: address, shipping_address: "", latitude: null, longitude: null, comments: "",
    circuit_count: 0, device_count: 0, prefix_count: 0, rack_count: 0, virtualmachine_count: 0, vlan_count: 0,
  }, t.clientId);
}

function addDevice(t: TenantSpec, tenant: R, d: DeviceSpec, site: R, location: R, rack: R | null): { dev: R; ifaces: Record<string, R> } {
  const dt = deviceType[d.kind]!;
  const dev = add("dcim/devices", d.name, {
    name: d.name, device_type: brief(dt, "manufacturer", "model", "slug", "description"), role: named(role[d.kind]!), tenant: named(tenant),
    platform: d.platform ? named(platform[d.platform]!) : null, serial: d.serial, asset_tag: null, site: named(site), location: named(location),
    rack: rack && d.position ? named(rack) : null, position: rack && d.position ? d.position : null, face: rack && d.position ? ch("front", "Front") : null,
    parent_device: null, status: ACTIVE, airflow: null, primary_ip: null, primary_ip4: null, primary_ip6: null, oob_ip: null, cluster: null,
    virtual_chassis: null, description: d.desc, comments: "", config_context: {}, interface_count: d.ifaces.length,
  }, t.clientId);
  const ifaces: Record<string, R> = {};
  for (const ifc of d.ifaces) {
    const physical = ifc.type !== "virtual";
    const iface = add("dcim/interfaces", ifc.name, {
      device: deviceBrief(dev), vdcs: [], module: null, name: ifc.name, label: "", type: ch(ifc.type, IFACE_TYPES[ifc.type] ?? ifc.type), enabled: true,
      parent: null, bridge: null, lag: null, mtu: null, mac_address: physical ? mac(t.clientId) : null, speed: null, duplex: null, wwn: null,
      mgmt_only: !!ifc.mgmt, description: ifc.desc ?? "", mode: null, untagged_vlan: null, tagged_vlans: [], mark_connected: false,
      cable: null, link_peers: [], link_peers_type: null, connected_endpoints: null, connected_endpoints_type: null, connected_endpoints_reachable: null,
      count_ipaddresses: 0, count_fhrp_groups: 0, _occupied: false,
    }, t.clientId);
    ifaces[ifc.name] = iface;
    if (!ifc.ip) continue;
    const ip = addIp(t, tenant, ifc.ip, ifaceBrief(iface), "dcim.interface", ifc.name === "mgmt" ? "" : `${d.name.toLowerCase()}.${t.code.toLowerCase()}.example.net`, `${d.name} ${ifc.name}`);
    iface.count_ipaddresses = 1;
    if (ifc.primary) dev.primary_ip = dev.primary_ip4 = ipBrief(ip);
  }
  return { dev, ifaces };
}

function addIp(t: TenantSpec, tenant: R, address: string, assigned: R, type: string, dns: string, description: string) {
  return add("ipam/ip-addresses", address, {
    address, family: ch(4, "IPv4"), vrf: null, tenant: named(tenant), status: ACTIVE, role: null, assigned_object_type: type, assigned_object_id: assigned.id,
    assigned_object: assigned, nat_inside: null, nat_outside: [], dns_name: dns, description, comments: "",
  }, t.clientId);
}

function addPrefix(t: TenantSpec, tenant: R, prefix: string, status: R, description: string, site: R | null, vlan: R | null) {
  return add("ipam/prefixes", prefix, {
    prefix, family: ch(4, "IPv4"), vrf: null, scope_type: site ? "dcim.site" : null, scope_id: site?.id ?? null, scope: site ? named(site) : null,
    tenant: named(tenant), vlan: vlan ? brief(vlan, "vid", "name", "description") : null, status, role: null, is_pool: false, mark_utilized: false,
    description, comments: "", children: 0, _depth: 0,
  }, t.clientId);
}

function addVlan(t: TenantSpec, tenant: R, site: R, vid: number, name: string, description: string) {
  return add("ipam/vlans", `${name} (${vid})`, {
    site: named(site), group: null, vid, name, tenant: named(tenant), status: ACTIVE, role: null, qinq_role: null, qinq_svlan: null,
    description, comments: "", l2vpn_termination: null, prefix_count: 0,
  }, t.clientId);
}

let cableSeq = 0;
function addCable(t: TenantSpec, tenant: R, a: R, b: R) {
  const term = (i: R) => ({ object_type: "dcim.interface", object_id: i.id, object: ifaceBrief(i), display: `${i.device.display} ${i.name}`, url: i.url });
  const cable = add("dcim/cables", `${t.code}-C${String(++cableSeq).padStart(3, "0")}`, {
    type: ch("cat6", "CAT6"), a_terminations: [term(a)], b_terminations: [term(b)], status: ch("connected", "Connected"), tenant: named(tenant),
    label: `${t.code}-C${String(cableSeq).padStart(3, "0")}`, color: "2196f3", length: null, length_unit: null, description: "", comments: "",
  }, t.clientId);
  for (const [x, y] of [[a, b], [b, a]] as [R, R][]) {
    x.cable = brief(cable, "label", "description");
    x._occupied = true;
    x.link_peers = [ifaceBrief(y)];
    x.link_peers_type = "dcim.interface";
    x.connected_endpoints = [ifaceBrief(y)];
    x.connected_endpoints_type = "dcim.interface";
    x.connected_endpoints_reachable = true;
  }
}

/** Devices by name, for the journal and for summaries. */
const deviceByName = new Map<string, R>();

for (const t of tenantSpecs) {
  const tenant = tenantById.get(t.clientId)!;
  const code = t.code.toLowerCase();
  const site = addSite(t, tenant, t.site, t.address, "Main office");
  const room = add("dcim/locations", "Server Room", {
    name: "Server Room", slug: "server-room", site: named(site), parent: null, status: ACTIVE, tenant: named(tenant), facility: "", description: "", comments: "",
    rack_count: 1, device_count: 0, _depth: 0,
  }, t.clientId);
  const rack = add("dcim/racks", `${t.code}-R01`, {
    name: `${t.code}-R01`, facility_id: null, site: named(site), location: named(room), tenant: named(tenant), status: ACTIVE, role: null, rack_type: null,
    form_factor: ch("wall-frame", "Wall-mounted frame"), width: ch(19, "19 inches"), serial: "", asset_tag: null, u_height: 24, starting_unit: 1,
    desc_units: false, outer_width: null, outer_depth: null, outer_unit: null, mounting_depth: null, max_weight: null, weight: null,
    description: "Wall-mount network and server rack", comments: "", device_count: 0, powerfeed_count: 0,
  }, t.clientId);

  addPrefix(t, tenant, `10.${t.octet}.0.0/16`, ch("container", "Container"), `${tenant.name} internal address space`, null, null);
  const vlanByVid: Record<number, R> = {};
  for (const [vid, name, desc] of VLANS) {
    vlanByVid[vid] = addVlan(t, tenant, site, vid, name, desc);
    addPrefix(t, tenant, `10.${t.octet}.${vid}.0/24`, ACTIVE, name, site, vlanByVid[vid]!);
  }
  addPrefix(t, tenant, `${t.wan}.0/29`, ACTIVE, `Internet handoff - ${t.provider}`, site, null);

  const ifaceOf: Record<string, R> = {};
  const specs = mainDevices(t);
  for (const d of specs) {
    const { dev, ifaces } = addDevice(t, tenant, d, site, room, rack);
    deviceByName.set(d.name, dev);
    for (const [n, i] of Object.entries(ifaces)) ifaceOf[`${d.name}/${n}`] = i;
  }
  for (const d of specs) {
    for (const ifc of d.ifaces) if (ifc.uplink) addCable(t, tenant, ifaceOf[`${d.name}/${ifc.name}`]!, ifaceOf[`${t.code}-SW01/${ifc.uplink}`]!);
  }

  const cluster = add("virtualization/clusters", t.cluster, {
    name: t.cluster, type: named(clusterType), group: null, status: ACTIVE, tenant: named(tenant), scope_type: "dcim.site", scope_id: site.id, scope: named(site),
    description: "Production virtualization cluster", comments: "", allocated_vcpus: 0, allocated_memory: 0, allocated_disk: 0, device_count: 1, virtualmachine_count: t.vms.length,
  }, t.clientId);
  const host = deviceByName.get(`${t.code}-HV01`)!;
  host.cluster = brief(cluster, "name", "description");
  for (const [name, description, vcpus, memory, diskGB, hostOctet] of t.vms) {
    const vm = add("virtualization/virtual-machines", name, {
      name, status: ACTIVE, site: named(site), cluster: brief(cluster, "name", "description"), device: deviceBrief(host), serial: "", role: named(role.server!),
      tenant: named(tenant), platform: named(platform.windows!), primary_ip: null, primary_ip4: null, primary_ip6: null, vcpus, memory, disk: diskGB * 1000,
      description, comments: "", config_template: null, config_context: {}, interface_count: 1, virtual_disk_count: 1,
    }, t.clientId);
    deviceByName.set(name, vm);
    const nic = add("virtualization/interfaces", "Ethernet0", {
      virtual_machine: brief(vm, "name", "description"), name: "Ethernet0", enabled: true, parent: null, bridge: null, mtu: null, mac_address: mac(t.clientId),
      description: "Servers VLAN", mode: null, untagged_vlan: null, tagged_vlans: [], vrf: null, count_ipaddresses: 1, count_fhrp_groups: 0,
    }, t.clientId);
    add("virtualization/virtual-disks", "Hard disk 1", { virtual_machine: brief(vm, "name", "description"), name: "Hard disk 1", size: diskGB * 1000, description: "" }, t.clientId);
    const ip = addIp(t, tenant, `10.${t.octet}.20.${hostOctet}/24`, brief(nic, "virtual_machine", "name", "description"), "virtualization.vminterface",
      `${name.toLowerCase()}.${code}.example.net`, name);
    vm.primary_ip = vm.primary_ip4 = ipBrief(ip);
    cluster.allocated_vcpus += vcpus;
    cluster.allocated_memory += memory;
    cluster.allocated_disk += diskGB * 1000;
  }

  const circuit = add("circuits/circuits", t.circuit, {
    cid: t.circuit, provider: named(provider[t.provider]!), provider_account: null, type: named(circuitType), status: ACTIVE, tenant: named(tenant),
    install_date: daysAgo(700 + t.clientId * 40).slice(0, 10), termination_date: null, commit_rate: t.mbps * 1000, description: `${t.mbps} Mbps business internet`,
    distance: null, distance_unit: null, termination_a: null, termination_z: null, comments: "",
  }, t.clientId);
  const term = add("circuits/circuit-terminations", `${t.circuit}: Termination A`, {
    circuit: brief(circuit, "cid", "description"), term_side: "A", termination_type: "dcim.site", termination_id: site.id, termination: named(site),
    port_speed: t.mbps * 1000, upstream_speed: t.mbps * 1000, xconnect_id: "", pp_info: "", description: `Handoff in ${t.code}-R01`, mark_connected: false, cable: null,
  }, t.clientId);
  circuit.termination_a = brief(term, "termination", "port_speed", "upstream_speed", "xconnect_id", "description");

  for (const [suffix, vid, desc] of [["-Staff", 30, "Staff wireless"], ["-Guest", 50, "Guest wireless, internet only"]] as [string, number, string][]) {
    add("wireless/wireless-lans", `${t.ssid}${suffix}`, {
      ssid: `${t.ssid}${suffix}`, group: null, status: ACTIVE, vlan: brief(vlanByVid[vid]!, "vid", "name", "description"), scope_type: "dcim.site", scope_id: site.id,
      scope: named(site), tenant: named(tenant), auth_type: ch("wpa-personal", "WPA Personal (PSK)"), auth_cipher: ch("aes", "AES"), description: desc, comments: "",
    }, t.clientId);
  }

  if (t.branch) {
    const branch = addSite(t, tenant, t.branch, t.branchAt!, "Branch location");
    const closet = add("dcim/locations", "Network Closet", {
      name: "Network Closet", slug: "network-closet", site: named(branch), parent: null, status: ACTIVE, tenant: named(tenant), facility: "", description: "", comments: "",
      rack_count: 0, device_count: 0, _depth: 0,
    }, t.clientId);
    const vlan = addVlan(t, tenant, branch, 110, "Branch LAN", "");
    addPrefix(t, tenant, `10.${t.octet}.110.0/24`, ACTIVE, "Branch LAN", branch, vlan);
    [
      { name: `${t.code}-BR-SW01`, kind: "switch", platform: "unifi", serial: `USW24P${t.code}9B02`, desc: "Branch switch" },
      { name: `${t.code}-BR-AP01`, kind: "ap", platform: "unifi", serial: `U6P${t.code}B001`, desc: "Branch access point" },
    ].forEach((d, i) => {
      const { dev } = addDevice(t, tenant, { ...d, ifaces: [{ name: "mgmt", type: "virtual", mgmt: true, ip: `10.${t.octet}.110.${2 + i}/24`, primary: true }] }, branch, closet, null);
      // devseed gives branch management addresses no DNS name and a "<device> management" description.
      const ip = store["ipam/ip-addresses"]!.at(-1)!;
      ip.description = `${d.name} management`;
      deviceByName.set(d.name, dev);
    });
  }
}

// ---------------------------------------------------------------- counts

const all = (endpoint: string) => store[endpoint] ?? [];
const countWhere = (endpoint: string, pred: (r: R) => boolean) => all(endpoint).filter(pred).length;
const refId = (r: R, field: string) => r[field]?.id;

for (const s of all("dcim/sites")) {
  s.device_count = countWhere("dcim/devices", (d) => refId(d, "site") === s.id);
  s.rack_count = countWhere("dcim/racks", (r) => refId(r, "site") === s.id);
  s.vlan_count = countWhere("ipam/vlans", (v) => refId(v, "site") === s.id);
  s.prefix_count = countWhere("ipam/prefixes", (p) => p.scope_id === s.id);
  s.virtualmachine_count = countWhere("virtualization/virtual-machines", (v) => refId(v, "site") === s.id);
  s.circuit_count = countWhere("circuits/circuit-terminations", (c) => c.termination_id === s.id);
}
for (const l of all("dcim/locations")) l.device_count = countWhere("dcim/devices", (d) => refId(d, "location") === l.id);
for (const r of all("dcim/racks")) r.device_count = countWhere("dcim/devices", (d) => refId(d, "rack") === r.id);
for (const v of all("ipam/vlans")) v.prefix_count = countWhere("ipam/prefixes", (p) => refId(p, "vlan") === v.id);
for (const dt of all("dcim/device-types")) dt.device_count = countWhere("dcim/devices", (d) => refId(d, "device_type") === dt.id);
for (const r of all("dcim/device-roles")) {
  r.device_count = countWhere("dcim/devices", (d) => refId(d, "role") === r.id);
  r.virtualmachine_count = countWhere("virtualization/virtual-machines", (v) => refId(v, "role") === r.id);
}
for (const p of all("dcim/platforms")) {
  p.device_count = countWhere("dcim/devices", (d) => refId(d, "platform") === p.id);
  p.virtualmachine_count = countWhere("virtualization/virtual-machines", (v) => refId(v, "platform") === p.id);
}
for (const m of all("dcim/manufacturers")) {
  m.devicetype_count = countWhere("dcim/device-types", (d) => refId(d, "manufacturer") === m.id);
  m.platform_count = countWhere("dcim/platforms", (p) => refId(p, "manufacturer") === m.id);
}
clusterType.cluster_count = all("virtualization/clusters").length;
circuitType.circuit_count = all("circuits/circuits").length;
for (const p of all("circuits/providers")) p.circuit_count = countWhere("circuits/circuits", (c) => refId(c, "provider") === p.id);
for (const t of tenants) {
  const own = (endpoint: string) => countWhere(endpoint, (r) => refId(r, "tenant") === t.id);
  Object.assign(t, {
    circuit_count: own("circuits/circuits"), cluster_count: own("virtualization/clusters"), device_count: own("dcim/devices"), ipaddress_count: own("ipam/ip-addresses"),
    prefix_count: own("ipam/prefixes"), rack_count: own("dcim/racks"), site_count: own("dcim/sites"), virtualmachine_count: own("virtualization/virtual-machines"),
    vlan_count: own("ipam/vlans"),
  });
}

// ---------------------------------------------------------------- journal entries

const users = [
  { id: 1, username: "alex.morgan" }, { id: 2, username: "priya.shah" }, { id: 3, username: "marcus.lee" }, { id: 4, username: "jordan.ellis" },
].map((u) => ({ ...u, url: `${NB}/api/users/users/${u.id}/`, display: u.username }));

const JOURNAL: [device: string, kind: "info" | "success" | "warning" | "danger", user: number, hoursAgo: number, text: string][] = [
  ["SUMM-FW01", "success", 2, 30, "Firmware updated during the Saturday maintenance window. VPN tunnels to the Boulder office came back up on their own."],
  ["SUMM-FW01", "info", 1, 400, "Replaced the spare WAN patch cable. **wan2** stays unused until the backup circuit is ordered."],
  ["SUMM-HV01", "warning", 3, 52, "Datastore at 81% after month-end. Plan to extend the backup retention volume on SUMM-NAS01 before tax season."],
  ["HARB-UPS01", "success", 4, 170, "Battery cartridge replaced. Self-test passed, runtime at 38 minutes under current load."],
  ["HARB-SW01", "info", 2, 900, "Ports 7 and 8 feed the two treatment-room access points. Label the patch panel if they are ever moved."],
  ["BLUE-SW01", "info", 3, 75, "Added the warehouse scanners to the Workstations VLAN on port profiles. No change to the uplinks."],
  ["BLUE-AP02", "danger", 4, 6, "Back office AP dropped off for 20 minutes this morning. Rebooted from the controller; watching it."],
  ["BLUE-NAS01", "success", 1, 20, "Restore test of the warehouse share completed in 14 minutes."],
];
for (const [name, kind, user, h, comments] of JOURNAL) {
  const dev = deviceByName.get(name)!;
  add("extras/journal-entries", `${hoursAgo(h).slice(0, 16).replace("T", " ")} (${kind[0]!.toUpperCase()}${kind.slice(1)})`, {
    assigned_object_type: "dcim.device", assigned_object_id: dev.id, assigned_object: deviceBrief(dev), created_by: users.find((u) => u.id === user)!,
    kind: ch(kind, kind[0]!.toUpperCase() + kind.slice(1)), comments,
  }, ownerOf.get(dev) ?? null).created = hoursAgo(h);
}

// ---------------------------------------------------------------- helpers for the routes

const strip = (r: R): R => Object.fromEntries(Object.entries(r).filter(([k]) => !k.startsWith("_") || k === "_depth" || k === "_occupied"));

/** The tenant of a client, or a 404 / 409 the way the server answers. */
function clientTenant(clientId: string): R {
  const c = clients.find((x) => String(x.id) === clientId);
  if (!c) throw new DemoError(404, "client not found", "not_found");
  const t = tenantById.get(c.netbox_tenant_id);
  if (!t) throw new DemoError(409, "This client is not linked to a NetBox tenant.", "netbox_not_linked");
  return t;
}

function entryOf(ctx: Ctx): Entry {
  const e = byEndpoint.get(`${ctx.params.app}/${ctx.params.model}`);
  if (!e) throw new DemoError(404, "unknown NetBox object type", "not_found");
  return e;
}

const ip4 = (s: string) => s.split("/")[0]!.split(".").reduce((n, o) => n * 256 + Number(o), 0);
function cidr(s: string): [number, number] {
  const [addr, len] = s.split("/");
  const bits = Number(len ?? 32);
  const size = 2 ** (32 - bits);
  const start = Math.floor(ip4(addr!) / size) * size;
  return [start, start + size - 1];
}
const inside = (inner: string, outer: string) => {
  const [a, b] = cidr(inner);
  const [c, d] = cidr(outer);
  return a >= c && b <= d;
};

/** Filters NetBox understands for the demo's records; NetBox ignores filter names it does not know, and so does this. */
const IGNORED = new Set(["q", "limit", "offset", "sort", "ordering", "brief", "fields", "omit"]);
function matches(endpoint: string, r: R, key: string, values: string[]): boolean {
  const any = (v: unknown) => v !== undefined && v !== null && values.includes(String(v));
  switch (key) {
    case "tenant_id": return any(r.tenant?.id);
    case "device_id":
      if (endpoint === "ipam/ip-addresses") return r.assigned_object_type === "dcim.interface" && any(r.assigned_object?.device?.id);
      break;
    case "virtual_machine_id":
      if (endpoint === "ipam/ip-addresses") return r.assigned_object_type === "virtualization.vminterface" && any(r.assigned_object?.virtual_machine?.id);
      break;
    case "interface_id": return r.assigned_object_type === "dcim.interface" && any(r.assigned_object_id);
    case "vminterface_id": return r.assigned_object_type === "virtualization.vminterface" && any(r.assigned_object_id);
    case "site_id":
      if ("scope_type" in r && !("site" in r)) return r.scope_type === "dcim.site" && any(r.scope_id);
      break;
    case "parent":
      if (endpoint === "ipam/ip-addresses" || endpoint === "ipam/prefixes") {
        const own = r.address ?? r.prefix;
        return values.some((v) => inside(own, v) && own !== v);
      }
      break;
    case "within": return typeof r.prefix === "string" && values.some((v) => inside(r.prefix, v) && r.prefix !== v);
  }
  if (key.endsWith("_id") && !(key in r)) {
    const stem = key.slice(0, -3);
    if (stem in r) return any(r[stem]?.id);
    return true;
  }
  if (!(key in r)) return true;
  const v = r[key];
  if (v && typeof v === "object") return any(v.value ?? v.id);
  return any(v);
}

const TEXT_FIELDS = ["display", "name", "description", "dns_name", "serial", "ssid", "cid", "address", "prefix", "model", "physical_address", "comments", "label"];
function textMatch(r: R, q: string) {
  const s = q.toLowerCase();
  return TEXT_FIELDS.some((f) => typeof r[f] === "string" && r[f].toLowerCase().includes(s)) || (typeof r.vid === "number" && String(r.vid) === s);
}

function sortValue(v: unknown): string | number {
  if (v === null || v === undefined) return "";
  if (typeof v === "number") return v;
  if (typeof v === "object") {
    const o = v as R;
    return o.label ?? o.display ?? o.name ?? String(o.value ?? "");
  }
  if (typeof v === "string" && /^\d+\.\d+\.\d+\.\d+(\/\d+)?$/.test(v)) return ip4(v) * 100 + Number(v.split("/")[1] ?? 32);
  return String(v);
}

/** Records of a type visible in a scope: all of them globally, the tenant's own in client scope (shared catalog types: all). */
function visible(e: Entry, tenantId: number | null): R[] {
  const rows = all(e.endpoint);
  if (tenantId === null || e.scope === "global") return rows;
  return rows.filter((r) => ownerOf.get(r) === tenantId);
}

function listObjects(ctx: Ctx, tenantId: number | null) {
  const e = entryOf(ctx);
  const q = ctx.query;
  if (tenantId !== null && e.special === "object_scoped" && e.generic && (!q.get(e.generic.type_field) || !q.get(e.generic.id_field))) {
    throw new DemoError(400, `${e.generic.type_field} and ${e.generic.id_field} are required in a client's view`, "invalid");
  }
  let rows = visible(e, tenantId);
  if (e.endpoint === "core/object-changes") rows = changesFor(q.get("changed_object_type"), q.get("changed_object_id"));
  const params = new Map<string, string[]>();
  q.forEach((v, k) => {
    if (IGNORED.has(k) || (tenantId !== null && k.startsWith("tenant"))) return;
    params.set(k, [...(params.get(k) ?? []), ...v.split(",")]);
  });
  for (const [k, values] of params) rows = rows.filter((r) => matches(e.endpoint, r, k, values));
  const text = (q.get("q") ?? "").trim();
  if (text) rows = rows.filter((r) => textMatch(r, text));
  const sort = q.get("sort") || q.get("ordering") || "";
  rows = [...rows];
  if (sort) {
    const desc = sort.startsWith("-");
    const key = sort.replace(/^-/, "").split(",")[0]!;
    rows.sort((a, b) => {
      const x = sortValue(a[key]);
      const y = sortValue(b[key]);
      const c = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
      return desc ? -c : c;
    });
  } else if (e.endpoint === "extras/journal-entries" || e.endpoint === "core/object-changes") {
    rows.sort((a, b) => String(b.created ?? b.time).localeCompare(String(a.created ?? a.time)));
  } else {
    rows.sort((a, b) => String(sortValue(a.address ?? a.prefix ?? a.display)).localeCompare(String(sortValue(b.address ?? b.prefix ?? b.display)), undefined, { numeric: true }));
  }
  const total = rows.length;
  const offset = Number(q.get("offset") || 0);
  const limit = Math.min(Number(q.get("limit") || 50), 1000);
  return { items: rows.slice(offset, offset + limit).map(strip), total };
}

function getObject(ctx: Ctx, tenantId: number | null) {
  const e = entryOf(ctx);
  const r = visible(e, tenantId).find((x) => String(x.id) === ctx.params.nbid);
  if (!r) throw new DemoError(404, `${e.label_singular.toLowerCase()} not found`, "not_found");
  return strip(r);
}

// ---------------------------------------------------------------- change log (made up per record on request)

const SNAPSHOT_SKIP = new Set(["id", "url", "display_url", "display", "created", "last_updated", "custom_fields", "tags"]);
function snapshot(r: R): R {
  const out: R = {};
  for (const [k, v] of Object.entries(r)) {
    if (SNAPSHOT_SKIP.has(k) || k.startsWith("_") || /_count$/.test(k) || k === "link_peers" || k === "connected_endpoints") continue;
    out[k] = v && typeof v === "object" && !Array.isArray(v) ? (v.value ?? v.id ?? null) : v;
  }
  return out;
}

/** A "created" entry for the record, and an update when devseed set its primary address afterward. */
function changesFor(contentType: string | null, id: string | null): R[] {
  const e = contentType ? byContentType.get(contentType) : undefined;
  const r = e && id ? all(e.endpoint).find((x) => String(x.id) === id) : undefined;
  if (!e || !r) return [];
  const post = snapshot(r);
  const base = {
    user: users[0], user_name: users[0]!.username, changed_object_type: contentType, changed_object_id: r.id, object_repr: r.display, message: "",
    related_object_type: null, related_object_id: null,
  };
  const out: R[] = [{
    id: r.id * 10 + 1, url: `${NB}/api/core/object-changes/${r.id * 10 + 1}/`, display: `${r.display} (Created)`, time: r.created,
    request_id: `6b1f0c52-0000-4000-8000-${String(r.id).padStart(12, "0")}`, action: ch("create", "Created"), ...base,
    prechange_data: null, postchange_data: { ...post, primary_ip: null, primary_ip4: null },
  }];
  if (r.primary_ip4) {
    out.unshift({
      id: r.id * 10 + 2, url: `${NB}/api/core/object-changes/${r.id * 10 + 2}/`, display: `${r.display} (Updated)`, time: iso30(r.created),
      request_id: `6b1f0c52-0000-4000-8001-${String(r.id).padStart(12, "0")}`, action: ch("update", "Updated"), ...base,
      prechange_data: { ...post, primary_ip: null, primary_ip4: null }, postchange_data: post,
    });
  }
  return out;
}
const iso30 = (t: string) => new Date(Date.parse(t) + 30_000).toISOString();

// ---------------------------------------------------------------- field metadata (derived from the records)

const STATUS_CHOICES: Record<string, string[][]> = {
  default: [["planned", "Planned"], ["staged", "Staged"], ["active", "Active"], ["offline", "Offline"], ["failed", "Failed"], ["decommissioning", "Decommissioning"]],
  "dcim/sites": [["planned", "Planned"], ["staging", "Staging"], ["active", "Active"], ["decommissioning", "Decommissioning"], ["retired", "Retired"]],
  "dcim/racks": [["reserved", "Reserved"], ["available", "Available"], ["planned", "Planned"], ["active", "Active"], ["deprecated", "Deprecated"]],
  "ipam/prefixes": [["container", "Container"], ["active", "Active"], ["reserved", "Reserved"], ["deprecated", "Deprecated"]],
  "ipam/ip-addresses": [["active", "Active"], ["reserved", "Reserved"], ["deprecated", "Deprecated"], ["dhcp", "DHCP"], ["slaac", "SLAAC"]],
  "ipam/vlans": [["active", "Active"], ["reserved", "Reserved"], ["deprecated", "Deprecated"]],
  "wireless/wireless-lans": [["active", "Active"], ["reserved", "Reserved"], ["disabled", "Disabled"], ["deprecated", "Deprecated"]],
  "circuits/circuits": [["planned", "Planned"], ["provisioning", "Provisioning"], ["active", "Active"], ["offline", "Offline"], ["deprovisioning", "Deprovisioning"], ["decommissioned", "Decommissioned"]],
  "dcim/cables": [["connected", "Connected"], ["planned", "Planned"], ["decommissioning", "Decommissioning"]],
};
const UNIT_LABELS: Record<string, string> = {
  commit_rate: "Commit rate (Kbps)", port_speed: "Port speed (Kbps)", upstream_speed: "Upstream speed (Kbps)", memory: "Memory (MB)", disk: "Disk (MB)", size: "Size (MB)",
};
const READ_ONLY = new Set(["id", "url", "display_url", "display", "created", "last_updated", "cable", "link_peers", "link_peers_type", "connected_endpoints",
  "connected_endpoints_type", "connected_endpoints_reachable", "family", "children", "assigned_object", "scope", "termination", "termination_a", "termination_z"]);

const metaCache = new Map<string, R[]>();
function metaFields(e: Entry): R[] {
  if (e.read_only) return [];
  const cached = metaCache.get(e.endpoint);
  if (cached) return cached;
  const rows = all(e.endpoint);
  const fields: R[] = [];
  const seen = new Set<string>();
  for (const r of rows) {
    for (const [name, v] of Object.entries(r)) {
      if (seen.has(name) || name.startsWith("_") || v === null || v === undefined) continue;
      seen.add(name);
      const f: R = {
        name, label: UNIT_LABELS[name] ?? name.replace(/_/g, " ").replace(/^./, (c) => c.toUpperCase()), type: "string", required: ["name", "address", "prefix", "vid", "ssid", "cid"].includes(name),
        read_only: READ_ONLY.has(name) || /_count$/.test(name) || /^count_/.test(name), many: false, choices: null, related: null,
      };
      if (typeof v === "boolean") f.type = "boolean";
      else if (typeof v === "number") f.type = "integer";
      else if (typeof v === "string") f.type = /^\d{4}-\d{2}-\d{2}T/.test(v) ? "datetime" : /^\d{4}-\d{2}-\d{2}$/.test(v) ? "date" : name === "slug" ? "slug" : "string";
      else if (Array.isArray(v)) Object.assign(f, { type: "list", many: true, related: name === "tags" ? "extras/tags" : null });
      else if ("value" in v && "label" in v) {
        const observed = [...new Map(rows.map((x) => x[name]).filter(Boolean).map((c: R) => [c.value, c])).values()];
        const list = name === "status" ? (STATUS_CHOICES[e.endpoint] ?? STATUS_CHOICES.default!).map(([value, label]) => ({ value, label })) : observed;
        Object.assign(f, { type: "choice", choices: list });
      } else if ("url" in v) {
        const m = /\/api\/([a-z0-9-]+\/[a-z0-9-]+)\/\d+\/?$/.exec(String(v.url));
        Object.assign(f, { type: "object", related: m ? m[1] : null });
      } else f.type = "field";
      fields.push(f);
    }
  }
  metaCache.set(e.endpoint, fields);
  return fields;
}

// ---------------------------------------------------------------- summary and search

function summary(tenant: R) {
  const counts: Record<string, number> = {};
  for (const e of entries) if (e.scope === "tenant" || e.scope === "tenant_filter") counts[e.key] = visible(e, tenant.id).length;
  counts["tenancy.contact-assignments"] = 0;
  return { configured: true, linked: true, tenant: { id: tenant.id, name: tenant.name, slug: tenant.slug, url: tenant.display_url }, counts };
}

function search(ctx: Ctx, tenant: R) {
  const q = (ctx.query.get("q") ?? "").trim();
  if (!q) return { items: [], total: 0, totals: {} };
  const items: R[] = [];
  const totals: Record<string, number> = {};
  let total = 0;
  for (const e of entries.filter((x) => x.primary)) {
    const hits = visible(e, tenant.id).filter((r) => textMatch(r, q));
    if (!hits.length) continue;
    totals[e.key] = hits.length;
    total += hits.length;
    for (const r of hits.slice(0, 5)) {
      items.push({ type: e.key, endpoint: e.endpoint, label_singular: e.label_singular, icon: e.icon, id: r.id, display: r.display, description: r.description || r.dns_name || "" });
    }
  }
  return { items, total, totals };
}

function availableIps(ctx: Ctx, tenantId: number) {
  const prefix = visible(byEndpoint.get("ipam/prefixes")!, tenantId).find((r) => String(r.id) === ctx.params.nbid);
  if (!prefix) throw new DemoError(404, "prefix not found", "not_found");
  const [start, end] = cidr(prefix.prefix);
  const len = prefix.prefix.split("/")[1];
  const used = new Set(all("ipam/ip-addresses").map((r) => ip4(r.address)));
  const limit = Number(ctx.query.get("limit") || 50);
  const items: R[] = [];
  for (let n = start + 1; n < end && items.length < limit; n++) {
    if (used.has(n)) continue;
    items.push({ family: 4, address: `${[24, 16, 8, 0].map((s) => (n >>> s) & 255).join(".")}/${len}`, vrf: null });
  }
  return { items, total: items.length };
}

/** The rack's units, top first, the way the elevation endpoint lists them (the page itself draws NetBox's SVG). */
function elevation(ctx: Ctx, tenantId: number) {
  const rack = visible(byEndpoint.get("dcim/racks")!, tenantId).find((r) => String(r.id) === ctx.params.nbid);
  if (!rack) throw new DemoError(404, "rack not found", "not_found");
  const face = ctx.query.get("face") === "rear" ? "rear" : "front";
  const inRack = all("dcim/devices").filter((d) => d.rack?.id === rack.id);
  const items: R[] = [];
  for (let u = rack.u_height; u >= 1; u--) {
    const dev = inRack.find((d) => u >= d.position && u < d.position + Math.max(1, d.device_type ? deviceTypeHeight(d) : 1));
    items.push({ id: u, name: `U${u}`, face: ch(face, face === "front" ? "Front" : "Rear"), device: dev ? deviceBrief(dev) : null, occupied: !!dev, display: `U${u}` });
  }
  return { items, total: items.length };
}
const deviceTypeHeight = (d: R) => all("dcim/device-types").find((t) => t.id === d.device_type.id)?.u_height ?? 1;

// ---------------------------------------------------------------- routes

export function register() {
  const config = { url: NB, has_token: true, verify_tls: true, configured: true, public_url: "" };
  get("/netbox/config", () => config);
  on("PUT", "/netbox/config", () => { throw notSaved(); });
  on("POST", "/netbox/test", () => ({ ok: true, netbox_version: NETBOX_VERSION, error: null, warning: "" }));
  get("/netbox/registry", () => ({ groups }));
  get("/netbox/meta/:app/:model", (c) => {
    const e = entryOf(c);
    return { type: e, fields: metaFields(e) };
  });

  get("/netbox/tenants", (c) => {
    const q = (c.query.get("q") ?? "").trim().toLowerCase();
    const items = tenants
      .filter((t) => !q || t.name.toLowerCase().includes(q) || t.slug.includes(q))
      .map((t) => {
        const client = clients.find((x) => x.netbox_tenant_id === t.id);
        return { ...t, client_id: client?.id ?? null, client_name: client?.name ?? null, client_archived: false };
      });
    return { items, total: items.length };
  });
  on("POST", "/netbox/sync-tenants", () => { throw notSaved(); });
  on("*", "/clients/:id/netbox/link", () => { throw notSaved(); });
  get("/clients/:id/netbox/summary", (c) => summary(clientTenant(c.params.id!)));
  get("/clients/:id/netbox/search", (c) => search(c, clientTenant(c.params.id!)));

  // Specific nested helpers first: the generic patterns below would also match these paths.
  get("/clients/:id/netbox/o/ipam/prefixes/:nbid/available-ips", (c) => availableIps(c, clientTenant(c.params.id!).id));
  get("/clients/:id/netbox/o/dcim/racks/:nbid/elevation", (c) => elevation(c, clientTenant(c.params.id!).id));
  on("*", "/clients/:id/netbox/o/:app/:model/:nbid/:action", () => { throw notSaved(); });

  get("/clients/:id/netbox/o/:app/:model/:nbid", (c) => getObject(c, clientTenant(c.params.id!).id));
  get("/clients/:id/netbox/o/:app/:model", (c) => listObjects(c, clientTenant(c.params.id!).id));
  get("/netbox/o/:app/:model/:nbid", (c) => getObject(c, null));
  get("/netbox/o/:app/:model", (c) => listObjects(c, null));
  on("*", "/clients/:id/netbox/o/:app/:model/:nbid", () => { throw notSaved(); });
  on("*", "/clients/:id/netbox/o/:app/:model", () => { throw notSaved(); });
  on("*", "/netbox/o/:app/:model/:nbid", () => { throw notSaved(); });
  on("*", "/netbox/o/:app/:model", () => { throw notSaved(); });
}
