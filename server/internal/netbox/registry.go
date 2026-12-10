package netbox

import "strings"

// Scope says how a NetBox object type is tied to a tenant, which decides how client-scoped routes guard it.
type Scope string

const (
	// ScopeTenant: the model has a tenant field. Lists are forced to the tenant, creates are forced into it.
	ScopeTenant Scope = "tenant"
	// ScopeTenantFilter: no tenant field, but the tenant_id list filter works (resolved through the device).
	ScopeTenantFilter Scope = "tenant_filter"
	// ScopeParent: reachable only through a parent object that must itself belong to the tenant.
	ScopeParent Scope = "parent"
	// ScopeGlobal: shared catalog. Readable from any context, writable only through the global route.
	ScopeGlobal Scope = "global"
	// ScopeSpecial: attached to another object through a generic (type, id) pair; see ObjectType.Special.
	ScopeSpecial Scope = "special"
)

const (
	// specialTenantAssignment: the generic pair always points at the tenant itself (contact assignments).
	specialTenantAssignment = "tenant_assignment"
	// specialObjectScoped: the caller names the object; it must belong to the tenant (journal, change log).
	specialObjectScoped = "object_scoped"

	tenantContentType = "tenancy.tenant"
)

// ParentRef links a type to the parent type that carries its tenant.
type ParentRef struct {
	Filter string `json:"filter,omitempty"` // list filter that takes parent ids, e.g. "device_id"
	Field  string `json:"field,omitempty"`  // write field that holds the parent id, e.g. "device"
	Type   string `json:"type"`             // registry key of the parent type, e.g. "dcim.devices"
}

// GenericRef describes a generic relation: a content type field plus an object id field.
type GenericRef struct {
	TypeField    string   `json:"type_field"`
	IDField      string   `json:"id_field"`
	ContentTypes []string `json:"content_types,omitempty"` // allowed targets; empty = any tenant-owned registry type
}

// ObjectType is one entry of the registry that drives routing, scoping, and the UI navigation.
type ObjectType struct {
	Key           string      `json:"key"`      // "dcim.devices"
	Endpoint      string      `json:"endpoint"` // "dcim/devices" (under NetBox /api/ and under our /netbox/o/)
	App           string      `json:"app"`
	Model         string      `json:"model"`
	Label         string      `json:"label"`
	LabelSingular string      `json:"label_singular"`
	Group         string      `json:"group"`
	Icon          string      `json:"icon"` // lucide icon name
	ContentType   string      `json:"content_type"`
	Scope         Scope       `json:"scope"`
	Special       string      `json:"special,omitempty"`
	ReadOnly      bool        `json:"read_only"`
	Primary       bool        `json:"primary"`
	Columns       []string    `json:"columns"`
	Parents       []ParentRef `json:"parents,omitempty"`
	Generic       *GenericRef `json:"generic,omitempty"`
}

// writable reports whether a route in the given scope may create, change, or delete records of this type.
func (t *ObjectType) writable(clientScoped bool) bool {
	return !t.ReadOnly && !(clientScoped && t.Scope == ScopeGlobal)
}

func (t ObjectType) primary() ObjectType  { t.Primary = true; return t }
func (t ObjectType) readOnly() ObjectType { t.ReadOnly = true; return t }
func (t ObjectType) parent(filter, field, typ string) ObjectType {
	t.Parents = append(append([]ParentRef(nil), t.Parents...), ParentRef{Filter: filter, Field: field, Type: typ})
	return t
}
func (t ObjectType) generic(typeField, idField string, contentTypes ...string) ObjectType {
	t.Generic = &GenericRef{TypeField: typeField, IDField: idField, ContentTypes: contentTypes}
	return t
}
func (t ObjectType) special(kind string) ObjectType { t.Special = kind; return t }

// def builds an entry. cols is a comma-separated list of default list columns (field paths).
func def(scope Scope, endpoint, label, singular, icon, contentType, cols string) ObjectType {
	app, model, _ := strings.Cut(endpoint, "/")
	return ObjectType{
		Key: app + "." + model, Endpoint: endpoint, App: app, Model: model, Label: label, LabelSingular: singular,
		Icon: icon, ContentType: contentType, Scope: scope, Columns: strings.Split(cols, ","),
	}
}

// component is a device component: no tenant field, tenant_id filter works, parent field "device".
func component(endpoint, label, singular, icon, contentType, cols string) ObjectType {
	return def(ScopeTenantFilter, endpoint, label, singular, icon, contentType, cols).parent("device_id", "device", "dcim.devices")
}

type group struct {
	Name  string
	Items []ObjectType
}

// The registry, in navigation order. Verified against NetBox 4.7.
var groups = []group{
	{"Organization", []ObjectType{
		def(ScopeTenant, "dcim/sites", "Sites", "Site", "map-pin", "dcim.site", "name,status,facility,region.name,group.name,description").primary(),
		def(ScopeTenant, "dcim/locations", "Locations", "Location", "door-open", "dcim.location", "name,site.name,parent.name,status,facility,rack_count,device_count"),
		def(ScopeGlobal, "dcim/regions", "Regions", "Region", "globe", "dcim.region", "name,parent.name,description,site_count"),
		def(ScopeGlobal, "dcim/site-groups", "Site Groups", "Site Group", "folder-tree", "dcim.sitegroup", "name,parent.name,description,site_count"),
		def(ScopeGlobal, "tenancy/tenant-groups", "Tenant Groups", "Tenant Group", "folders", "tenancy.tenantgroup", "name,parent.name,description,tenant_count"),
		def(ScopeGlobal, "tenancy/contacts", "Contacts", "Contact", "contact", "tenancy.contact", "name,title,phone,email,description"),
		def(ScopeGlobal, "tenancy/contact-groups", "Contact Groups", "Contact Group", "users", "tenancy.contactgroup", "name,parent.name,description,contact_count"),
		def(ScopeGlobal, "tenancy/contact-roles", "Contact Roles", "Contact Role", "user-cog", "tenancy.contactrole", "name,description"),
		def(ScopeSpecial, "tenancy/contact-assignments", "Contact Assignments", "Contact Assignment", "user-check", "tenancy.contactassignment", "contact.name,role.name,priority").
			special(specialTenantAssignment).generic("object_type", "object_id", tenantContentType),
	}},
	{"Racks", []ObjectType{
		def(ScopeTenant, "dcim/racks", "Racks", "Rack", "server", "dcim.rack", "name,site.name,location.name,status,role.name,u_height,device_count").primary(),
		def(ScopeTenant, "dcim/rack-reservations", "Reservations", "Rack Reservation", "calendar-clock", "dcim.rackreservation", "rack.name,units,user.username,description"),
		def(ScopeGlobal, "dcim/rack-groups", "Rack Groups", "Rack Group", "group", "dcim.rackgroup", "name,description,rack_count"),
		def(ScopeGlobal, "dcim/rack-roles", "Rack Roles", "Rack Role", "tag", "dcim.rackrole", "name,color,description,rack_count"),
		def(ScopeGlobal, "dcim/rack-types", "Rack Types", "Rack Type", "ruler", "dcim.racktype", "model,manufacturer.name,form_factor,u_height,width"),
	}},
	{"Devices", []ObjectType{
		def(ScopeTenant, "dcim/devices", "Devices", "Device", "hard-drive", "dcim.device", "name,status,site.name,rack.name,role.name,device_type.model,primary_ip4.address,serial").primary(),
		def(ScopeParent, "dcim/modules", "Modules", "Module", "puzzle", "dcim.module", "device.name,module_bay.name,module_type.model,status,serial").
			parent("device_id", "device", "dcim.devices"),
		def(ScopeGlobal, "dcim/device-roles", "Device Roles", "Device Role", "tag", "dcim.devicerole", "name,color,vm_role,description,device_count,virtualmachine_count"),
		def(ScopeGlobal, "dcim/platforms", "Platforms", "Platform", "app-window", "dcim.platform", "name,manufacturer.name,description,device_count,virtualmachine_count"),
		def(ScopeTenantFilter, "dcim/virtual-chassis", "Virtual Chassis", "Virtual Chassis", "layers", "dcim.virtualchassis", "name,domain,master.name,member_count").
			parent("", "master", "dcim.devices"),
		def(ScopeTenant, "dcim/virtual-device-contexts", "Virtual Device Contexts", "Virtual Device Context", "layers-2", "dcim.virtualdevicecontext", "name,device.name,status,identifier,primary_ip4.address"),
		def(ScopeGlobal, "dcim/device-types", "Device Types", "Device Type", "package", "dcim.devicetype", "model,manufacturer.name,part_number,u_height,device_count"),
		def(ScopeGlobal, "dcim/module-types", "Module Types", "Module Type", "package-plus", "dcim.moduletype", "model,manufacturer.name,part_number,description"),
		def(ScopeGlobal, "dcim/manufacturers", "Manufacturers", "Manufacturer", "factory", "dcim.manufacturer", "name,description,devicetype_count,platform_count"),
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
		def(ScopeGlobal, "dcim/inventory-item-roles", "Inventory Item Roles", "Inventory Item Role", "tag", "dcim.inventoryitemrole", "name,color,description,inventoryitem_count"),
		def(ScopeParent, "dcim/mac-addresses", "MAC Addresses", "MAC Address", "fingerprint", "dcim.macaddress", "mac_address,assigned_object.display,description").
			parent("device_id", "", "dcim.devices").parent("virtual_machine_id", "", "virtualization.virtual-machines").
			generic("assigned_object_type", "assigned_object_id", "dcim.interface", "virtualization.vminterface"),
	}},
	{"Connections", []ObjectType{
		def(ScopeTenant, "dcim/cables", "Cables", "Cable", "cable", "dcim.cable", "display,label,status,type,color,length,length_unit"),
		def(ScopeTenant, "wireless/wireless-links", "Wireless Links", "Wireless Link", "radio-tower", "wireless.wirelesslink", "ssid,status,interface_a.device.name,interface_b.device.name,description"),
	}},
	{"Wireless", []ObjectType{
		def(ScopeTenant, "wireless/wireless-lans", "Wireless LANs", "Wireless LAN", "wifi", "wireless.wirelesslan", "ssid,group.name,status,vlan.vid,auth_type,description").primary(),
		def(ScopeGlobal, "wireless/wireless-lan-groups", "Wireless LAN Groups", "Wireless LAN Group", "folders", "wireless.wirelesslangroup", "name,parent.name,description,wirelesslan_count"),
	}},
	{"IPAM", []ObjectType{
		def(ScopeTenant, "ipam/ip-addresses", "IP Addresses", "IP Address", "hash", "ipam.ipaddress", "address,status,role,vrf.name,dns_name,assigned_object.display,description").primary(),
		def(ScopeTenant, "ipam/ip-ranges", "IP Ranges", "IP Range", "arrow-left-right", "ipam.iprange", "start_address,end_address,status,role.name,vrf.name,size"),
		def(ScopeTenant, "ipam/prefixes", "Prefixes", "Prefix", "network", "ipam.prefix", "prefix,status,vrf.name,role.name,vlan.vid,scope.name,description").primary(),
		def(ScopeGlobal, "ipam/roles", "Prefix & VLAN Roles", "Prefix & VLAN Role", "tag", "ipam.role", "name,weight,description,prefix_count,vlan_count"),
		def(ScopeTenant, "ipam/asn-ranges", "ASN Ranges", "ASN Range", "list-ordered", "ipam.asnrange", "name,rir.name,start,end,asn_count"),
		def(ScopeTenant, "ipam/asns", "ASNs", "ASN", "milestone", "ipam.asn", "asn,rir.name,description,site_count,provider_count"),
		def(ScopeTenant, "ipam/aggregates", "Aggregates", "Aggregate", "combine", "ipam.aggregate", "prefix,rir.name,date_added,description"),
		def(ScopeGlobal, "ipam/rirs", "RIRs", "RIR", "landmark", "ipam.rir", "name,is_private,description,aggregate_count"),
		def(ScopeTenant, "ipam/vrfs", "VRFs", "VRF", "split", "ipam.vrf", "name,rd,enforce_unique,description,ipaddress_count,prefix_count"),
		def(ScopeTenant, "ipam/route-targets", "Route Targets", "Route Target", "crosshair", "ipam.routetarget", "name,description"),
		def(ScopeTenant, "ipam/vlans", "VLANs", "VLAN", "git-branch", "ipam.vlan", "vid,name,status,site.name,group.name,role.name,description").primary(),
		def(ScopeTenant, "ipam/vlan-groups", "VLAN Groups", "VLAN Group", "git-fork", "ipam.vlangroup", "name,scope.name,vid_ranges,description,vlan_count"),
		def(ScopeParent, "ipam/services", "Services", "Service", "concierge-bell", "ipam.service", "name,parent.name,protocol,ports,description").
			parent("device_id", "", "dcim.devices").parent("virtual_machine_id", "", "virtualization.virtual-machines").
			generic("parent_object_type", "parent_object_id", "dcim.device", "virtualization.virtualmachine"),
		def(ScopeGlobal, "ipam/service-templates", "Service Templates", "Service Template", "copy", "ipam.servicetemplate", "name,protocol,ports,description"),
		def(ScopeGlobal, "ipam/fhrp-groups", "FHRP Groups", "FHRP Group", "repeat", "ipam.fhrpgroup", "group_id,name,protocol,auth_type,description"),
	}},
	{"VPN", []ObjectType{
		def(ScopeTenant, "vpn/tunnels", "Tunnels", "Tunnel", "route", "vpn.tunnel", "name,status,group.name,encapsulation,ipsec_profile.name,tunnel_id"),
		def(ScopeGlobal, "vpn/tunnel-groups", "Tunnel Groups", "Tunnel Group", "folders", "vpn.tunnelgroup", "name,description,tunnel_count"),
		def(ScopeParent, "vpn/tunnel-terminations", "Tunnel Terminations", "Tunnel Termination", "unplug", "vpn.tunneltermination", "tunnel.name,role,termination.display,outside_ip.address").
			parent("tunnel_id", "tunnel", "vpn.tunnels"),
		def(ScopeTenant, "vpn/l2vpns", "L2VPNs", "L2VPN", "waypoints", "vpn.l2vpn", "name,identifier,type,status,description"),
		def(ScopeParent, "vpn/l2vpn-terminations", "L2VPN Terminations", "L2VPN Termination", "unplug", "vpn.l2vpntermination", "l2vpn.name,assigned_object_type,assigned_object.display").
			parent("l2vpn_id", "l2vpn", "vpn.l2vpns"),
		def(ScopeGlobal, "vpn/ike-proposals", "IKE Proposals", "IKE Proposal", "key-round", "vpn.ikeproposal", "name,authentication_method,encryption_algorithm,authentication_algorithm,group"),
		def(ScopeGlobal, "vpn/ike-policies", "IKE Policies", "IKE Policy", "shield", "vpn.ikepolicy", "name,version,mode,description"),
		def(ScopeGlobal, "vpn/ipsec-proposals", "IPSec Proposals", "IPSec Proposal", "key-round", "vpn.ipsecproposal", "name,encryption_algorithm,authentication_algorithm,sa_lifetime_seconds"),
		def(ScopeGlobal, "vpn/ipsec-policies", "IPSec Policies", "IPSec Policy", "shield", "vpn.ipsecpolicy", "name,pfs_group,description"),
		def(ScopeGlobal, "vpn/ipsec-profiles", "IPSec Profiles", "IPSec Profile", "shield-check", "vpn.ipsecprofile", "name,mode,ike_policy.name,ipsec_policy.name"),
	}},
	{"Virtualization", []ObjectType{
		def(ScopeTenant, "virtualization/virtual-machines", "Virtual Machines", "Virtual Machine", "monitor", "virtualization.virtualmachine", "name,status,cluster.name,site.name,role.name,vcpus,memory,disk,primary_ip4.address").primary(),
		def(ScopeParent, "virtualization/interfaces", "VM Interfaces", "VM Interface", "ethernet-port", "virtualization.vminterface", "virtual_machine.name,name,enabled,mac_address,mtu,description").
			parent("virtual_machine_id", "virtual_machine", "virtualization.virtual-machines"),
		def(ScopeParent, "virtualization/virtual-disks", "Virtual Disks", "Virtual Disk", "database", "virtualization.virtualdisk", "virtual_machine.name,name,size,description").
			parent("virtual_machine_id", "virtual_machine", "virtualization.virtual-machines"),
		def(ScopeTenant, "virtualization/clusters", "Clusters", "Cluster", "boxes", "virtualization.cluster", "name,type.name,group.name,status,scope.name,device_count,virtualmachine_count").primary(),
		def(ScopeGlobal, "virtualization/cluster-types", "Cluster Types", "Cluster Type", "tag", "virtualization.clustertype", "name,description,cluster_count"),
		def(ScopeGlobal, "virtualization/cluster-groups", "Cluster Groups", "Cluster Group", "folders", "virtualization.clustergroup", "name,description,cluster_count"),
	}},
	{"Circuits", []ObjectType{
		def(ScopeTenant, "circuits/circuits", "Circuits", "Circuit", "zap", "circuits.circuit", "cid,provider.name,type.name,status,commit_rate,description").primary(),
		def(ScopeGlobal, "circuits/circuit-types", "Circuit Types", "Circuit Type", "tag", "circuits.circuittype", "name,color,description,circuit_count"),
		def(ScopeParent, "circuits/circuit-terminations", "Circuit Terminations", "Circuit Termination", "unplug", "circuits.circuittermination", "circuit.cid,term_side,termination.display,port_speed,xconnect_id").
			parent("circuit_id", "circuit", "circuits.circuits"),
		def(ScopeTenant, "circuits/virtual-circuits", "Virtual Circuits", "Virtual Circuit", "zap-off", "circuits.virtualcircuit", "cid,provider_network.name,type.name,status,description"),
		def(ScopeGlobal, "circuits/providers", "Providers", "Provider", "building-2", "circuits.provider", "name,description,circuit_count"),
		def(ScopeGlobal, "circuits/provider-accounts", "Provider Accounts", "Provider Account", "id-card", "circuits.provideraccount", "account,name,provider.name,description"),
		def(ScopeGlobal, "circuits/provider-networks", "Provider Networks", "Provider Network", "cloud", "circuits.providernetwork", "name,provider.name,service_id,description"),
	}},
	{"Power", []ObjectType{
		def(ScopeTenant, "dcim/power-feeds", "Power Feeds", "Power Feed", "battery-charging", "dcim.powerfeed", "name,power_panel.name,rack.name,status,type,voltage,amperage"),
		def(ScopeParent, "dcim/power-panels", "Power Panels", "Power Panel", "circuit-board", "dcim.powerpanel", "name,site.name,location.name,powerfeed_count").
			parent("site_id", "site", "dcim.sites"),
	}},
	{"Other", []ObjectType{
		def(ScopeGlobal, "extras/tags", "Tags", "Tag", "tags", "extras.tag", "name,color,description,tagged_items"),
		def(ScopeGlobal, "extras/custom-fields", "Custom Fields", "Custom Field", "sliders-horizontal", "extras.customfield", "name,label,type,object_types,required").readOnly(),
		def(ScopeSpecial, "extras/journal-entries", "Journal Entries", "Journal Entry", "notebook-pen", "extras.journalentry", "created,kind,assigned_object.display,comments").
			special(specialObjectScoped).generic("assigned_object_type", "assigned_object_id"),
		def(ScopeSpecial, "core/object-changes", "Change Log", "Change", "history", "core.objectchange", "time,user_name,action,changed_object_type,object_repr").
			special(specialObjectScoped).generic("changed_object_type", "changed_object_id").readOnly(),
	}},
}

var (
	byEndpoint    = map[string]*ObjectType{} // "dcim/devices"
	byKey         = map[string]*ObjectType{} // "dcim.devices"
	byContentType = map[string]*ObjectType{} // "dcim.device"
	allTypes      []*ObjectType              // navigation order
)

func init() {
	for gi := range groups {
		g := &groups[gi]
		for i := range g.Items {
			t := &g.Items[i]
			t.Group = g.Name
			byEndpoint[t.Endpoint] = t
			byKey[t.Key] = t
			byContentType[t.ContentType] = t
			allTypes = append(allTypes, t)
		}
	}
	for _, t := range allTypes {
		for _, p := range t.Parents {
			if byKey[p.Type] == nil {
				panic("netbox registry: " + t.Key + " refers to unknown parent type " + p.Type)
			}
		}
	}
}

// heavyOmit lists fields left out of list responses because NetBox renders them expensively.
var heavyOmit = map[string]string{
	"dcim/devices":                    "config_context",
	"virtualization/virtual-machines": "config_context",
}
