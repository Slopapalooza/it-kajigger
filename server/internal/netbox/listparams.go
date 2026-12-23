package netbox

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"kajigger/internal/httpx"
)

// droppedParams are left out of a client-scoped list, with their "__n" style variants. The tenant is always forced.
// Saved filters (NetBox's "filter" and "filter_id") are dropped because NetBox adds their values to those already in
// the request: a tenant or device saved in one would come on top of the client's own.
var droppedParams = []string{"tenant", "tenant_id", "tenant_group", "tenant_group_id", "filter", "filter_id"}

func isDroppedParam(key string) bool {
	for _, p := range droppedParams {
		if key == p || strings.HasPrefix(key, p+"__") {
			return true
		}
	}
	return false
}

// listParams are the parameters a client-scoped list passes on to NetBox, without a lookup suffix ("name" stands for
// "name__ic" too). init adds the columns, parents, and relations of the registry's types. NetBox ignores the names a
// type does not have. The names are the filters of NetBox 4.5.10. Add a name only when it narrows a list, as field
// filters do, and not when it names a tenant, brings in values from elsewhere (a saved filter), joins its condition
// to the others with OR, or replaces the answer (an export template). auth_psk is left out: a key does not belong in
// an address, where logs keep it.
var listParams = map[string]bool{}

const listParamNames = `
	q id limit offset ordering sort brief fields omit
	name slug label description color status role type kind protocol mode action term_side tag tag_id created last_updated
	created_by_request updated_by_request modified_by_request owner owner_id contact contact_id contact_role contact_group
	ancestor ancestor_id facility time_zone latitude longitude asn asn_id user user_id user_name

	serial asset_tag part_number part_id face position airflow width u_height starting_unit desc_units form_factor weight
	weight_unit max_weight mac_address has_primary_ip has_oob_ip primary_ip4_id primary_ip6_id oob_ip_id virtual_chassis
	virtual_chassis_id virtual_chassis_member virtual_chassis_member_id is_full_depth device_role device_role_id
	device_status rack_role rack_role_id config_template_id installed_device_id installed_module_id module_id module_bay_id
	component_type component_id discovered domain identifier vdc vdc_id parent_device_id

	enabled mgmt_only mtu speed duplex wwn poe_mode poe_type rf_role rf_channel tx_power lag_id bridge_id cabled connected
	occupied mark_connected cable_id cable_end positions feed_leg maximum_draw allocated_draw supply phase voltage amperage
	max_utilization length length_unit termination_a_type termination_a_id termination_b_type termination_b_id
	termination_type termination_id unterminated interface interface_id vminterface vminterface_id

	address family parent prefix within within_include contains children depth mask_length is_pool mark_utilized
	mark_populated dns_name assigned assigned_to_interface fhrpgroup_id service_id present_in_vrf present_in_vrf_id rd
	enforce_unique import_target import_target_id export_target export_target_id importing_vrf importing_vrf_id
	exporting_vrf exporting_vrf_id start_address end_address size start end date_added vid vlan_vid qinq_role contains_vid
	min_vid max_vid available_on_device available_on_virtualmachine available_at_site scope_type scope_id port ports
	ip_address ip_address_id

	encapsulation ssid auth_type auth_cipher distance distance_unit cid install_date termination_date commit_rate port_speed
	upstream_speed xconnect_id pp_info virtual_circuit_id vcpus memory disk start_on_boot

	priority created_by created_by_id object_repr request_id time related_object_type related_object_id

	available_power cable_connector circuittermination_id console_port_count console_ports console_server_port_count
	console_server_ports consoleport_id consoleserverport_id device_bay_count device_bays exporting_l2vpn
	exporting_l2vpn_id fhrpgroup front_port_count front_port_id frontport_id has_virtual_device_context
	importing_l2vpn importing_l2vpn_id interface_count interfaces inventory_item_count local_context_data
	module_bay_count module_bays mounting_depth object_type_id outer_depth outer_height outer_unit outer_width
	owner_group owner_group_id parent_bay_id pass_through_ports power_outlet_count power_outlets power_port_count
	power_ports powerfeed_id poweroutlet_id powerport_id primary profile profile_id qinq_svlan_vid rear_port_count
	rearport_id rf_channel_frequency rf_channel_width termination_z_id unit vc_position vc_priority vdc_identifier
	virtual_chassis_member_or_master virtual_chassis_member_or_master_id virtual_circuit_termination_id
	virtual_disk_count vlan_translation_policy vlan_translation_policy_id wireless_lan_id wireless_link_id`

func init() {
	for _, name := range strings.Fields(listParamNames) {
		listParams[name] = true
	}
	relation := func(name string) { listParams[name], listParams[name+"_id"] = true, true }
	for name := range relatedCommon {
		relation(name)
	}
	for _, fields := range relatedByModel {
		for name := range fields {
			relation(name)
		}
	}
	for _, g := range groups {
		for _, t := range g.Items {
			for _, col := range t.Columns {
				root, _, _ := strings.Cut(col, ".")
				relation(root)
			}
			for _, p := range t.Parents {
				if p.Filter != "" {
					listParams[p.Filter] = true
				}
			}
			if t.Generic != nil {
				listParams[t.Generic.TypeField], listParams[t.Generic.IDField] = true, true
			}
		}
	}
}

// checkListParam refuses a parameter that client-scoped lists do not pass on. It is an error rather than a dropped
// filter because the caller would otherwise take the whole list for the filtered one. "cf_<name>" is the filter of a
// custom field.
func checkListParam(key string) error {
	name, _, _ := strings.Cut(key, "__")
	if listParams[name] || strings.HasPrefix(name, "cf_") {
		return nil
	}
	return &httpx.Error{Status: http.StatusBadRequest, Code: "invalid", Message: "a client's list does not take the parameter " + key +
		"; docs/api/netbox.md says which ones it takes", Fields: map[string]any{key: []string{"Not available in a client's list."}}}
}

// askForTenant makes a list of a type with a tenant return the tenant of every record, which checkTenant needs,
// whichever fields the caller asked for. Only one of "fields", "omit", and "brief" goes on to NetBox, with one value.
func askForTenant(q url.Values, t *ObjectType) {
	names := func(key string) []string {
		return strings.FieldsFunc(strings.Join(q[key], ","), func(r rune) bool { return r == ',' || r == ' ' })
	}
	fields, omit, brief := names("fields"), names("omit"), strings.Join(q["brief"], "") != ""
	for _, key := range []string{"fields", "omit", "brief"} {
		q.Del(key)
	}
	if len(fields) == 0 && brief {
		fields = briefFields(t)
	}
	if len(fields) > 0 {
		if !slices.Contains(fields, "tenant") {
			fields = append(fields, "tenant")
		}
		q.Set("fields", strings.Join(fields, ","))
		return
	}
	if omit = slices.DeleteFunc(omit, func(f string) bool { return f == "tenant" }); len(omit) > 0 {
		q.Set("omit", strings.Join(omit, ","))
	}
}

// briefFields stands in for "brief" on types with a tenant, because NetBox's own brief records leave the tenant out:
// what identifies the record, the type's list columns that NetBox reads from the record itself, and the device or
// provider that tells records with the same name apart.
func briefFields(t *ObjectType) []string {
	fields := []string{"id", "url", "display", "description"}
	for _, col := range t.Columns {
		root, _, dotted := strings.Cut(col, ".")
		if dotted && root != "device" && root != "provider" || strings.HasSuffix(root, "_count") || slices.Contains(fields, root) {
			continue
		}
		fields = append(fields, root)
	}
	return fields
}
